const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const path = require("node:path");
const bcrypt = require("bcryptjs");
const express = require("express");
const rateLimit = require("express-rate-limit");
const helmet = require("helmet");
const { Pool } = require("pg");
const {
  ACTION_STATUSES,
  ACTION_TYPES,
  isChoice,
  isText,
  parseDate,
  validateClaim
} = require("./validation");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const COOKIE_NAME = "reclamations_session";
const pool = new Pool();
const app = express();

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "..", "..", "html")));

function httpError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function cookieValue(request) {
  const cookie = (request.headers.cookie || "")
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${COOKIE_NAME}=`));
  return cookie ? decodeURIComponent(cookie.slice(COOKIE_NAME.length + 1)) : "";
}

function setSessionCookie(response, token, maxAgeSeconds) {
  const secure = process.env.COOKIE_SECURE === "true" ? "; Secure" : "";
  response.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}${secure}`
  );
}

function tokenHash(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function uiRole(role) {
  return { qualite_couture: "couture", qualite_coupe: "coupe" }[role] || role;
}

async function authenticate(request, response, next) {
  try {
    const token = cookieValue(request);
    if (!token || token.length > 100) throw httpError(401, "Session expirée. Veuillez vous reconnecter.");
    const result = await pool.query(
      `SELECT u.id, u.matricule, u.nom_complet, u.role
       FROM user_sessions s JOIN users_roles u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.expires_at > NOW()`,
      [tokenHash(token)]
    );
    if (!result.rowCount) throw httpError(401, "Session expirée. Veuillez vous reconnecter.");
    request.user = result.rows[0];
    next();
  } catch (error) {
    next(error);
  }
}

function requireRole(...roles) {
  return (request, _response, next) => {
    if (!roles.includes(request.user.role)) return next(httpError(403, "Action non autorisée pour ce profil."));
    next();
  };
}

async function transaction(callback) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await callback(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function loadSchema() {
  const schema = await fs.readFile(path.join(__dirname, "..", "sql", "schema.sql"), "utf8");
  await pool.query(schema);
  await pool.query("DELETE FROM user_sessions WHERE expires_at <= NOW()");
}

async function initialize() {
  await loadSchema();
  await seedInitialUsers();
}

async function seedInitialUsers() {
  const users = [
    ["M001", "Manager Usine", "manager", process.env.INITIAL_MANAGER_PASSWORD],
    ["QC001", "Qualité Ligne Couture", "qualite_couture", process.env.INITIAL_COUTURE_PASSWORD],
    ["QP001", "Qualité Coupe", "qualite_coupe", process.env.INITIAL_COUPE_PASSWORD]
  ];
  for (const [matricule, name, role, password] of users) {
    if (!password || password.length < 12 || password.startsWith("REPLACE_WITH_")) {
      throw new Error(`Le mot de passe initial ${matricule} doit être configuré et contenir au moins 12 caractères.`);
    }
    const passwordHash = await bcrypt.hash(password, 12);
    await pool.query(
      `INSERT INTO users_roles (matricule, nom_complet, role, password_hash)
       VALUES ($1, $2, $3, $4) ON CONFLICT (matricule) DO NOTHING`,
      [matricule, name, role, passwordHash]
    );
  }
}

async function queryState() {
  const [claims, occurrences, actions, audits] = await Promise.all([
    pool.query(
      `SELECT id, projet, type_coiffe, version, ligne, equipe, detecte_par,
              to_char(heure_detection, 'HH24:MI') AS heure_detection,
              date_emission, type_defaut, categorie, quantite_initiale,
              photo_url, annotations_json, commentaires, statut
       FROM reclamations ORDER BY id`
    ),
    pool.query(
      `SELECT reclamation_id AS rid, date_heure AS t, source AS src, quantite AS q
       FROM occurrences_log ORDER BY date_heure, id`
    ),
    pool.query(
      `SELECT id, reclamation_id AS rid, type_action AS type, description AS "desc",
              responsable AS resp, date_mise_en_place AS t, statut, efficace
       FROM actions_capa ORDER BY date_mise_en_place, id`
    ),
    pool.query(
      `SELECT action_id AS aid, CASE WHEN conforme THEN 'Conforme' WHEN conforme IS FALSE THEN 'NOK' END AS conf,
              observation AS obs, date_audit AS t
       FROM audit_checks`
    )
  ]);
  return {
    recs: claims.rows,
    occ: occurrences.rows,
    act: actions.rows,
    aud: audits.rows
  };
}

app.get("/healthz", async (_request, response, next) => {
  try {
    await pool.query("SELECT 1");
    response.json({ status: "ok" });
  } catch (error) {
    next(error);
  }
});

app.post(
  "/api/login",
  rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: "draft-8", legacyHeaders: false }),
  async (request, response, next) => {
    try {
      const matricule =
        typeof request.body?.matricule === "string" ? request.body.matricule.trim().toUpperCase() : "";
      const password = typeof request.body?.password === "string" ? request.body.password : "";
      if (!matricule || !password || password.length > 200) {
        throw httpError(400, "Matricule et mot de passe requis.");
      }
      const result = await pool.query(
        "SELECT id, matricule, nom_complet, role, password_hash FROM users_roles WHERE matricule = $1",
        [matricule]
      );
      const user = result.rows[0];
      const validPassword = await bcrypt.compare(
        password,
        user?.password_hash || "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
      );
      if (!user || !validPassword) throw httpError(401, "Matricule ou mot de passe incorrect.");

      const token = crypto.randomBytes(32).toString("base64url");
      await pool.query(
        "INSERT INTO user_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, NOW() + INTERVAL '8 hours')",
        [tokenHash(token), user.id]
      );
      setSessionCookie(response, token, SESSION_TTL_MS / 1000);
      response.json({ user: { id: user.id, m: user.matricule, n: user.nom_complet, r: uiRole(user.role) } });
    } catch (error) {
      next(error);
    }
  }
);

app.post("/api/logout", authenticate, async (request, response, next) => {
  try {
    await pool.query("DELETE FROM user_sessions WHERE token_hash = $1", [tokenHash(cookieValue(request))]);
    setSessionCookie(response, "", 0);
    response.status(204).end();
  } catch (error) {
    next(error);
  }
});

app.get("/api/session", authenticate, (request, response) => {
  const { id, matricule, nom_complet, role } = request.user;
  response.json({ user: { id, m: matricule, n: nom_complet, r: uiRole(role) } });
});

app.get("/api/state", authenticate, async (_request, response, next) => {
  try {
    response.json(await queryState());
  } catch (error) {
    next(error);
  }
});

app.post("/api/reclamations", authenticate, requireRole("qualite_couture"), async (request, response, next) => {
  try {
    if (!validateClaim(request.body)) throw httpError(400, "Les champs de la réclamation sont invalides.");
    const claim = request.body;
    const result = await transaction(async (client) => {
      const inserted = await client.query(
        `INSERT INTO reclamations (
          projet, type_coiffe, version, ligne, equipe, detecte_par, heure_detection,
          type_defaut, categorie, quantite_initiale, photo_url, annotations_json, commentaires, created_by
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id, date_emission`,
        [
          claim.projet,
          claim.type_coiffe,
          claim.version,
          claim.ligne,
          claim.equipe,
          claim.detecte_par.trim(),
          claim.heure_detection,
          claim.type_defaut,
          claim.categorie,
          claim.quantite_initiale,
          claim.photo_url || null,
          JSON.stringify(claim.annotations_json || []),
          claim.commentaires || "",
          request.user.id
        ]
      );
      const row = inserted.rows[0];
      await client.query(
        `INSERT INTO occurrences_log (reclamation_id, date_heure, source, quantite, created_by)
         VALUES ($1, $2, 'Couture', $3, $4)`,
        [row.id, row.date_emission, claim.quantite_initiale, request.user.id]
      );
      return row;
    });
    response.status(201).json({ id: result.id, date_emission: result.date_emission });
  } catch (error) {
    next(error);
  }
});

app.post(
  "/api/reclamations/:id/accept",
  authenticate,
  requireRole("qualite_coupe"),
  async (request, response, next) => {
    try {
      const result = await pool.query(
        `UPDATE reclamations SET statut = 'Prise en charge'
         WHERE id = $1 AND statut = 'Nouvelle' RETURNING id`,
        [request.params.id]
      );
      if (!result.rowCount) throw httpError(409, "Cette réclamation n’est plus disponible.");
      response.status(204).end();
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  "/api/reclamations/:id/occurrences",
  authenticate,
  async (request, response, next) => {
    try {
      const { source, quantite, date_heure: dateValue } = request.body || {};
      const date = parseDate(dateValue);
      const authorizedSource =
        (request.user.role === "qualite_couture" && source === "Couture") ||
        (request.user.role === "qualite_coupe" && ["Contrôle Coupe", "Autocontrôle Coupe"].includes(source));
      if (!authorizedSource) throw httpError(403, "Cette source de relevé n’est pas autorisée pour votre profil.");
      if (!Number.isSafeInteger(quantite) || quantite < 0 || quantite > 2_147_483_647 || !date) {
        throw httpError(400, "Quantité et date/heure valides requises.");
      }
      const inserted = await transaction(async (client) => {
        const claim = await client.query(
          "SELECT statut FROM reclamations WHERE id = $1 FOR UPDATE",
          [request.params.id]
        );
        if (!claim.rowCount) throw httpError(404, "Réclamation introuvable.");
        if (claim.rows[0].statut === "Clôturée") throw httpError(409, "La réclamation est clôturée.");
        return client.query(
          `INSERT INTO occurrences_log (reclamation_id, date_heure, source, quantite, created_by)
           VALUES ($1, $2, $3, $4, $5) RETURNING id`,
          [request.params.id, date, source, quantite, request.user.id]
        );
      });
      response.status(201).json({ id: inserted.rows[0].id });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  "/api/reclamations/:id/actions",
  authenticate,
  requireRole("qualite_coupe"),
  async (request, response, next) => {
    try {
      const { type, description, responsable, date_mise_en_place: dateValue } = request.body || {};
      const date = parseDate(dateValue);
      if (!isChoice(type, ACTION_TYPES) || !isText(description, 3000) || !isText(responsable, 200) || !date) {
        throw httpError(400, "Type, description, pilote et date/heure valides requis.");
      }
      const inserted = await transaction(async (client) => {
        const claim = await client.query(
          "SELECT statut FROM reclamations WHERE id = $1 FOR UPDATE",
          [request.params.id]
        );
        if (!claim.rowCount) throw httpError(404, "Réclamation introuvable.");
        if (claim.rows[0].statut !== "Prise en charge") {
          throw httpError(409, "La réclamation doit d’abord être prise en charge.");
        }
        return client.query(
          `INSERT INTO actions_capa (reclamation_id, type_action, description, responsable, date_mise_en_place, created_by)
           VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
          [request.params.id, type, description.trim(), responsable.trim(), date, request.user.id]
        );
      });
      response.status(201).json({ id: inserted.rows[0].id });
    } catch (error) {
      if (error.code === "23505") return next(httpError(409, "Ce type d’action existe déjà pour cette réclamation."));
      next(error);
    }
  }
);

app.patch(
  "/api/actions/:id/status",
  authenticate,
  requireRole("qualite_coupe"),
  async (request, response, next) => {
    try {
      const { statut } = request.body || {};
      if (!isChoice(statut, ACTION_STATUSES)) throw httpError(400, "Statut d’action invalide.");
      const updated = await transaction(async (client) => {
        const result = await client.query(
          `SELECT a.statut, r.statut AS reclamation_statut
           FROM actions_capa a JOIN reclamations r ON r.id = a.reclamation_id
           WHERE a.id = $1 FOR UPDATE OF a`,
          [request.params.id]
        );
        if (!result.rowCount) throw httpError(404, "Action introuvable.");
        const current = result.rows[0];
        const nextStatus = { Planifiée: "En cours", "En cours": "Implémentée" }[current.statut];
        if (current.reclamation_statut === "Clôturée" || statut !== nextStatus) {
          throw httpError(409, "Le statut doit avancer d’une seule étape sur une réclamation ouverte.");
        }
        return client.query(
          "UPDATE actions_capa SET statut = $1 WHERE id = $2 RETURNING id",
          [statut, request.params.id]
        );
      });
      response.status(200).json({ id: updated.rows[0].id });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  "/api/actions/:id/evaluate",
  authenticate,
  requireRole("qualite_couture"),
  async (request, response, next) => {
    try {
      await transaction(async (client) => {
        const result = await client.query(
          `SELECT a.id, a.reclamation_id, a.type_action, a.statut, r.statut AS reclamation_statut
           FROM actions_capa a JOIN reclamations r ON r.id = a.reclamation_id
           WHERE a.id = $1 FOR UPDATE OF a, r`,
          [request.params.id]
        );
        if (!result.rowCount) throw httpError(404, "Action introuvable.");
        const action = result.rows[0];
        if (action.type_action !== "Corrective" || action.statut !== "Implémentée" || action.reclamation_statut === "Clôturée") {
          throw httpError(409, "Seule une action corrective implémentée d’une réclamation ouverte peut être évaluée.");
        }
        const required = await client.query(
          `SELECT COUNT(*)::int AS total FROM actions_capa
           WHERE reclamation_id = $1 AND statut = 'Implémentée'`,
          [action.reclamation_id]
        );
        if (required.rows[0].total !== ACTION_TYPES.length) {
          throw httpError(409, "Les trois actions CAPA doivent être implémentées avant la clôture.");
        }
        const corrective = await client.query(
          "SELECT date_mise_en_place FROM actions_capa WHERE id = $1",
          [action.id]
        );
        const latestOccurrence = await client.query(
          `SELECT quantite FROM occurrences_log
           WHERE reclamation_id = $1 AND date_heure >= $2
           ORDER BY date_heure DESC, id DESC LIMIT 1`,
          [action.reclamation_id, corrective.rows[0].date_mise_en_place]
        );
        if (!latestOccurrence.rowCount || latestOccurrence.rows[0].quantite !== 0) {
          throw httpError(409, "Le dernier relevé après l’action corrective doit être à zéro pour confirmer son efficacité.");
        }
        await client.query("UPDATE actions_capa SET efficace = TRUE WHERE id = $1", [action.id]);
        await client.query("UPDATE reclamations SET statut = 'Clôturée' WHERE id = $1", [action.reclamation_id]);
      });
      response.status(204).end();
    } catch (error) {
      next(error);
    }
  }
);

app.put(
  "/api/actions/:id/audit",
  authenticate,
  requireRole("qualite_couture"),
  async (request, response, next) => {
    try {
      const { conf, obs } = request.body || {};
      if (!["", "Conforme", "NOK"].includes(conf) || typeof obs !== "string" || obs.length > 2000) {
        throw httpError(400, "Verdict et observation invalides.");
      }
      const result = await pool.query(
        `INSERT INTO audit_checks (action_id, conforme, observation, created_by)
         SELECT a.id, $1, $2, $3 FROM actions_capa a
         WHERE a.id = $4 AND a.type_action = 'Corrective' AND a.statut = 'Implémentée'
         ON CONFLICT (action_id) DO UPDATE
         SET conforme = EXCLUDED.conforme, observation = EXCLUDED.observation,
             date_audit = NOW(), created_by = EXCLUDED.created_by
         RETURNING action_id`,
        [conf === "" ? null : conf === "Conforme", obs, request.user.id, request.params.id]
      );
      if (!result.rowCount) throw httpError(404, "Action corrective implémentée introuvable.");
      response.status(204).end();
    } catch (error) {
      next(error);
    }
  }
);

app.use((error, _request, response, _next) => {
  if (response.headersSent) return;
  if (error.status) return response.status(error.status).json({ error: error.message });
  if (error.type === "entity.too.large") return response.status(413).json({ error: "La requête est trop volumineuse." });
  console.error(error);
  response.status(500).json({ error: "Erreur interne. Réessayez ou contactez l’administrateur." });
});

async function start() {
  await initialize();
  const server = app.listen(PORT, HOST, () => {
    console.log(`API des réclamations démarrée sur le port ${PORT}.`);
  });
  const shutdown = () => {
    server.close(() => pool.end().then(() => process.exit(0)));
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

if (require.main === module) {
  start().catch((error) => {
    console.error("Échec du démarrage de l’API:", error);
    process.exitCode = 1;
  });
}

module.exports = { app, initialize, pool, start };
