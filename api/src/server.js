const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const { isIP } = require("node:net");
const path = require("node:path");
const bcrypt = require("bcryptjs");
const express = require("express");
const rateLimit = require("express-rate-limit");
const helmet = require("helmet");
const { Pool } = require("pg");
const { lookupEmployee } = require("./rh");
const defectCatalog = require("./cutting-defects.json");
const {
  ACTION_STATUSES,
  ACTION_TYPES,
  isDefectCode,
  isChoice,
  isText,
  parseDate,
  validateClaim,
  validateClaimContext,
  validatePhotos,
  MAX_CLAIM_PHOTOS
} = require("./validation");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const INITIAL_SUPERADMIN = "5235";
const LOGIN_FAILURE_LIMIT = 5;
const LOGIN_LOCK_MS = 15 * 60 * 1000;
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const COOKIE_NAME = "reclamations_session";
const QUALITY_ROLES = ["qualite_couture", "qualite_coupe"];
const LEGACY_ROLES = ["emetteur", "manager"];
const CUTTING_ROLES = ["qualite_coupe", "administrateur"];
const ADMIN_ROLES = ["administrateur", "super_admin"];
const CLAIM_VIEW_ROLES = [...QUALITY_ROLES, ...LEGACY_ROLES, "administrateur"];
const MANAGED_ROLES = [...QUALITY_ROLES, ...LEGACY_ROLES, "administrateur"];
const USER_FIELDS = "id, matricule, nom_complet, departement, poste, role, active";
const pool = new Pool();
const app = express();

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
const parseJson = express.json({ limit: "2mb" });
const parsePhotoJson = express.json({ limit: "5mb" });
app.use((request, response, next) => {
  const photoUpload = request.method === "POST" && /^\/api\/reclamations(?:\/\d+\/photos)?\/?$/i.test(request.path);
  if (!photoUpload) return parseJson(request, response, next);
  next();
});
app.get("/api/assets/sweetalert2.js", (_request, response) => {
  response.sendFile(require.resolve("sweetalert2/dist/sweetalert2.all.min.js"), { maxAge: "1d" });
});
app.get("/api/assets/zxcvbn.js", (_request, response) => {
  response.sendFile(require.resolve("zxcvbn/dist/zxcvbn.js"), { maxAge: "1d" });
});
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
      `SELECT u.id, u.matricule, u.nom_complet, u.role, u.must_change_password
       FROM user_sessions s JOIN users_roles u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.active`,
      [tokenHash(token)]
    );
    if (!result.rowCount) throw httpError(401, "Session expirée. Veuillez vous reconnecter.");
    const clientIp = request.ip;
    request.user = { ...result.rows[0], actor_ip: isIP(clientIp) ? clientIp : null };
    next();
  } catch (error) {
    next(error);
  }
}

function requireRole(...roles) {
  return (request, _response, next) => {
    if (request.user.must_change_password) return next(httpError(403, "Vous devez changer votre mot de passe."));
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

async function recordActivity(client, user, type, { claimId = null, subject = null, details = {} } = {}) {
  await client.query(
    `INSERT INTO activity_log (actor_name, actor_matricule, actor_ip, event_type, claim_id, subject, details)
     VALUES ($1,$2,$3,$4,$5,$6,$7)`,
    [user.nom_complet, user.matricule, user.actor_ip, type, claimId, subject, JSON.stringify(details)]
  );
}

async function loadSchema() {
  const schema = await fs.readFile(path.join(__dirname, "..", "sql", "schema.sql"), "utf8");
  await pool.query(schema);
  const seed = JSON.stringify(defectCatalog.defects);
  await pool.query(
    `INSERT INTO defect_catalog (code, "group", label, reaction)
     SELECT code, "group", label, reaction
     FROM jsonb_to_recordset($1::jsonb) AS d(code text, "group" text, label text, reaction text)
     ON CONFLICT (code) DO NOTHING`, [seed]
  );
  await pool.query(
    `UPDATE reclamations r SET defect_reaction = COALESCE((
       SELECT d.reaction FROM jsonb_to_recordset($1::jsonb) AS d(code text, reaction text)
       WHERE d.code = r.code_defaut
     ), '') WHERE r.defect_reaction IS NULL`, [seed]
  );
  await pool.query("DELETE FROM user_sessions WHERE expires_at <= NOW()");
}

async function initialize() {
  await loadSchema();
  if (process.env.DEFAULT_ACCOUNTS_SQL) {
    const accountsSql = await fs.readFile(process.env.DEFAULT_ACCOUNTS_SQL, "utf8").catch((error) => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
    if (accountsSql === null) {
      console.warn("Import des comptes ignoré : fichier SQL absent.");
    } else {
      await pool.query(accountsSql);
    }
  }
  const existing = await pool.query("SELECT role FROM users_roles WHERE matricule = $1", [INITIAL_SUPERADMIN]);
  if (existing.rowCount) {
    if (existing.rows[0].role !== "super_admin") {
      throw new Error("Le matricule 5235 est déjà attribué à un autre compte.");
    }
    return;
  }
  const passwordHash = await bcrypt.hash(INITIAL_SUPERADMIN, 12);
  await pool.query(
    `INSERT INTO users_roles (matricule, nom_complet, role, password_hash, must_change_password)
     VALUES ($1, 'Super administrateur', 'super_admin', $2, TRUE) ON CONFLICT DO NOTHING`,
    [INITIAL_SUPERADMIN, passwordHash]
  );
}

function validMatricule(value) {
  return /^[A-Z0-9_-]{1,40}$/.test(value);
}

function validPassword(password, matricule, minimumLength = 8) {
  return typeof password === "string" && password.trim().length >= minimumLength &&
    Buffer.byteLength(password, "utf8") <= 72 && password.trim().toUpperCase() !== matricule;
}

function sessionUser(user) {
  return { id: user.id, m: user.matricule, n: user.nom_complet, r: uiRole(user.role),
    mustChangePassword: user.must_change_password };
}

function claimScope(user, parameter = "$1") {
  return CUTTING_ROLES.includes(user.role) ? `${parameter}::bigint IS NOT NULL` : `created_by = ${parameter}`;
}

async function readDefectCatalog() {
  const { rows } = await pool.query(
    'SELECT code, "group", label, reaction FROM defect_catalog WHERE active ORDER BY "group", code'
  );
  return { reference: defectCatalog.reference, defects: rows };
}

const claimDefectKey = `COALESCE(r.code_defaut,
  (SELECT d.code FROM defect_catalog d WHERE d."group" = r.type_defaut AND d.label = r.categorie
   ORDER BY d.code LIMIT 1), 'legacy:' || r.type_defaut || ':' || r.categorie)`;

async function queryState(user) {
  const scope = claimScope(user);
  const visibleIds = `SELECT id FROM reclamations WHERE ${scope}`;
  const owner = [user.id];
  const [claims, occurrences, actions, audits, catalog] = await Promise.all([
    pool.query(
      `WITH recurrence AS (
         SELECT id, (ROW_NUMBER() OVER (occurrence_group ORDER BY id))::int AS occurrence_number,
                (COUNT(*) OVER occurrence_group)::int AS occurrence_total
         FROM reclamations r
         WINDOW occurrence_group AS (PARTITION BY projet, type_coiffe, version, ligne, equipe, ${claimDefectKey})
       )
       SELECT r.id, projet, type_coiffe, version, ligne, equipe, detecte_par,
              emitter.nom_complet AS emitter_name, emitter.matricule AS emitter_matricule,
              occurrence_number, occurrence_total,
              to_char(heure_detection, 'HH24:MI') AS heure_detection,
              date_emission, type_defaut, categorie, code_defaut, quantite_initiale, criticite, defect_reaction,
              r.photo_url IS NOT NULL AS legacy_photo, r.annotations_json, commentaires, statut, treatment_submitted_at,
              pris_en_charge_par IS NOT NULL AS assigned, pris_en_charge_par AS owner_id,
              (SELECT nom_complet FROM users_roles WHERE id = r.pris_en_charge_par) AS assignee_name,
              CASE WHEN r.pris_en_charge_par IS NOT NULL THEN COALESCE(r.pris_en_charge_le, (
                SELECT occurred_at FROM activity_log
                WHERE claim_id = r.id AND event_type IN ('claim.accept', 'claim.assign', 'claim.reassign')
                ORDER BY occurred_at DESC, id DESC LIMIT 1
              )) END AS received_at,
              COALESCE((SELECT jsonb_agg(jsonb_build_object(
                'position', p.position, 'annotations_json', p.annotations_json
              ) ORDER BY p.position) FROM reclamation_photos p WHERE p.reclamation_id = r.id), '[]') AS photos
       FROM reclamations r JOIN recurrence USING (id)
       JOIN users_roles emitter ON emitter.id = r.created_by
       WHERE ${scope} ORDER BY r.id`, owner
    ),
    pool.query(
      `SELECT reclamation_id AS rid, date_heure AS t, source AS src, quantite AS q
       FROM occurrences_log WHERE reclamation_id IN (${visibleIds})
       ORDER BY date_heure, id`, owner
    ),
    pool.query(
      `SELECT id, reclamation_id AS rid, type_action AS type, description AS "desc",
              responsable AS resp, responsable_id AS pilot_id, created_by, date_mise_en_place AS t, statut, efficace
       FROM actions_capa WHERE reclamation_id IN (${visibleIds})
       ORDER BY date_mise_en_place, id`, owner
    ),
    pool.query(
      `SELECT action_id AS aid, CASE WHEN conforme THEN 'Conforme' WHEN conforme IS FALSE THEN 'NOK' END AS conf,
              observation AS obs, date_audit AS t
       FROM audit_checks WHERE action_id IN (
         SELECT id FROM actions_capa WHERE reclamation_id IN (${visibleIds})
       )`, owner
    ),
    readDefectCatalog()
  ]);
  return {
    defectCatalog: catalog,
    recs: claims.rows.map(({ legacy_photo, photos, ...claim }) => {
      const images = photos.map(photo => ({
        ...photo,
        photo_url: `/api/reclamations/${claim.id}/photos/${photo.position}`
      }));
      if (!images.length && legacy_photo) {
        images.push({ photo_url: `/api/reclamations/${claim.id}/photo`, annotations_json: claim.annotations_json });
      }
      return { ...claim, photos: images, photo_url: images[0]?.photo_url ?? null };
    }),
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

async function insertSession(client, userId, token) {
  await client.query(
    "INSERT INTO user_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, NOW() + INTERVAL '8 hours')",
    [tokenHash(token), userId]
  );
}

async function attemptLogin(matricule, password, token) {
  return transaction(async (client) => {
    await client.query(
      "INSERT INTO login_attempts (matricule) VALUES ($1) ON CONFLICT DO NOTHING",
      [matricule]
    );
    const { rows: [attempt] } = await client.query(
      "SELECT failures, locked_until FROM login_attempts WHERE matricule = $1 FOR UPDATE",
      [matricule]
    );
    const remaining = attempt.locked_until ? attempt.locked_until.getTime() - Date.now() : 0;
    if (remaining > 0) return { retryAfter: Math.ceil(remaining / 1000) };

    const { rows: [user] } = await client.query(
      `SELECT id, matricule, nom_complet, role, password_hash, must_change_password, active
       FROM users_roles WHERE matricule = $1 FOR SHARE`,
      [matricule]
    );
    const valid = await bcrypt.compare(
      password,
      user?.password_hash || "$2a$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
    );
    if (!user || !valid) {
      const failures = (attempt.locked_until ? 0 : attempt.failures) + 1;
      const lock = failures >= LOGIN_FAILURE_LIMIT;
      await client.query(
        "UPDATE login_attempts SET failures = $1, locked_until = $2 WHERE matricule = $3",
        [failures, lock ? new Date(Date.now() + LOGIN_LOCK_MS) : null, matricule]
      );
      return { retryAfter: lock ? LOGIN_LOCK_MS / 1000 : 0 };
    }

    await client.query("UPDATE login_attempts SET failures = 0, locked_until = NULL WHERE matricule = $1", [matricule]);
    if (!user.active) return { disabled: true };
    await insertSession(client, user.id, token);
    return { user };
  });
}

app.post(
  "/api/login",
  rateLimit({
    windowMs: LOGIN_LOCK_MS, limit: 100, skipSuccessfulRequests: true,
    standardHeaders: "draft-8", legacyHeaders: false,
    message: { error: "Trop de tentatives de connexion depuis ce réseau. Réessayez plus tard." }
  }),
  async (request, response) => {
    const matricule =
      typeof request.body?.matricule === "string" ? request.body.matricule.trim().toUpperCase() : "";
    const password = typeof request.body?.password === "string" ? request.body.password : "";
    if (!validMatricule(matricule) || !password || password.length > 200) {
      throw httpError(400, "Matricule et mot de passe requis.");
    }

    const token = crypto.randomBytes(32).toString("base64url");
    const { retryAfter, user, disabled } = await attemptLogin(matricule, password, token);
    if (retryAfter) {
      return response.set("Retry-After", String(retryAfter)).status(429).json({
        error: "Trop de tentatives échouées. Connexion bloquée temporairement pour ce matricule.",
        retryAfter
      });
    }
    if (disabled) return response.status(403).json({
      code: "ACCOUNT_DISABLED",
      error: "Votre compte est désactivé. Contactez votre administrateur pour demander sa réactivation."
    });
    if (!user) throw httpError(401, "Matricule ou mot de passe incorrect.");

    setSessionCookie(response, token, SESSION_TTL_MS / 1000);
    response.json({ user: sessionUser(user) });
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
  response.json({ user: sessionUser(request.user) });
});

app.post("/api/password", authenticate, async (request, response) => {
  const { currentPassword, password } = request.body || {};
  if (!validPassword(password, request.user.matricule) || password === currentPassword) {
    throw httpError(400, "Choisissez un nouveau mot de passe différent, de 8 caractères minimum et de 72 octets maximum.");
  }
  if (typeof currentPassword !== "string" || currentPassword.length > 200) {
    throw httpError(400, "Mot de passe actuel requis.");
  }
  const { rows: [user] } = await pool.query("SELECT password_hash FROM users_roles WHERE id = $1", [request.user.id]);
  if (!user || !await bcrypt.compare(currentPassword, user.password_hash)) {
    throw httpError(400, "Mot de passe actuel incorrect.");
  }
  const hash = await bcrypt.hash(password, 12);
  const token = crypto.randomBytes(32).toString("base64url");
  const updatedUser = await transaction(async (client) => {
    const { rows: [updated] } = await client.query(
      `UPDATE users_roles SET password_hash = $1, must_change_password = FALSE
       WHERE id = $2 AND password_hash = $3 AND active
       RETURNING id, matricule, nom_complet, role, must_change_password`,
      [hash, request.user.id, user.password_hash]
    );
    if (!updated) throw httpError(409, "Le mot de passe a déjà été modifié. Reconnectez-vous.");
    await client.query("DELETE FROM user_sessions WHERE user_id = $1", [updated.id]);
    await insertSession(client, updated.id, token);
    return updated;
  });
  setSessionCookie(response, token, SESSION_TTL_MS / 1000);
  response.set("Cache-Control", "no-store").json({ user: sessionUser(updatedUser) });
});

function provisionalPassword(matricule, value) {
  if (value === undefined || value === "" || value === matricule) return matricule;
  if (!validPassword(value, matricule)) {
    throw httpError(400, "Le mot de passe personnalisé doit contenir au moins 8 caractères et au plus 72 octets.");
  }
  return value;
}

function canAssignRole(actor, role) {
  return QUALITY_ROLES.includes(role) || role === "administrateur" ||
    (actor === "super_admin" && role === "super_admin");
}

app.get("/api/users", authenticate, requireRole(...ADMIN_ROLES), async (request, response) => {
  const result = await pool.query(
    `SELECT ${USER_FIELDS} FROM users_roles ORDER BY nom_complet, matricule`
  );
  response.json({ users: result.rows });
});

app.get("/api/users/rh/:matricule", authenticate, requireRole(...ADMIN_ROLES), async (request, response) => {
  response.set("Cache-Control", "no-store");
  const matricule = request.params.matricule.trim().toUpperCase();
  if (!validMatricule(matricule)) throw httpError(400, "Saisissez un matricule valide.");
  const employee = await lookupEmployee(matricule);
  response.json({ employee });
});

app.post("/api/users", authenticate, requireRole(...ADMIN_ROLES), async (request, response) => {
  const { role = "qualite_couture", temporaryPassword } = request.body || {};
  const matricule = typeof request.body?.matricule === "string" ? request.body.matricule.trim().toUpperCase() : "";
  if (!validMatricule(matricule)) throw httpError(400, "Saisissez un matricule valide.");
  if (!canAssignRole(request.user.role, role)) throw httpError(403, "Vous ne pouvez pas attribuer ce rôle.");
  const password = provisionalPassword(matricule, temporaryPassword);
  if (role === "administrateur" && password === matricule) {
    throw httpError(400, "Choisissez un mot de passe provisoire différent du matricule pour ce compte administrateur.");
  }
  const existing = await pool.query("SELECT 1 FROM users_roles WHERE matricule = $1", [matricule]);
  if (existing.rowCount) throw httpError(409, "Ce matricule possède déjà un compte.");
  const { nom_complet, departement, poste } = await lookupEmployee(matricule);
  const hash = await bcrypt.hash(password, 12);
  const result = await pool.query(
    `INSERT INTO users_roles (matricule, nom_complet, departement, poste, role, password_hash, must_change_password)
     VALUES ($1, $2, $3, $4, $5, $6, TRUE) ON CONFLICT DO NOTHING RETURNING ${USER_FIELDS}`,
    [matricule, nom_complet.trim(), departement.trim(), poste.trim(), role, hash]
  );
  if (!result.rowCount) throw httpError(409, "Ce matricule possède déjà un compte.");
  response.status(201).json({ user: result.rows[0] });
});

app.patch("/api/users/:id/role", authenticate, requireRole(...ADMIN_ROLES), async (request, response) => {
  const { role } = request.body || {};
  if (!QUALITY_ROLES.includes(role)) throw httpError(403, "Sélectionnez un rôle métier.");
  if (!/^\d{1,18}$/.test(request.params.id)) throw httpError(400, "Identifiant de compte invalide.");
  const result = await pool.query(
    `UPDATE users_roles SET role = $1 WHERE id = $2 AND role = ANY($3::text[]) RETURNING ${USER_FIELDS}`,
    [role, request.params.id, [...QUALITY_ROLES, ...LEGACY_ROLES]]
  );
  if (!result.rowCount) throw httpError(404, "Compte métier introuvable.");
  response.json({ user: result.rows[0] });
});

app.post("/api/users/:id/reset-password", authenticate, requireRole("super_admin"), async (request, response) => {
  const { id } = request.params;
  if (!/^\d{1,18}$/.test(id)) throw httpError(400, "Identifiant de compte invalide.");
  const { rows: [account] } = await pool.query(
    "SELECT matricule FROM users_roles WHERE id = $1 AND role = ANY($2::text[])",
    [id, MANAGED_ROLES]
  );
  if (!account) throw httpError(404, "Compte introuvable ou protégé.");
  const temporaryPassword = provisionalPassword(account.matricule, request.body?.temporaryPassword);
  const hash = await bcrypt.hash(temporaryPassword, 12);
  await transaction(async (client) => {
    const result = await client.query(
      `UPDATE users_roles SET password_hash = $1, must_change_password = TRUE
       WHERE id = $2 AND role = ANY($3::text[])`,
      [hash, id, MANAGED_ROLES]
    );
    if (!result.rowCount) throw httpError(404, "Compte introuvable ou protégé.");
    await client.query("DELETE FROM user_sessions WHERE user_id = $1", [id]);
  });
  response.set("Cache-Control", "no-store").json({ temporaryPassword });
});

app.patch("/api/users/:id/status", authenticate, requireRole("super_admin"), async (request, response) => {
  const { active } = request.body || {};
  const { id } = request.params;
  if (!/^\d{1,18}$/.test(id) || typeof active !== "boolean") throw httpError(400, "Compte ou statut invalide.");
  if (id === request.user.id) throw httpError(403, "Vous ne pouvez pas modifier le statut de votre propre compte.");
  const updated = await transaction(async (client) => {
    const result = await client.query(
      `UPDATE users_roles SET active = $1 WHERE id = $2 AND role = ANY($3::text[]) RETURNING ${USER_FIELDS}`,
      [active, id, MANAGED_ROLES]
    );
    if (!result.rowCount) throw httpError(404, "Compte introuvable ou protégé.");
    if (!active) await client.query("DELETE FROM user_sessions WHERE user_id = $1", [id]);
    return result.rows[0];
  });
  response.json({ user: updated });
});

function ensureClaimAccess(user, claim) {
  if (user.role === "administrateur") return;
  const owner = user.role === "qualite_coupe" ? claim.pris_en_charge_par : claim.created_by;
  if (owner !== user.id) throw httpError(404, "Réclamation introuvable.");
}

async function insertClaimPhotos(client, id, photos, offset = 0) {
  for (const [index, photo] of photos.entries()) {
    const [header, base64] = photo.photo_url.split(",");
    await client.query(
      "INSERT INTO reclamation_photos (reclamation_id, position, mime_type, content, annotations_json) VALUES ($1,$2,$3,$4,$5)",
      [id, offset + index + 1, header.slice(5, -7), Buffer.from(base64, "base64"), JSON.stringify(photo.annotations_json || [])]
    );
  }
}

app.get(["/api/reclamations/:id/photo", "/api/reclamations/:id/photos/:position"], authenticate, requireRole(...CLAIM_VIEW_ROLES), async (request, response, next) => {
  try {
    const { id, position = "1" } = request.params;
    if (!/^\d{1,18}$/.test(id) || !/^(?:[1-9]|10)$/.test(position)) throw httpError(404, "Photo introuvable.");
    const { rows: [photo] } = await pool.query(
      `SELECT p.mime_type, p.content, r.photo_url
       FROM reclamations r
       LEFT JOIN reclamation_photos p ON p.reclamation_id = r.id AND p.position = $3
       WHERE r.id = $1 AND ${claimScope(request.user, "$2")}`,
      [id, request.user.id, position]
    );
    response.set("Cache-Control", "private, no-store");
    if (photo?.content) return response.type(photo.mime_type).send(photo.content);
    const embedded = position === "1" && /^data:image\/(jpeg|png|webp);base64,(.+)$/.exec(photo?.photo_url || "");
    if (embedded) return response.type(`image/${embedded[1]}`).send(Buffer.from(embedded[2], "base64"));
    throw httpError(404, "Photo introuvable.");
  } catch (error) {
    next(error);
  }
});

app.get("/api/defects", authenticate, requireRole(...CLAIM_VIEW_ROLES, "super_admin"), async (_request, response) => {
  response.json(await readDefectCatalog());
});

app.post("/api/defects", authenticate, requireRole(...ADMIN_ROLES), saveDefect);
app.patch("/api/defects/:code", authenticate, requireRole(...ADMIN_ROLES), saveDefect);

async function saveDefect(request, response) {
  const { code: newCode, group, label, reaction = "" } = request.body || {};
  const code = request.params.code ?? (typeof newCode === "string" ? newCode.trim().toUpperCase() : "");
  if (!isChoice(group, ["Matière", "Coupe"])) throw httpError(400, "Sélectionnez la famille Matière ou Coupe.");
  if (!isDefectCode(code) || !isText(label, 200) ||
      typeof reaction !== "string" || reaction.length > 500) {
    throw httpError(400, "Vérifiez le code, le libellé et la réaction du défaut.");
  }
  const values = [code, group, label.trim(), reaction.trim()];
  if (request.params.code) {
    const result = await pool.query(
      'UPDATE defect_catalog SET "group" = $2, label = $3, reaction = $4 WHERE code = $1 AND active', values
    );
    if (!result.rowCount) throw httpError(404, "Défaut introuvable.");
    return response.status(204).end();
  }
  const result = await pool.query(
    'INSERT INTO defect_catalog (code, "group", label, reaction) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING', values
  );
  if (!result.rowCount) throw httpError(409, "Ce code de défaut est déjà utilisé.");
  response.status(201).json({ code });
}

app.delete("/api/defects/:code", authenticate, requireRole(...ADMIN_ROLES), async (request, response) => {
  const result = await pool.query(
    "UPDATE defect_catalog SET active = FALSE WHERE code = $1 AND active", [request.params.code]);
  if (!result.rowCount) throw httpError(404, "Défaut introuvable.");
  response.status(204).end();
});

app.get("/api/state", authenticate, requireRole(...CLAIM_VIEW_ROLES), async (request, response, next) => {
  try {
    response.json(await queryState(request.user));
  } catch (error) {
    next(error);
  }
});

async function applyDailyCriticality(client, claimId, claim, user) {
  const context = [claim.projet, claim.type_coiffe, claim.version, claim.ligne, claim.equipe, claim.code_defaut];
  const { rows: [{ day }] } = await client.query(
    "SELECT (date_emission AT TIME ZONE 'Africa/Tunis')::date::text AS day FROM reclamations WHERE id = $1", [claimId]
  );
  const key = JSON.stringify(context);
  await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [JSON.stringify([day, ...context])]);

  const { rows: [{ count }] } = await client.query(
    `SELECT COUNT(*)::int AS count FROM reclamations r
     WHERE (projet, type_coiffe, version, ligne, equipe) = ($1,$2,$3,$4,$5)
       AND ${claimDefectKey} = $6
       AND date_emission >= ($7::date::timestamp AT TIME ZONE 'Africa/Tunis')
       AND date_emission < (($7::date + 1)::timestamp AT TIME ZONE 'Africa/Tunis')`, [...context, day]
  );
  if (count < 4) return;

  const changed = await client.query(
    `UPDATE reclamations r SET criticite = 'critique'
     WHERE (projet, type_coiffe, version, ligne, equipe) = ($1,$2,$3,$4,$5)
       AND ${claimDefectKey} = $6 AND criticite <> 'critique' AND statut <> 'Clôturée'
       AND date_emission >= ($7::date::timestamp AT TIME ZONE 'Africa/Tunis')
       AND date_emission < (($7::date + 1)::timestamp AT TIME ZONE 'Africa/Tunis')
     RETURNING r.id`, [...context, day]
  );
  await client.query(
    `INSERT INTO critical_claim_alerts (claim_id, local_day, match_key, occurrence_count)
     VALUES ($1,$2,$3,$4) ON CONFLICT (local_day, match_key) DO UPDATE
     SET occurrence_count = EXCLUDED.occurrence_count`, [claimId, day, key, count]
  );
  if (changed.rowCount) await recordActivity(client, user, "claim.auto_critical", {
    claimId, details: { Occurrences: count, "Dossiers passés en critique": changed.rowCount }
  });
}

app.get("/api/critical-claim-alerts/next", authenticate, requireRole("administrateur"), async (request, response) => {
  const { rows: alerts } = await pool.query(
    `SELECT a.id, a.claim_id, a.local_day::text, a.occurrence_count, r.projet, r.categorie, r.code_defaut,
            (COUNT(*) OVER ())::int AS unread_count
     FROM critical_claim_alerts a JOIN reclamations r ON r.id = a.claim_id
     WHERE NOT EXISTS (SELECT 1 FROM critical_claim_alert_receipts ar WHERE ar.alert_id = a.id AND ar.user_id = $1)
     ORDER BY a.id LIMIT 50`, [request.user.id]
  );
  response.set("Cache-Control", "no-store").json({ alert: alerts[0] ?? null, alerts, unread: alerts[0]?.unread_count ?? 0 });
});

app.post("/api/critical-claim-alerts/:id/ack", authenticate, requireRole("administrateur"), async (request, response) => {
  const { id } = request.params;
  if (!/^[1-9]\d{0,17}$/.test(id)) throw httpError(404, "Alerte introuvable.");
  await pool.query(
    `INSERT INTO critical_claim_alert_receipts (alert_id, user_id)
     SELECT id, $2 FROM critical_claim_alerts WHERE id = $1 ON CONFLICT DO NOTHING`, [id, request.user.id]
  );
  response.status(204).end();
});

app.get("/api/reclamations/occurrence-count", authenticate, requireRole("qualite_couture", "emetteur"), async (request, response) => {
  const context = request.query;
  if (!validateClaimContext(context) || !isDefectCode(context.code_defaut)) {
    throw httpError(400, "Contexte de réclamation invalide.");
  }
  const { projet, type_coiffe, version, ligne, equipe, code_defaut } = context;
  const { rows: [result] } = await pool.query(
    `SELECT COUNT(*)::int AS count FROM reclamations r
     WHERE (projet, type_coiffe, version, ligne, equipe) = ($1,$2,$3,$4,$5)
       AND ${claimDefectKey} = $6`, [projet, type_coiffe, version, ligne, equipe, code_defaut]
  );
  response.set("Cache-Control", "no-store").json(result);
});

app.post("/api/reclamations", authenticate, requireRole("qualite_couture", "emetteur"), parsePhotoJson, async (request, response, next) => {
  try {
    if (!validateClaim(request.body, isDefectCode)) throw httpError(400, "Les champs de la réclamation sont invalides.");
    const claim = request.body;
    const result = await transaction(async (client) => {
      const { rows: [defect] } = await client.query(
        'SELECT code, "group", label, reaction FROM defect_catalog WHERE code = $1 AND active FOR SHARE',
        [claim.code_defaut]
      );
      if (!defect) throw httpError(400, "Ce défaut n’est plus disponible dans le catalogue.");
      const inserted = await client.query(
        `INSERT INTO reclamations (
          projet, type_coiffe, version, ligne, equipe, detecte_par, heure_detection,
          type_defaut, categorie, quantite_initiale, photo_url, annotations_json, commentaires, created_by, code_defaut, criticite, defect_reaction
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id, date_emission`,
        [
          claim.projet,
          claim.type_coiffe,
          claim.version,
          claim.ligne,
          claim.equipe,
          `${request.user.nom_complet} (${request.user.matricule})`,
          claim.heure_detection,
          defect.group,
          defect.label,
          claim.quantite_initiale,
          null,
          JSON.stringify(claim.annotations_json || []),
          claim.commentaires || "",
          request.user.id,
          defect.code,
          claim.criticite ?? "normale",
          defect.reaction
        ]
      );
      const row = inserted.rows[0];
      await client.query(
        `INSERT INTO occurrences_log (reclamation_id, date_heure, source, quantite, created_by)
         VALUES ($1, $2, 'Couture', $3, $4)`,
        [row.id, row.date_emission, claim.quantite_initiale, request.user.id]
      );
      const photos = claim.photos ?? (claim.photo_url ? [claim] : []);
      await insertClaimPhotos(client, row.id, photos);
      await recordActivity(client, request.user, "claim.create", { claimId: row.id, details: { Projet: claim.projet, Défaut: defect.code, Photos: photos.length } });
      await applyDailyCriticality(client, row.id, claim, request.user);
      return row;
    });
    response.status(201).json({ id: result.id, date_emission: result.date_emission });
  } catch (error) {
    next(error);
  }
});

app.post("/api/reclamations/:id/photos", authenticate, requireRole("qualite_couture", "emetteur"), parsePhotoJson, async (request, response, next) => {
  try {
    const { id } = request.params;
    const { photos } = request.body || {};
    if (!/^\d{1,18}$/.test(id)) throw httpError(404, "Réclamation introuvable.");
    if (!validatePhotos(photos) || !photos.length) throw httpError(400, "Les photos sont invalides.");
    await transaction(async client => {
      const { rows: [claim] } = await client.query(
        "SELECT statut FROM reclamations WHERE id = $1 AND created_by = $2 FOR UPDATE", [id, request.user.id]
      );
      if (!claim) throw httpError(404, "Réclamation introuvable.");
      if (claim.statut === "Clôturée") throw httpError(409, "Cette réclamation est clôturée et en lecture seule.");
      const { rows: [last] } = await client.query(
        "SELECT COALESCE(MAX(position), 0) AS position FROM reclamation_photos WHERE reclamation_id = $1", [id]
      );
      if (last.position + photos.length > MAX_CLAIM_PHOTOS) throw httpError(400, `Une réclamation peut contenir jusqu’à ${MAX_CLAIM_PHOTOS} photos.`);
      await insertClaimPhotos(client, id, photos, last.position);
      await recordActivity(client, request.user, "claim.photos", { claimId: id, details: { Photos: photos.length } });
    });
    response.status(204).end();
  } catch (error) {
    next(error);
  }
});

app.post(
  "/api/reclamations/:id/accept",
  authenticate,
  requireRole(...CUTTING_ROLES),
  async (request, response, next) => {
    try {
      const { assigneeId, previousAssigneeId } = request.body || {};
      const { id } = request.params;
      if (!/^[1-9]\d{0,17}$/.test(id)) throw httpError(404, "Réclamation introuvable.");
      if (assigneeId !== undefined || previousAssigneeId !== undefined) {
        if (request.user.role !== "administrateur") throw httpError(403, "Seul un administrateur peut affecter cette réclamation.");
        if (typeof assigneeId !== "string" || !/^[1-9]\d{0,17}$/.test(assigneeId) ||
            (previousAssigneeId !== undefined && (typeof previousAssigneeId !== "string" || !/^[1-9]\d{0,17}$/.test(previousAssigneeId)))) {
          throw httpError(400, "Sélectionnez un destinataire valide.");
        }
      }
      await transaction(async client => {
        const { rows: [claim] } = await client.query(
          "SELECT statut, pris_en_charge_par FROM reclamations WHERE id = $1 FOR UPDATE", [id]
        );
        if (!claim) throw httpError(404, "Réclamation introuvable.");
        const current = claim.pris_en_charge_par;
        if (claim.statut === "Clôturée" || current !== (previousAssigneeId ?? null)) {
          throw httpError(409, "Cette réclamation n’est plus disponible pour cette affectation.");
        }
        const recipient = assigneeId ?? request.user.id;
        if (recipient === current) return;
        const delegated = recipient !== request.user.id;
        const owner = delegated
          ? (await client.query(
            "SELECT matricule, nom_complet FROM users_roles WHERE id = $1 AND role = 'qualite_coupe' AND active FOR SHARE",
            [recipient]
          )).rows[0]
          : request.user;
        if (!owner) throw httpError(400, "Sélectionnez un compte Qualité Coupe actif.");
        await client.query(
          "UPDATE reclamations SET statut = 'Prise en charge', pris_en_charge_par = $2, pris_en_charge_le = clock_timestamp() WHERE id = $1",
          [id, recipient]
        );
        if (delegated) await notifyClaim(client, recipient, id, "claim_assigned");
        await recordActivity(client, request.user, current ? "claim.reassign" : delegated ? "claim.assign" : "claim.accept", {
          claimId: id, details: { Responsable: `${owner.nom_complet} (${owner.matricule})` }
        });
      });
      response.status(204).end();
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  "/api/reclamations/:id/occurrences",
  authenticate,
  requireRole("qualite_couture", "emetteur", ...CUTTING_ROLES),
  async (request, response, next) => {
    try {
      const { source, quantite, date_heure: dateValue } = request.body || {};
      const date = parseDate(dateValue);
      const authorizedSource =
        (["qualite_couture", "emetteur"].includes(request.user.role) && source === "Couture") ||
        (CUTTING_ROLES.includes(request.user.role) && ["Contrôle Coupe", "Autocontrôle Coupe"].includes(source));
      if (!authorizedSource) throw httpError(403, "Cette source de relevé n’est pas autorisée pour votre profil.");
      if (!Number.isSafeInteger(quantite) || quantite < 0 || quantite > 2_147_483_647 || !date) {
        throw httpError(400, "Quantité et date/heure valides requises.");
      }
      const inserted = await transaction(async (client) => {
        const { rows: [claim] } = await client.query(
          "SELECT statut, created_by, pris_en_charge_par, criticite FROM reclamations WHERE id = $1 FOR UPDATE",
          [request.params.id]
        );
        if (!claim) throw httpError(404, "Réclamation introuvable.");
        ensureClaimAccess(request.user, claim);
        if (claim.statut === "Clôturée") throw httpError(409, "La réclamation est clôturée.");
        const added = await client.query(
          `INSERT INTO occurrences_log (reclamation_id, date_heure, source, quantite, created_by)
           VALUES ($1, $2, $3, $4, $5) RETURNING id`,
          [request.params.id, date, source, quantite, request.user.id]
        );
        await recordActivity(client, request.user, "claim.occurrence", { claimId: request.params.id, subject: added.rows[0].id, details: { Source: source, Quantité: quantite, Relevé: date.toISOString() } });
        // Creation always inserts the initial reading in the same transaction as its claim.
        const { rows: [{ count: addedCount }] } = await client.query(
          "SELECT GREATEST(COUNT(*) - 1, 0)::int AS count FROM occurrences_log WHERE reclamation_id = $1",
          [request.params.id]
        );
        const becameCritical = addedCount >= 3 && claim.criticite !== "critique";
        if (becameCritical) {
          await client.query("UPDATE reclamations SET criticite = 'critique' WHERE id = $1", [request.params.id]);
          await recordActivity(client, request.user, "claim.auto_critical", {
            claimId: request.params.id, details: { Motif: "Seuil de trois nouveaux relevés", "Relevés ajoutés": addedCount }
          });
        }
        const details = { addedCount, source, quantity: quantite, becameCritical, critical: becameCritical || claim.criticite === "critique" };
        await client.query(
          `INSERT INTO claim_notifications (recipient_id, claim_id, kind, details)
           SELECT id, $1::bigint, 'occurrence_added', $2::jsonb FROM users_roles
           WHERE active AND (role = 'administrateur' OR id = $3)`,
          [request.params.id, JSON.stringify(details), claim.pris_en_charge_par]
        );
        return added;
      });
      response.status(201).json({ id: inserted.rows[0].id });
    } catch (error) {
      next(error);
    }
  }
);

app.get("/api/action-pilots", authenticate, requireRole(...CUTTING_ROLES), async (_request, response) => {
  const { rows } = await pool.query(
    `SELECT id, nom_complet, matricule FROM users_roles
     WHERE active AND role = ANY($1::text[])
     ORDER BY nom_complet, matricule`, [CUTTING_ROLES]
  );
  response.json({ pilots: rows });
});

async function resolveActionPilot(client, piloteId) {
  const { rows: [pilot] } = await client.query(
    `SELECT id, nom_complet, matricule FROM users_roles
     WHERE id = $1 AND active AND role = ANY($2::text[]) FOR SHARE`,
    [piloteId, CUTTING_ROLES]
  );
  if (!pilot) throw httpError(400, "Sélectionnez un compte Qualité Coupe ou Administrateur actif.");
  return pilot;
}

app.post(
  "/api/reclamations/:id/actions",
  authenticate,
  requireRole(...CUTTING_ROLES),
  async (request, response, next) => {
    try {
      const { type, description, piloteId, date_mise_en_place: dateValue } = request.body || {};
      const date = parseDate(dateValue);
      if (!isChoice(type, ACTION_TYPES) || !isText(description, 3000) || typeof piloteId !== "string" || !/^[1-9]\d{0,17}$/.test(piloteId) || !date) {
        throw httpError(400, "Type, description, pilote et date/heure valides requis.");
      }
      const inserted = await transaction(async (client) => {
        const claim = await client.query(
          "SELECT statut, created_by, pris_en_charge_par, treatment_submitted_at FROM reclamations WHERE id = $1 FOR UPDATE",
          [request.params.id]
        );
        if (!claim.rowCount) throw httpError(404, "Réclamation introuvable.");
        ensureClaimAccess(request.user, claim.rows[0]);
        if (claim.rows[0].statut !== "Prise en charge") {
          throw httpError(409, "La réclamation doit d’abord être prise en charge.");
        }
        if (claim.rows[0].treatment_submitted_at) throw httpError(409, "La réclamation est en attente de validation.");
        const pilot = await resolveActionPilot(client, piloteId);
        const added = await client.query(
          `INSERT INTO actions_capa (reclamation_id, type_action, description, responsable, responsable_id, date_mise_en_place, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
          [request.params.id, type, description.trim(), `${pilot.nom_complet} (${pilot.matricule})`, pilot.id, date, request.user.id]
        );
        await recordActivity(client, request.user, "action.create", { claimId: request.params.id, subject: added.rows[0].id, details: { Type: type, Pilote: pilot.matricule } });
        return added;
      });
      response.status(201).json({ id: inserted.rows[0].id });
    } catch (error) {
      next(error);
    }
  }
);

async function lockManagedAction(client, id, user) {
  const { action, claim } = await lockActionAndClaim(client, id);
  ensureClaimAccess(user, claim);
  if (action.statut !== "Planifiée" || claim.statut === "Clôturée" || claim.treatment_submitted_at) {
    throw httpError(409, "Seule une action planifiée sur une réclamation ouverte peut être modifiée ou supprimée.");
  }
  return action;
}

app.patch("/api/actions/:id", authenticate, requireRole(...CUTTING_ROLES), async (request, response) => {
  const { type, description, piloteId, date_mise_en_place } = request.body || {};
  const date = parseDate(date_mise_en_place);
  if (!isChoice(type, ACTION_TYPES) || !isText(description, 3000) || !date ||
      (piloteId !== undefined && (typeof piloteId !== "string" || !/^[1-9]\d{0,17}$/.test(piloteId)))) {
    throw httpError(400, "Type, description, pilote et date/heure valides requis.");
  }
  const { id } = request.params;
  await transaction(async client => {
    const action = await lockManagedAction(client, id, request.user);
    let pilotId = action.responsable_id;
    let pilotName = action.responsable;
    if (piloteId && piloteId !== pilotId) {
      const pilot = await resolveActionPilot(client, piloteId);
      pilotId = pilot.id;
      pilotName = `${pilot.nom_complet} (${pilot.matricule})`;
    }
    await client.query(
      `UPDATE actions_capa SET type_action = $2, description = $3, responsable = $4,
         responsable_id = $5, date_mise_en_place = $6 WHERE id = $1`,
      [id, type, description.trim(), pilotName, pilotId, date]
    );
    await recordActivity(client, request.user, "action.edit", {
      claimId: action.reclamation_id, subject: id, details: { Type: type, Pilote: pilotName }
    });
  });
  response.status(204).end();
});

app.delete("/api/actions/:id", authenticate, requireRole(...CUTTING_ROLES), async (request, response) => {
  const { id } = request.params;
  await transaction(async client => {
    const action = await lockManagedAction(client, id, request.user);
    await client.query("DELETE FROM actions_capa WHERE id = $1", [id]);
    await recordActivity(client, request.user, "action.delete", { claimId: action.reclamation_id, subject: id, details: { Type: action.type_action, Pilote: action.responsable } });
  });
  response.status(204).end();
});

app.patch(
  "/api/actions/:id/status",
  authenticate,
  requireRole(...CUTTING_ROLES),
  async (request, response, next) => {
    try {
      const { statut } = request.body || {};
      if (!isChoice(statut, ACTION_STATUSES)) throw httpError(400, "Statut d’action invalide.");
      const updated = await transaction(async (client) => {
        const { action: current, claim } = await lockActionAndClaim(client, request.params.id);
        if (current.responsable_id !== request.user.id) ensureClaimAccess(request.user, claim);
        const nextStatus = { Planifiée: "En cours", "En cours": "Implémentée" }[current.statut];
        if (claim.statut === "Clôturée" || claim.treatment_submitted_at || statut !== nextStatus) {
          throw httpError(409, "Le statut doit avancer d’une seule étape sur une réclamation ouverte en traitement.");
        }
        const changed = await client.query(
          "UPDATE actions_capa SET statut = $1 WHERE id = $2 RETURNING id",
          [statut, request.params.id]
        );
        await recordActivity(client, request.user, "action.status", { claimId: current.reclamation_id, subject: request.params.id, details: { Avant: current.statut, Après: statut } });
        return changed;
      });
      response.status(200).json({ id: updated.rows[0].id });
    } catch (error) {
      next(error);
    }
  }
);

async function lockActionAndClaim(client, id) {
  if (!/^[1-9]\d{0,17}$/.test(id)) throw httpError(404, "Action introuvable.");
  const { rows: [claim] } = await client.query(
    `SELECT id, statut, created_by, pris_en_charge_par, treatment_submitted_at
     FROM reclamations WHERE id = (SELECT reclamation_id FROM actions_capa WHERE id = $1) FOR UPDATE`, [id]
  );
  if (!claim) throw httpError(404, "Action introuvable.");
  const { rows: [action] } = await client.query(
    `SELECT id, reclamation_id, statut, efficace, description, type_action, responsable_id, responsable
     FROM actions_capa WHERE id = $1 FOR UPDATE`, [id]
  );
  if (!action) throw httpError(404, "Action introuvable.");
  return { action, claim };
}

async function notifyClaim(client, recipientId, claimId, kind, description = null) {
  await client.query(
    "INSERT INTO claim_notifications (recipient_id, claim_id, kind, action_description) VALUES ($1,$2,$3,$4)",
    [recipientId, claimId, kind, description]
  );
}

app.get("/api/claim-notifications/next", authenticate, requireRole(...CLAIM_VIEW_ROLES), async (request, response) => {
  const { rows: notifications } = await pool.query(
    `SELECT id, claim_id, kind, action_description, details, (COUNT(*) OVER ())::int AS unread_count FROM claim_notifications n
     WHERE n.recipient_id = $1 AND n.seen_at IS NULL AND (
       n.kind <> 'claim_assigned' OR (
         EXISTS (SELECT 1 FROM reclamations r WHERE r.id = n.claim_id
                 AND r.pris_en_charge_par = n.recipient_id AND r.statut <> 'Clôturée')
         AND n.id = (SELECT MAX(latest.id) FROM claim_notifications latest
                     WHERE latest.claim_id = n.claim_id AND latest.kind = 'claim_assigned')
       )
     ) ORDER BY n.id LIMIT 50`, [request.user.id]
  );
  response.set("Cache-Control", "no-store").json({ notification: notifications[0] ?? null, notifications, unread: notifications[0]?.unread_count ?? 0 });
});

app.post("/api/claim-notifications/:id/ack", authenticate, requireRole(...CLAIM_VIEW_ROLES), async (request, response) => {
  const { id } = request.params;
  if (!/^[1-9]\d{0,17}$/.test(id)) throw httpError(404, "Notification introuvable.");
  await pool.query(
    "UPDATE claim_notifications SET seen_at = clock_timestamp() WHERE id = $1 AND recipient_id = $2 AND seen_at IS NULL",
    [id, request.user.id]
  );
  response.status(204).end();
});

app.post("/api/reclamations/:id/submit-treatment", authenticate, requireRole(...CUTTING_ROLES), async (request, response) => {
  const { id } = request.params;
  if (!/^[1-9]\d{0,17}$/.test(id)) throw httpError(404, "Réclamation introuvable.");
  await transaction(async client => {
    const { rows: [claim] } = await client.query(
      "SELECT statut, created_by, pris_en_charge_par, treatment_submitted_at FROM reclamations WHERE id = $1 FOR UPDATE", [id]
    );
    if (!claim || claim.pris_en_charge_par !== request.user.id) {
      throw httpError(403, "Seul le responsable de la prise en charge peut confirmer le traitement.");
    }
    if (claim.statut !== "Prise en charge" || claim.treatment_submitted_at) {
      throw httpError(409, "Le dossier doit être en cours de traitement.");
    }
    const { rows: [{ complete }] } = await client.query(
      "SELECT COALESCE(BOOL_AND(statut = 'Implémentée'), FALSE) AS complete FROM actions_capa WHERE reclamation_id = $1", [id]
    );
    if (!complete) throw httpError(409, "Toutes les actions doivent être implémentées avant l’envoi à l’émetteur.");
    await client.query("UPDATE reclamations SET treatment_submitted_at = clock_timestamp() WHERE id = $1", [id]);
    await notifyClaim(client, claim.created_by, id, "review_requested");
    await recordActivity(client, request.user, "claim.submit_treatment", { claimId: id });
  });
  response.status(204).end();
});

app.post("/api/actions/:id/evaluate", authenticate, requireRole("qualite_couture", "emetteur"), async (request, response) => {
  const { effective } = request.body || {};
  if (typeof effective !== "boolean") throw httpError(400, "Sélectionnez un verdict pour cette action.");
  await transaction(async client => {
    const { action, claim } = await lockActionAndClaim(client, request.params.id);
    ensureClaimAccess(request.user, claim);
    if (claim.statut !== "Prise en charge" || !claim.treatment_submitted_at || action.statut !== "Implémentée" || action.efficace) {
      throw httpError(409, "Cette action n’est pas en attente d’évaluation.");
    }
    if (!effective) {
      await client.query("UPDATE actions_capa SET statut = 'En cours' WHERE id = $1", [action.id]);
      await client.query("UPDATE reclamations SET treatment_submitted_at = NULL WHERE id = $1", [claim.id]);
      await notifyClaim(client, claim.pris_en_charge_par, claim.id, "action_rejected", action.description);
      await recordActivity(client, request.user, "action.reject", { claimId: claim.id, subject: action.id });
      return;
    }
    await client.query("UPDATE actions_capa SET efficace = TRUE WHERE id = $1", [action.id]);
    await recordActivity(client, request.user, "action.evaluate", { claimId: claim.id, subject: action.id });
    const closed = await client.query(
      `UPDATE reclamations SET statut = 'Clôturée', treatment_submitted_at = NULL WHERE id = $1 AND NOT EXISTS (
         SELECT 1 FROM actions_capa WHERE reclamation_id = $1 AND NOT efficace
       )`, [claim.id]
    );
    if (closed.rowCount) {
      await notifyClaim(client, claim.pris_en_charge_par, claim.id, "claim_closed");
      await recordActivity(client, request.user, "claim.close", { claimId: claim.id });
    }
  });
  response.status(204).end();
});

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
      await transaction(async client => {
        const { action, claim } = await lockActionAndClaim(client, request.params.id);
        ensureClaimAccess(request.user, claim);
        if (claim.statut === "Clôturée") throw httpError(409, "Cette réclamation est clôturée et en lecture seule.");
        if (action.type_action !== "Corrective" || action.statut !== "Implémentée") {
          throw httpError(404, "Action corrective implémentée introuvable.");
        }
        await client.query(
          `INSERT INTO audit_checks (action_id, conforme, observation, created_by)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (action_id) DO UPDATE
           SET conforme = EXCLUDED.conforme, observation = EXCLUDED.observation,
               date_audit = NOW(), created_by = EXCLUDED.created_by`,
          [action.id, conf === "" ? null : conf === "Conforme", obs, request.user.id]
        );
        await recordActivity(client, request.user, "audit.update", {
          claimId: claim.id, subject: action.id, details: { Verdict: conf || "Sans verdict" }
        });
      });
      response.status(204).end();
    } catch (error) {
      next(error);
    }
  }
);

const ACTIVITY_LABELS = {
  "claim.create": "Création de réclamation",
  "claim.auto_critical": "Passage automatique en criticité critique",
  "claim.accept": "Prise en charge de réclamation",
  "claim.assign": "Affectation de réclamation",
  "claim.reassign": "Réaffectation de réclamation",
  "claim.photos": "Ajout de photos",
  "claim.occurrence": "Ajout de relevé d’occurrence",
  "claim.close": "Clôture de réclamation",
  "claim.submit_treatment": "Envoi du traitement à l’émetteur",
  "action.create": "Ajout d’action",
  "action.edit": "Modification d’action",
  "action.delete": "Suppression d’action",
  "action.status": "Changement de statut d’action",
  "action.evaluate": "Validation d’efficacité",
  "action.reject": "Action jugée non efficace",
  "audit.update": "Enregistrement d’un constat d’audit terrain",
  "export.pdf": "Préparation d’un export PDF"
};

app.get("/api/activity", authenticate, requireRole(...ADMIN_ROLES), async (request, response) => {
  const { from, to, actor = "", type = "", before } = request.query;
  const start = from === undefined ? null : parseDate(from);
  const end = to === undefined ? null : parseDate(to);
  if ((from !== undefined && !start) || (to !== undefined && !end) || (start && end && start > end) ||
      typeof actor !== "string" || actor.length > 100 ||
      (typeof type !== "string" || (type !== "" && !Object.hasOwn(ACTIVITY_LABELS, type))) ||
      (before !== undefined && (typeof before !== "string" || !/^[1-9]\d{0,17}$/.test(before)))) {
    throw httpError(400, "Filtres du journal invalides.");
  }
  const { rows } = await pool.query(
    `SELECT id, occurred_at, actor_name, actor_matricule, host(actor_ip) AS actor_ip, event_type, claim_id, subject, details
     FROM activity_log
     WHERE ($1::timestamptz IS NULL OR occurred_at >= $1)
       AND ($2::timestamptz IS NULL OR occurred_at <= $2)
       AND ($3::text = '' OR strpos(lower(actor_name || ' ' || actor_matricule), lower($3)) > 0)
       AND ($4::text = '' OR event_type = $4)
       AND event_type = ANY($6::text[])
       AND ($5::bigint IS NULL OR (occurred_at,id) <
         (SELECT occurred_at,id FROM activity_log WHERE id = $5))
     ORDER BY occurred_at DESC, id DESC LIMIT 51`,
    [start, end, actor.trim(), type, before ?? null, Object.keys(ACTIVITY_LABELS)]
  );
  const entries = rows.slice(0, 50);
  response.set("Cache-Control", "no-store").json({
    entries, types: ACTIVITY_LABELS, next: rows.length > 50 ? entries.at(-1).id : null
  });
});

app.post("/api/activity/pdf-export", authenticate, requireRole(...CUTTING_ROLES), async (request, response) => {
  const { claimId, project } = request.body || {};
  if (claimId != null && (typeof claimId !== "string" || !/^[1-9]\d{0,17}$/.test(claimId))) {
    throw httpError(400, "Réclamation invalide.");
  }
  if (project != null && (typeof project !== "string" || !isText(project, 100))) {
    throw httpError(400, "Projet invalide.");
  }
  if (request.user.role !== "administrateur" && (claimId == null || project != null)) {
    throw httpError(403, "Vous pouvez exporter uniquement vos réclamations prises en charge.");
  }
  if (claimId != null) {
    const { rows: [claim] } = await pool.query("SELECT pris_en_charge_par FROM reclamations WHERE id = $1", [claimId]);
    if (!claim) throw httpError(404, "Réclamation introuvable.");
    ensureClaimAccess(request.user, claim);
  }
  await recordActivity(pool, request.user, "export.pdf", {
    claimId, details: project ? { Projet: project } : { Périmètre: claimId ? "Dossier individuel" : "Liste des réclamations" }
  });
  response.status(204).end();
});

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
