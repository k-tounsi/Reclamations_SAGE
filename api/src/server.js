const crypto = require("node:crypto");
const fs = require("node:fs/promises");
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
    request.user = result.rows[0];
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

async function queryState(user) {
  const scope = claimScope(user);
  const visibleIds = `SELECT id FROM reclamations WHERE ${scope}`;
  const owner = [user.id];
  const [claims, occurrences, actions, audits, catalog] = await Promise.all([
    pool.query(
      `SELECT id, projet, type_coiffe, version, ligne, equipe, detecte_par,
              to_char(heure_detection, 'HH24:MI') AS heure_detection,
              date_emission, type_defaut, categorie, code_defaut, quantite_initiale, criticite, defect_reaction,
              r.photo_url IS NOT NULL AS legacy_photo, r.annotations_json, commentaires, statut,
              pris_en_charge_par IS NOT NULL AS assigned, pris_en_charge_par AS owner_id,
              (SELECT nom_complet FROM users_roles WHERE id = r.pris_en_charge_par) AS assignee_name,
              COALESCE((SELECT jsonb_agg(jsonb_build_object(
                'position', p.position, 'annotations_json', p.annotations_json
              ) ORDER BY p.position) FROM reclamation_photos p WHERE p.reclamation_id = r.id), '[]') AS photos
       FROM reclamations r WHERE ${scope} ORDER BY id`, owner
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
  return QUALITY_ROLES.includes(role) || (actor === "super_admin" && ADMIN_ROLES.includes(role));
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

app.patch("/api/users/:id/role", authenticate, requireRole("super_admin"), async (request, response) => {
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
  if (!isDefectCode(code) || !isText(group, 100) || !isText(label, 200) ||
      typeof reaction !== "string" || reaction.length > 500) {
    throw httpError(400, "Vérifiez le code, la famille, le libellé et la réaction du défaut.");
  }
  const values = [code, group.trim(), label.trim(), reaction.trim()];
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
  const result = await pool.query("UPDATE defect_catalog SET active = FALSE WHERE code = $1 AND active", [request.params.code]);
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
      const { rowCount } = await client.query(
        "SELECT id FROM reclamations WHERE id = $1 AND created_by = $2 FOR UPDATE", [id, request.user.id]
      );
      if (!rowCount) throw httpError(404, "Réclamation introuvable.");
      const { rows: [last] } = await client.query(
        "SELECT COALESCE(MAX(position), 0) AS position FROM reclamation_photos WHERE reclamation_id = $1", [id]
      );
      if (last.position + photos.length > MAX_CLAIM_PHOTOS) throw httpError(400, `Une réclamation peut contenir jusqu’à ${MAX_CLAIM_PHOTOS} photos.`);
      await insertClaimPhotos(client, id, photos, last.position);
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
      const { assigneeId } = request.body || {};
      if (assigneeId !== undefined) {
        if (request.user.role !== "administrateur") throw httpError(403, "Seul un administrateur peut affecter cette réclamation.");
        if (typeof assigneeId !== "string" || !/^[1-9]\d{0,17}$/.test(assigneeId)) {
          throw httpError(400, "Sélectionnez un destinataire valide.");
        }
      }
      await transaction(async client => {
        const recipient = assigneeId ?? request.user.id;
        if (String(recipient) !== String(request.user.id)) {
          const eligible = await client.query(
            "SELECT id FROM users_roles WHERE id = $1 AND role = 'qualite_coupe' AND active FOR SHARE",
            [recipient]
          );
          if (!eligible.rowCount) throw httpError(400, "Sélectionnez un compte Qualité Coupe actif.");
        }
        const result = await client.query(
          `UPDATE reclamations SET statut = 'Prise en charge', pris_en_charge_par = $2
           WHERE id = $1 AND pris_en_charge_par IS NULL
             AND statut IN ('Nouvelle', 'Prise en charge') RETURNING id`,
          [request.params.id, recipient]
        );
        if (!result.rowCount) throw httpError(409, "Cette réclamation n’est plus disponible.");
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
  requireRole("qualite_couture", ...CUTTING_ROLES),
  async (request, response, next) => {
    try {
      const { source, quantite, date_heure: dateValue } = request.body || {};
      const date = parseDate(dateValue);
      const authorizedSource =
        (request.user.role === "qualite_couture" && source === "Couture") ||
        (CUTTING_ROLES.includes(request.user.role) && ["Contrôle Coupe", "Autocontrôle Coupe"].includes(source));
      if (!authorizedSource) throw httpError(403, "Cette source de relevé n’est pas autorisée pour votre profil.");
      if (!Number.isSafeInteger(quantite) || quantite < 0 || quantite > 2_147_483_647 || !date) {
        throw httpError(400, "Quantité et date/heure valides requises.");
      }
      const inserted = await transaction(async (client) => {
        const claim = await client.query(
          "SELECT statut, created_by, pris_en_charge_par FROM reclamations WHERE id = $1 FOR UPDATE",
          [request.params.id]
        );
        if (!claim.rowCount) throw httpError(404, "Réclamation introuvable.");
        ensureClaimAccess(request.user, claim.rows[0]);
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

app.get("/api/action-pilots", authenticate, requireRole(...CUTTING_ROLES), async (request, response) => {
  const { rows } = await pool.query(
    `SELECT id, nom_complet, matricule FROM users_roles
     WHERE active AND (role = 'qualite_coupe' OR id = $1)
     ORDER BY nom_complet, matricule`, [request.user.id]
  );
  response.json({ pilots: rows });
});

async function resolveActionPilot(client, piloteId, actorId) {
  const { rows: [pilot] } = await client.query(
    `SELECT id, nom_complet, matricule FROM users_roles
     WHERE id = $1 AND active AND (role = 'qualite_coupe' OR id = $2) FOR SHARE`,
    [piloteId, actorId]
  );
  if (!pilot) throw httpError(400, "Sélectionnez un compte Qualité Coupe actif ou votre propre compte.");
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
          "SELECT statut, created_by, pris_en_charge_par FROM reclamations WHERE id = $1 FOR UPDATE",
          [request.params.id]
        );
        if (!claim.rowCount) throw httpError(404, "Réclamation introuvable.");
        ensureClaimAccess(request.user, claim.rows[0]);
        if (claim.rows[0].statut !== "Prise en charge") {
          throw httpError(409, "La réclamation doit d’abord être prise en charge.");
        }
        const pilot = await resolveActionPilot(client, piloteId, request.user.id);
        return client.query(
          `INSERT INTO actions_capa (reclamation_id, type_action, description, responsable, responsable_id, date_mise_en_place, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
          [request.params.id, type, description.trim(), `${pilot.nom_complet} (${pilot.matricule})`, pilot.id, date, request.user.id]
        );
      });
      response.status(201).json({ id: inserted.rows[0].id });
    } catch (error) {
      next(error);
    }
  }
);

async function lockManagedAction(client, id, user) {
  if (!/^[1-9]\d{0,17}$/.test(id)) throw httpError(404, "Action introuvable.");
  const { rows: [action] } = await client.query(
    `SELECT a.statut, a.responsable_id, a.responsable, a.type_action, a.description, a.date_mise_en_place,
            r.statut AS claim_status, r.created_by, r.pris_en_charge_par
     FROM actions_capa a JOIN reclamations r ON r.id = a.reclamation_id
     WHERE a.id = $1 FOR UPDATE OF a, r`, [id]
  );
  if (!action) throw httpError(404, "Action introuvable.");
  ensureClaimAccess(user, action);
  if (action.claim_status === "Clôturée") {
    throw httpError(409, "Cette réclamation est clôturée.");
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
      const pilot = await resolveActionPilot(client, piloteId, request.user.id);
      pilotId = pilot.id;
      pilotName = `${pilot.nom_complet} (${pilot.matricule})`;
    }
    const changed = action.type_action !== type || action.description !== description.trim() ||
      action.date_mise_en_place.getTime() !== date.getTime();
    await client.query(
      `UPDATE actions_capa SET type_action = $2, description = $3, responsable = $4,
         responsable_id = $5, date_mise_en_place = $6, statut = $7,
         efficace = CASE WHEN $8 THEN FALSE ELSE efficace END WHERE id = $1`,
      [id, type, description.trim(), pilotName, pilotId, date, changed ? "Planifiée" : action.statut, changed]
    );
    if (changed && action.statut === "Implémentée") {
      await client.query("DELETE FROM audit_checks WHERE action_id = $1", [id]);
    }
  });
  response.status(204).end();
});

app.delete("/api/actions/:id", authenticate, requireRole(...CUTTING_ROLES), async (request, response) => {
  const { id } = request.params;
  await transaction(async client => {
    await lockManagedAction(client, id, request.user);
    await client.query("DELETE FROM actions_capa WHERE id = $1", [id]);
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
        const result = await client.query(
          `SELECT a.statut, a.responsable_id, r.statut AS reclamation_statut, r.pris_en_charge_par
           FROM actions_capa a JOIN reclamations r ON r.id = a.reclamation_id
           WHERE a.id = $1 FOR UPDATE OF a`,
          [request.params.id]
        );
        if (!result.rowCount) throw httpError(404, "Action introuvable.");
        const current = result.rows[0];
        if (current.responsable_id !== request.user.id) ensureClaimAccess(request.user, current);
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
          `SELECT a.id, a.reclamation_id, a.type_action, a.statut, a.efficace, r.statut AS reclamation_statut, r.created_by
           FROM actions_capa a JOIN reclamations r ON r.id = a.reclamation_id
           WHERE a.id = $1 FOR UPDATE OF a, r`,
          [request.params.id]
        );
        if (!result.rowCount) throw httpError(404, "Action introuvable.");
        const action = result.rows[0];
        ensureClaimAccess(request.user, action);
        if (action.type_action !== "Corrective" || action.statut !== "Implémentée" || action.efficace || action.reclamation_statut === "Clôturée") {
          throw httpError(409, "Seule une action corrective implémentée d’une réclamation ouverte peut être évaluée.");
        }
        const required = await client.query(
          `SELECT COUNT(DISTINCT type_action)::int AS types, BOOL_AND(statut = 'Implémentée') AS complete
           FROM actions_capa WHERE reclamation_id = $1`,
          [action.reclamation_id]
        );
        if (required.rows[0].types !== ACTION_TYPES.length || !required.rows[0].complete) {
          throw httpError(409, "Les trois types d’action CAPA doivent être représentés et toutes les actions doivent être implémentées.");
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
        await client.query(
          `UPDATE reclamations SET statut = 'Clôturée' WHERE id = $1 AND NOT EXISTS (
             SELECT 1 FROM actions_capa WHERE reclamation_id = $1 AND type_action = 'Corrective' AND NOT efficace
           )`, [action.reclamation_id]
        );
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
         SELECT a.id, $1, $2, $3 FROM actions_capa a JOIN reclamations r ON r.id = a.reclamation_id
         WHERE a.id = $4 AND r.created_by = $3 AND a.type_action = 'Corrective' AND a.statut = 'Implémentée'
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
