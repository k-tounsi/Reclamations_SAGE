CREATE TABLE IF NOT EXISTS users_roles (
    id BIGSERIAL PRIMARY KEY,
    matricule TEXT NOT NULL UNIQUE,
    nom_complet TEXT NOT NULL,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE users_roles ADD COLUMN IF NOT EXISTS departement TEXT NOT NULL DEFAULT '';
ALTER TABLE users_roles ADD COLUMN IF NOT EXISTS poste TEXT NOT NULL DEFAULT '';
ALTER TABLE users_roles ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users_roles ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE users_roles DROP CONSTRAINT IF EXISTS users_roles_role_check;
UPDATE users_roles SET role = 'emetteur' WHERE role = 'employe';
ALTER TABLE users_roles ADD CONSTRAINT users_roles_role_check
    CHECK (role IN ('manager', 'qualite_couture', 'qualite_coupe', 'emetteur', 'administrateur', 'super_admin'));

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_matricule_normalized ON users_roles (UPPER(BTRIM(matricule)));

CREATE TABLE IF NOT EXISTS reclamations (
    id BIGSERIAL PRIMARY KEY,
    projet TEXT NOT NULL,
    type_coiffe TEXT NOT NULL,
    version TEXT NOT NULL,
    ligne TEXT NOT NULL,
    equipe TEXT NOT NULL,
    detecte_par TEXT NOT NULL,
    heure_detection TIME NOT NULL,
    date_emission TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    type_defaut TEXT NOT NULL,
    categorie TEXT NOT NULL,
    quantite_initiale INTEGER NOT NULL CHECK (quantite_initiale > 0),
    photo_url TEXT,
    annotations_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    commentaires TEXT NOT NULL DEFAULT '',
    statut TEXT NOT NULL DEFAULT 'Nouvelle'
        CHECK (statut IN ('Nouvelle', 'Prise en charge', 'Clôturée')),
    created_by BIGINT NOT NULL REFERENCES users_roles(id)
);

ALTER TABLE reclamations ADD COLUMN IF NOT EXISTS code_defaut TEXT;
ALTER TABLE reclamations ADD COLUMN IF NOT EXISTS pris_en_charge_par BIGINT REFERENCES users_roles(id);
ALTER TABLE reclamations ADD COLUMN IF NOT EXISTS pris_en_charge_le TIMESTAMPTZ;

UPDATE reclamations
SET ligne = production.code
FROM (VALUES
    ('Ligne 1', 'SA/FSB/DAV'),
    ('Ligne 2', 'CA/FSC/CAV'),
    ('Ligne 3', 'SP/RSB/DAR'),
    ('Ligne 4', 'CP/RSC/CAR')
) AS production(ancien_libelle, code)
WHERE reclamations.ligne = production.ancien_libelle;

ALTER TABLE reclamations ADD COLUMN IF NOT EXISTS criticite TEXT NOT NULL DEFAULT 'normale'
    CHECK (criticite IN ('faible', 'normale', 'critique'));
ALTER TABLE reclamations ADD COLUMN IF NOT EXISTS defect_reaction TEXT;

CREATE TABLE IF NOT EXISTS defect_catalog (
    code TEXT PRIMARY KEY,
    "group" TEXT NOT NULL,
    label TEXT NOT NULL,
    reaction TEXT NOT NULL DEFAULT '',
    active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS reclamation_photos (
    reclamation_id BIGINT NOT NULL REFERENCES reclamations(id) ON DELETE CASCADE,
    position SMALLINT NOT NULL CHECK (position BETWEEN 1 AND 10),
    mime_type TEXT NOT NULL CHECK (mime_type IN ('image/jpeg', 'image/png', 'image/webp')),
    content BYTEA NOT NULL,
    annotations_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    PRIMARY KEY (reclamation_id, position)
);

WITH imported AS (
    INSERT INTO reclamation_photos (reclamation_id, position, mime_type, content, annotations_json)
    SELECT id, 1, split_part(split_part(photo_url, ';', 1), ':', 2),
           decode(split_part(photo_url, ',', 2), 'base64'), annotations_json
    FROM reclamations
    WHERE photo_url ~ '^data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$'
      AND length(split_part(photo_url, ',', 2)) % 4 = 0
    ON CONFLICT DO NOTHING
    RETURNING reclamation_id
)
UPDATE reclamations SET photo_url = NULL
WHERE id IN (SELECT reclamation_id FROM imported);

CREATE TABLE IF NOT EXISTS occurrences_log (
    id BIGSERIAL PRIMARY KEY,
    reclamation_id BIGINT NOT NULL REFERENCES reclamations(id) ON DELETE CASCADE,
    date_heure TIMESTAMPTZ NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('Couture', 'Contrôle Coupe', 'Autocontrôle Coupe')),
    quantite INTEGER NOT NULL CHECK (quantite >= 0),
    created_by BIGINT NOT NULL REFERENCES users_roles(id)
);

CREATE TABLE IF NOT EXISTS actions_capa (
    id BIGSERIAL PRIMARY KEY,
    reclamation_id BIGINT NOT NULL REFERENCES reclamations(id) ON DELETE CASCADE,
    type_action TEXT NOT NULL CHECK (type_action IN ('Sécurisation', 'Palliative', 'Corrective')),
    description TEXT NOT NULL,
    responsable TEXT NOT NULL,
    date_mise_en_place TIMESTAMPTZ NOT NULL,
    statut TEXT NOT NULL DEFAULT 'Planifiée'
        CHECK (statut IN ('Planifiée', 'En cours', 'Implémentée')),
    efficace BOOLEAN NOT NULL DEFAULT FALSE,
    created_by BIGINT NOT NULL REFERENCES users_roles(id)
);

ALTER TABLE actions_capa DROP CONSTRAINT IF EXISTS actions_capa_reclamation_id_type_action_key;
ALTER TABLE actions_capa ADD COLUMN IF NOT EXISTS responsable_id BIGINT REFERENCES users_roles(id);

CREATE TABLE IF NOT EXISTS audit_checks (
    id BIGSERIAL PRIMARY KEY,
    action_id BIGINT NOT NULL UNIQUE REFERENCES actions_capa(id) ON DELETE CASCADE,
    conforme BOOLEAN,
    observation TEXT NOT NULL DEFAULT '',
    date_audit TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by BIGINT NOT NULL REFERENCES users_roles(id)
);

CREATE TABLE IF NOT EXISTS login_attempts (
    matricule TEXT PRIMARY KEY,
    failures INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS user_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users_roles(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reclamations_createur ON reclamations (created_by);
CREATE INDEX IF NOT EXISTS idx_reclamations_responsable ON reclamations (pris_en_charge_par);

CREATE INDEX IF NOT EXISTS idx_reclamations_recurrence
    ON reclamations (projet, type_coiffe, categorie, id);
CREATE INDEX IF NOT EXISTS idx_occurrences_reclamation_time
    ON occurrences_log (reclamation_id, date_heure);
CREATE INDEX IF NOT EXISTS idx_actions_reclamation
    ON actions_capa (reclamation_id, type_action);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON user_sessions (expires_at);

CREATE TABLE IF NOT EXISTS activity_log (
    id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    actor_name TEXT NOT NULL,
    actor_matricule TEXT NOT NULL,
    actor_ip INET,
    event_type TEXT NOT NULL,
    claim_id BIGINT,
    subject TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb
);

ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS actor_ip INET;

CREATE INDEX IF NOT EXISTS idx_activity_log_time ON activity_log (occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_activity_log_claim_assignment ON activity_log (claim_id, occurred_at DESC, id DESC)
    WHERE event_type IN ('claim.accept', 'claim.assign', 'claim.reassign');
CREATE TABLE IF NOT EXISTS critical_claim_alerts (
    id BIGSERIAL PRIMARY KEY,
    claim_id BIGINT NOT NULL REFERENCES reclamations(id),
    local_day DATE NOT NULL,
    match_key JSONB NOT NULL,
    occurrence_count INTEGER NOT NULL CHECK (occurrence_count >= 4),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (local_day, match_key)
);

CREATE TABLE IF NOT EXISTS critical_claim_alert_receipts (
    alert_id BIGINT NOT NULL REFERENCES critical_claim_alerts(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users_roles(id) ON DELETE CASCADE,
    acknowledged_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (alert_id, user_id)
);
ALTER TABLE reclamations ADD COLUMN IF NOT EXISTS treatment_submitted_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS claim_notifications (
    id BIGSERIAL PRIMARY KEY,
    recipient_id BIGINT NOT NULL REFERENCES users_roles(id),
    claim_id BIGINT NOT NULL REFERENCES reclamations(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    action_description TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    seen_at TIMESTAMPTZ
);
ALTER TABLE claim_notifications ADD COLUMN IF NOT EXISTS details JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE claim_notifications DROP CONSTRAINT IF EXISTS claim_notifications_kind_check;
ALTER TABLE claim_notifications ADD CONSTRAINT claim_notifications_kind_check
    CHECK (kind IN ('review_requested', 'action_rejected', 'claim_closed', 'claim_assigned', 'occurrence_added'));

CREATE INDEX IF NOT EXISTS idx_claim_notifications_unseen
    ON claim_notifications (recipient_id, id) WHERE seen_at IS NULL;
