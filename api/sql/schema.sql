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
ALTER TABLE users_roles ADD COLUMN IF NOT EXISTS email TEXT;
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
CREATE INDEX IF NOT EXISTS idx_reclamations_project_defect
    ON reclamations (projet, code_defaut, id);
CREATE TABLE IF NOT EXISTS repeated_claim_email_queue (
    id BIGSERIAL PRIMARY KEY,
    claim_id BIGINT NOT NULL UNIQUE REFERENCES reclamations(id) ON DELETE CASCADE,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    sent_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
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
CREATE TABLE IF NOT EXISTS critical_claim_email_queue (
    id BIGSERIAL PRIMARY KEY,
    claim_id BIGINT NOT NULL REFERENCES reclamations(id) ON DELETE CASCADE,
    email_type TEXT NOT NULL DEFAULT 'initial' CHECK (email_type IN ('initial','update')),
    occurrence_id BIGINT REFERENCES occurrences_log(id) ON DELETE CASCADE,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    sent_at TIMESTAMPTZ,
    message_id TEXT,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE critical_claim_email_queue ADD COLUMN IF NOT EXISTS email_type TEXT NOT NULL DEFAULT 'initial';
ALTER TABLE critical_claim_email_queue ADD COLUMN IF NOT EXISTS occurrence_id BIGINT REFERENCES occurrences_log(id) ON DELETE CASCADE;
ALTER TABLE critical_claim_email_queue ADD COLUMN IF NOT EXISTS message_id TEXT;
ALTER TABLE critical_claim_email_queue DROP CONSTRAINT IF EXISTS critical_claim_email_queue_claim_id_key;
CREATE UNIQUE INDEX IF NOT EXISTS idx_critical_claim_email_initial_once
    ON critical_claim_email_queue (claim_id) WHERE email_type = 'initial';
CREATE UNIQUE INDEX IF NOT EXISTS idx_critical_claim_email_update_once
    ON critical_claim_email_queue (occurrence_id) WHERE occurrence_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_critical_claim_email_queue_pending
    ON critical_claim_email_queue (next_attempt_at, id) WHERE sent_at IS NULL;
ALTER TABLE reclamations ADD COLUMN IF NOT EXISTS treatment_submitted_at TIMESTAMPTZ;
ALTER TABLE reclamations ADD COLUMN IF NOT EXISTS closure_reason TEXT
    CHECK (closure_reason IN ('nonconforming_defect'));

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
CREATE TABLE IF NOT EXISTS claim_assignment_offers (
    id BIGSERIAL PRIMARY KEY,
    claim_id BIGINT NOT NULL REFERENCES reclamations(id) ON DELETE CASCADE,
    assigned_by BIGINT NOT NULL REFERENCES users_roles(id),
    recipient_id BIGINT NOT NULL REFERENCES users_roles(id),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','rejected','cancelled')),
    rejection_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    responded_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_claim_assignment_one_pending
    ON claim_assignment_offers (claim_id) WHERE status='pending';
CREATE INDEX IF NOT EXISTS idx_claim_assignment_recipient_pending
    ON claim_assignment_offers (recipient_id,id) WHERE status='pending';
ALTER TABLE claim_notifications DROP CONSTRAINT IF EXISTS claim_notifications_kind_check;
ALTER TABLE claim_notifications ADD CONSTRAINT claim_notifications_kind_check
    CHECK (kind IN ('review_requested', 'action_rejected', 'claim_closed', 'claim_closed_nonconforming_defect', 'claim_assigned', 'occurrence_added', 'new_claim', 'claim_assignment_offer', 'claim_assignment_rejected'));

CREATE INDEX IF NOT EXISTS idx_claim_notifications_unseen
    ON claim_notifications (recipient_id, id) WHERE seen_at IS NULL;

CREATE TABLE IF NOT EXISTS project_versions (
    project TEXT NOT NULL,
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    PRIMARY KEY (project, name)
);

ALTER TABLE project_versions ADD COLUMN IF NOT EXISTS id BIGINT GENERATED ALWAYS AS IDENTITY;
CREATE UNIQUE INDEX IF NOT EXISTS project_versions_id_idx ON project_versions (id);

CREATE UNIQUE INDEX IF NOT EXISTS project_versions_unique_name
    ON project_versions (project, lower(name));
