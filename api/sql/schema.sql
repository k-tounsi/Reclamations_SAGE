CREATE TABLE IF NOT EXISTS users_roles (
    id BIGSERIAL PRIMARY KEY,
    matricule TEXT NOT NULL UNIQUE,
    nom_complet TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('manager', 'qualite_couture', 'qualite_coupe')),
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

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
    created_by BIGINT NOT NULL REFERENCES users_roles(id),
    UNIQUE (reclamation_id, type_action)
);

CREATE TABLE IF NOT EXISTS audit_checks (
    id BIGSERIAL PRIMARY KEY,
    action_id BIGINT NOT NULL UNIQUE REFERENCES actions_capa(id) ON DELETE CASCADE,
    conforme BOOLEAN,
    observation TEXT NOT NULL DEFAULT '',
    date_audit TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by BIGINT NOT NULL REFERENCES users_roles(id)
);

CREATE TABLE IF NOT EXISTS user_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users_roles(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reclamations_recurrence
    ON reclamations (projet, type_coiffe, categorie, id);
CREATE INDEX IF NOT EXISTS idx_occurrences_reclamation_time
    ON occurrences_log (reclamation_id, date_heure);
CREATE INDEX IF NOT EXISTS idx_actions_reclamation
    ON actions_capa (reclamation_id, type_action);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON user_sessions (expires_at);
