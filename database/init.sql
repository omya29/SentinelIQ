-- Alerts: raw/normalized events pulled from Wazuh Indexer
CREATE TABLE alerts (
    alert_id SERIAL PRIMARY KEY,
    wazuh_alert_id VARCHAR(255) UNIQUE,
    timestamp TIMESTAMP NOT NULL,
    rule_id VARCHAR(50),
    severity INTEGER,
    source_ip VARCHAR(45),
    destination_ip VARCHAR(45),
    host VARCHAR(255),
    description TEXT,
    raw_json JSONB,
    created_at TIMESTAMP DEFAULT NOW()
);

-- Incidents: correlated groups of alerts
CREATE TABLE incidents (
    incident_id SERIAL PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    severity VARCHAR(20),
    priority_score NUMERIC(5,2),
    host VARCHAR(255),
    source_ip VARCHAR(45),
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    status VARCHAR(50) DEFAULT 'open',
    assigned_analyst VARCHAR(255),
    summary TEXT,
    prediction_set VARCHAR(255),
    ai_abstained BOOLEAN DEFAULT FALSE,
    ai_confidence_scores JSONB,
    conformal_threshold NUMERIC(5,3),
    conformal_model VARCHAR(100),
    conformal_alpha NUMERIC(4,2),
    created_at TIMESTAMP DEFAULT NOW()
);

-- Links alerts to the incident they were correlated into
CREATE TABLE incident_alerts (
    incident_id INTEGER REFERENCES incidents(incident_id) ON DELETE CASCADE,
    alert_id INTEGER REFERENCES alerts(alert_id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, alert_id),
    CONSTRAINT incident_alerts_alert_id_unique UNIQUE (alert_id)
);

-- MITRE ATT&CK technique mappings per incident
CREATE TABLE mitre_mappings (
    mapping_id SERIAL PRIMARY KEY,
    incident_id INTEGER REFERENCES incidents(incident_id) ON DELETE CASCADE,
    technique_id VARCHAR(20) NOT NULL,
    technique_name VARCHAR(255),
    tactic VARCHAR(255),
    confidence NUMERIC(5,2),
    evidence TEXT
);

-- SHAP explanations for each incident's priority score
CREATE TABLE shap_explanations (
    explanation_id SERIAL PRIMARY KEY,
    incident_id INTEGER REFERENCES incidents(incident_id) ON DELETE CASCADE,
    feature VARCHAR(255) NOT NULL,
    contribution NUMERIC(6,3)
);

-- Analyst feedback / actions taken on an incident
CREATE TABLE analyst_feedback (
    feedback_id SERIAL PRIMARY KEY,
    incident_id INTEGER REFERENCES incidents(incident_id) ON DELETE CASCADE,
    analyst VARCHAR(255),
    action VARCHAR(100),
    comment TEXT,
    timestamp TIMESTAMP DEFAULT NOW()
);

-- Helpful indexes
CREATE INDEX idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX idx_alerts_host ON alerts(host);
CREATE INDEX idx_alerts_host_timestamp ON alerts(host, timestamp);
CREATE INDEX idx_incidents_status ON incidents(status);
CREATE INDEX idx_incidents_priority ON incidents(priority_score);

-- ============================================================================
-- Migration statements for databases that already exist:
-- ============================================================================
-- ALTER TABLE alerts ADD CONSTRAINT alerts_wazuh_alert_id_unique UNIQUE (wazuh_alert_id);
-- ALTER TABLE incidents ADD COLUMN IF NOT EXISTS prediction_set VARCHAR(255);
-- ALTER TABLE incidents ADD COLUMN IF NOT EXISTS ai_abstained BOOLEAN DEFAULT FALSE;
-- ALTER TABLE incidents ADD COLUMN IF NOT EXISTS ai_confidence_scores JSONB;
-- ALTER TABLE incidents ADD COLUMN IF NOT EXISTS conformal_threshold NUMERIC(5,3);
-- ALTER TABLE incidents ADD COLUMN IF NOT EXISTS conformal_model VARCHAR(100);
-- ALTER TABLE incidents ADD COLUMN IF NOT EXISTS conformal_alpha NUMERIC(4,2);
-- CREATE INDEX IF NOT EXISTS idx_alerts_host_timestamp ON alerts(host, timestamp);
-- ALTER TABLE incident_alerts ADD CONSTRAINT incident_alerts_alert_id_unique UNIQUE (alert_id);