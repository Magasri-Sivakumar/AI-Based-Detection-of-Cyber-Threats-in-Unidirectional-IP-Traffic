-- Schema DDL for cyber_threats_db (MySQL 8)
-- Hibernate ddl-auto=update also creates/maintains these tables automatically.

USE cyber_threats_db;

CREATE TABLE IF NOT EXISTS users (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(120) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(100) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'ANALYST',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at TIMESTAMP NULL,
    INDEX idx_users_username (username),
    INDEX idx_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS traffic_upload_batches (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    file_name VARCHAR(255) NOT NULL,
    file_size_bytes BIGINT NOT NULL,
    total_rows INT NOT NULL,
    valid_rows INT NOT NULL,
    rejected_rows INT NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'UPLOADED',
    uploaded_by_id BIGINT NULL,
    uploaded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_batches_uploaded_at (uploaded_at),
    CONSTRAINT fk_batches_uploaded_by FOREIGN KEY (uploaded_by_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS traffic_records (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    batch_id BIGINT NULL,
    source_ip VARCHAR(45) NOT NULL,
    destination_ip VARCHAR(45) NOT NULL,
    source_port INT NULL,
    destination_port INT NULL,
    protocol VARCHAR(16) NULL,
    packet_count BIGINT NULL,
    byte_count BIGINT NULL,
    duration_ms DOUBLE NULL,
    packets_per_second DOUBLE NULL,
    bytes_per_packet DOUBLE NULL,
    syn_flag_count INT NULL,
    ack_flag_count INT NULL,
    rst_flag_count INT NULL,
    fin_flag_count INT NULL,
    flow_entropy DOUBLE NULL,
    raw_label VARCHAR(50) NULL,
    preprocessed BOOLEAN NOT NULL DEFAULT FALSE,
    imputed_fields_count INT NOT NULL DEFAULT 0,
    norm_packet_rate DOUBLE NULL,
    norm_byte_rate DOUBLE NULL,
    norm_duration DOUBLE NULL,
    norm_syn_ratio DOUBLE NULL,
    norm_port_risk DOUBLE NULL,
    predicted_label VARCHAR(40) NULL,
    is_malicious BOOLEAN NULL,
    confidence_score DOUBLE NULL,
    model_version VARCHAR(60) NULL,
    analyzed_at TIMESTAMP NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_traffic_batch (batch_id),
    INDEX idx_traffic_src_ip (source_ip),
    INDEX idx_traffic_dst_ip (destination_ip),
    INDEX idx_traffic_dst_port (destination_port),
    INDEX idx_traffic_preprocessed (preprocessed),
    INDEX idx_traffic_malicious (is_malicious),
    INDEX idx_traffic_predicted_label (predicted_label),
    CONSTRAINT fk_traffic_batch FOREIGN KEY (batch_id) REFERENCES traffic_upload_batches(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS preprocessing_runs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    batch_id BIGINT NULL,
    input_records INT NOT NULL,
    missing_values_imputed INT NOT NULL,
    duplicates_removed INT NOT NULL,
    normalized_records INT NOT NULL,
    features_extracted INT NOT NULL,
    executed_by_id BIGINT NULL,
    executed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    summary TEXT NULL,
    INDEX idx_preproc_executed_at (executed_at),
    CONSTRAINT fk_preproc_batch FOREIGN KEY (batch_id) REFERENCES traffic_upload_batches(id) ON DELETE SET NULL,
    CONSTRAINT fk_preproc_user FOREIGN KEY (executed_by_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ml_models (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    model_name VARCHAR(100) NOT NULL,
    algorithm VARCHAR(100) NOT NULL,
    version VARCHAR(60) NOT NULL,
    training_samples INT NOT NULL,
    test_samples INT NOT NULL,
    accuracy DOUBLE NOT NULL,
    macro_precision DOUBLE NOT NULL,
    macro_recall DOUBLE NOT NULL,
    macro_f1 DOUBLE NOT NULL,
    categories_json TEXT NULL,
    confusion_matrix_json TEXT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    trained_by_id BIGINT NULL,
    trained_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_ml_models_active (is_active),
    INDEX idx_ml_models_trained_at (trained_at),
    CONSTRAINT fk_ml_models_user FOREIGN KEY (trained_by_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS security_alerts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    traffic_record_id BIGINT NULL,
    title VARCHAR(160) NOT NULL,
    threat_category VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    status VARCHAR(25) NOT NULL DEFAULT 'OPEN',
    confidence_score DOUBLE NOT NULL,
    source_ip VARCHAR(45) NOT NULL,
    destination_ip VARCHAR(45) NOT NULL,
    destination_port INT NULL,
    description TEXT NULL,
    assigned_to_id BIGINT NULL,
    resolution_notes TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_alerts_severity (severity),
    INDEX idx_alerts_status (status),
    INDEX idx_alerts_category (threat_category),
    INDEX idx_alerts_src_ip (source_ip),
    INDEX idx_alerts_created_at (created_at),
    CONSTRAINT fk_alerts_traffic FOREIGN KEY (traffic_record_id) REFERENCES traffic_records(id) ON DELETE CASCADE,
    CONSTRAINT fk_alerts_assignee FOREIGN KEY (assigned_to_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS activity_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    actor_username VARCHAR(50) NOT NULL,
    action VARCHAR(80) NOT NULL,
    module VARCHAR(50) NOT NULL,
    details TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_activity_actor (actor_username),
    INDEX idx_activity_action (action),
    INDEX idx_activity_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
