-- MDU NAS Runtime Cache Synchronization Reconciliation Table (RD-03)
-- Tracks per-IP FreeRADIUS cache eviction state independently of NAS DB rows
-- so failed syncs remain observable and retryable across registrations, IP changes,
-- secret rotations, activation toggles, and NAS deletions.

CREATE TABLE IF NOT EXISTS `mdu_nas_runtime_syncs` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `nas_id` INT(10) NULL DEFAULT NULL,
    `cloud_id` INT(11) NOT NULL,
    `ip_address` VARCHAR(128) NOT NULL,
    `operation` ENUM('REGISTER','ROTATE_SECRET','UPDATE_IP_OLD','UPDATE_IP_NEW','ACTIVATE','DEACTIVATE','DELETE') NOT NULL,
    `status` ENUM('PENDING','FAILED','SYNCED') NOT NULL DEFAULT 'PENDING',
    `attempts` INT UNSIGNED NOT NULL DEFAULT 0,
    `last_error` VARCHAR(512) NULL DEFAULT NULL,
    `last_attempt_at` DATETIME(6) NULL DEFAULT NULL,
    `synced_at` DATETIME(6) NULL DEFAULT NULL,
    `created` DATETIME(6) NOT NULL,
    `modified` DATETIME(6) NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_mdu_nas_sync_ip` (`ip_address`),
    KEY `idx_mdu_nas_sync_nas` (`nas_id`, `status`),
    KEY `idx_mdu_nas_sync_cloud` (`cloud_id`, `status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
