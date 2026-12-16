-- Persist durable post-completion Wi-Fi cleanup discovery/retry state on
-- mdu_revocation_operations independently of mandatory revocation completion (Finding 44).

DROP PROCEDURE IF EXISTS `add_mdu_revocation_cleanup_state`;
DELIMITER $$
CREATE PROCEDURE `add_mdu_revocation_cleanup_state`()
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = DATABASE()
          AND table_name = 'mdu_revocation_operations'
          AND column_name = 'cleanup_status'
    ) THEN
        ALTER TABLE `mdu_revocation_operations`
            ADD COLUMN `cleanup_status` ENUM('NOT_REQUIRED','PENDING','RETRY_PENDING','COMPLETED','FAILED') NOT NULL DEFAULT 'NOT_REQUIRED' AFTER `completed_at`,
            ADD COLUMN `cleanup_retry_count` INT UNSIGNED NOT NULL DEFAULT 0 AFTER `cleanup_status`,
            ADD COLUMN `cleanup_next_retry_at` DATETIME(6) NULL DEFAULT NULL AFTER `cleanup_retry_count`,
            ADD COLUMN `cleanup_last_error` TEXT NULL DEFAULT NULL AFTER `cleanup_next_retry_at`,
            ADD KEY `idx_mdu_rev_cleanup` (`phase`, `aggregate_status`, `cleanup_status`, `cleanup_next_retry_at`, `lease_expires_at`);
    END IF;
END$$
DELIMITER ;

CALL `add_mdu_revocation_cleanup_state`();
DROP PROCEDURE IF EXISTS `add_mdu_revocation_cleanup_state`;
