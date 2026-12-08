-- Add monotonic sync_generation column to mdu_nas_runtime_syncs so stale concurrent
-- runtime synchronization results cannot overwrite newer NAS configuration changes (RD-03-A).

DROP PROCEDURE IF EXISTS `add_mdu_nas_sync_generation`;
DELIMITER $$
CREATE PROCEDURE `add_mdu_nas_sync_generation`()
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = DATABASE()
          AND table_name = 'mdu_nas_runtime_syncs'
          AND column_name = 'sync_generation'
    ) THEN
        ALTER TABLE `mdu_nas_runtime_syncs`
            ADD COLUMN `sync_generation` BIGINT UNSIGNED NOT NULL DEFAULT 1 AFTER `status`;
    END IF;
END$$
DELIMITER ;

CALL `add_mdu_nas_sync_generation`();
DROP PROCEDURE IF EXISTS `add_mdu_nas_sync_generation`;
