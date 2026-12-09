-- Add monotonic evidence_revision column to mdu_revocation_targets so concurrent
-- evidence invalidations cannot be overwritten by outdated worker enforcement results.

DROP PROCEDURE IF EXISTS `add_mdu_revocation_evidence_revision`;
DELIMITER $$
CREATE PROCEDURE `add_mdu_revocation_evidence_revision`()
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = DATABASE()
          AND table_name = 'mdu_revocation_targets'
          AND column_name = 'evidence_revision'
    ) THEN
        ALTER TABLE `mdu_revocation_targets`
            ADD COLUMN `evidence_revision` BIGINT UNSIGNED NOT NULL DEFAULT 0 AFTER `evidence_invalidated`;
    END IF;
END$$
DELIMITER ;

CALL `add_mdu_revocation_evidence_revision`();
DROP PROCEDURE IF EXISTS `add_mdu_revocation_evidence_revision`;
