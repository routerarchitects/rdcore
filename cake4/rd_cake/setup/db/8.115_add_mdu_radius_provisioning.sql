-- MDU RADIUS Infrastructure Provisioning Schema Extensions
-- Adds stable external mapping identifiers on clouds/realms, active flag on nas,
-- and non-empty global uniqueness enforcement on dynamic_clients.nasidentifier.

DROP PROCEDURE IF EXISTS `add_mdu_radius_provisioning`;
DELIMITER $$
CREATE PROCEDURE `add_mdu_radius_provisioning`()
BEGIN
    DECLARE v_dup_count INT DEFAULT 0;

    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = DATABASE() AND table_name = 'clouds' AND column_name = 'external_entity_id'
    ) THEN
        ALTER TABLE `clouds`
            ADD COLUMN `external_entity_id` VARCHAR(128) NULL DEFAULT NULL AFTER `name`,
            ADD UNIQUE KEY `uk_clouds_external_entity_id` (`external_entity_id`);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = DATABASE() AND table_name = 'realms' AND column_name = 'external_reference'
    ) THEN
        ALTER TABLE `realms`
            ADD COLUMN `external_reference` VARCHAR(128) NULL DEFAULT NULL AFTER `cloud_id`,
            ADD UNIQUE KEY `uk_realms_cloud_external_ref` (`cloud_id`, `external_reference`);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = DATABASE() AND table_name = 'nas' AND column_name = 'active'
    ) THEN
        ALTER TABLE `nas`
            ADD COLUMN `active` TINYINT(1) NOT NULL DEFAULT 1 AFTER `cloud_id`;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = DATABASE() AND table_name = 'dynamic_clients' AND column_name = 'nasidentifier_unique'
    ) THEN
        SELECT COUNT(*) INTO v_dup_count FROM (
            SELECT TRIM(`nasidentifier`) AS nid
            FROM `dynamic_clients`
            WHERE TRIM(`nasidentifier`) <> ''
            GROUP BY TRIM(`nasidentifier`)
            HAVING COUNT(*) > 1
        ) AS dups;

        IF v_dup_count > 0 THEN
            SIGNAL SQLSTATE '45000'
                SET MESSAGE_TEXT = 'Cannot add uk_dynamic_clients_nasidentifier_unique: duplicate non-empty nasidentifier rows exist.';
        END IF;

        ALTER TABLE `dynamic_clients`
            ADD COLUMN `nasidentifier_unique` VARCHAR(128)
                GENERATED ALWAYS AS (NULLIF(TRIM(`nasidentifier`), '')) VIRTUAL AFTER `nasidentifier`,
            ADD UNIQUE KEY `uk_dynamic_clients_nasidentifier_unique` (`nasidentifier_unique`);
    END IF;
END$$
DELIMITER ;

CALL `add_mdu_radius_provisioning`();
DROP PROCEDURE IF EXISTS `add_mdu_radius_provisioning`;
