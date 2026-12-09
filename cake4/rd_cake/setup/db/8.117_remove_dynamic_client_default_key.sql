-- Remove hardcoded '12345678' default from dynamic_clients.default_key (RD-04).
-- Does not alter existing rows that may contain intentionally configured keys.

DROP PROCEDURE IF EXISTS `remove_dynamic_client_default_key`;
DELIMITER $$
CREATE PROCEDURE `remove_dynamic_client_default_key`()
BEGIN
    ALTER TABLE `dynamic_clients`
        MODIFY COLUMN `default_key` VARCHAR(255) NOT NULL DEFAULT '';
END$$
DELIMITER ;

CALL `remove_dynamic_client_default_key`();
DROP PROCEDURE IF EXISTS `remove_dynamic_client_default_key`;
