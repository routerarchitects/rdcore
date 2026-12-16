-- Preserve authoritative Cloud ownership for historical PPSK operations and
-- occupancy fences after their Realm infrastructure has been deleted.

ALTER TABLE `mdu_ppsk_operations`
    ADD COLUMN `cloud_id` INT(11) NULL DEFAULT NULL AFTER `access_generation`;

ALTER TABLE `mdu_occupancy_fences`
    ADD COLUMN `cloud_id` INT(11) NULL DEFAULT NULL AFTER `authorization_state`;

UPDATE `mdu_ppsk_operations` AS op
INNER JOIN `realms` AS r ON r.id = op.realm_id
SET op.cloud_id = r.cloud_id
WHERE op.cloud_id IS NULL;

UPDATE `mdu_occupancy_fences` AS f
INNER JOIN `realms` AS r ON r.id = f.realm_id
SET f.cloud_id = r.cloud_id
WHERE f.cloud_id IS NULL;
