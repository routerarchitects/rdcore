-- Track successful MDU PPSK authentications (without plaintext secrets) so
-- revocation and replacement cleanup can target clients even without radacct.

CREATE TABLE IF NOT EXISTS `mdu_ppsk_auth_events` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `credential_ref` VARCHAR(128) NOT NULL,
    `occupancy_id` VARCHAR(128) NOT NULL,
    `cloud_id` INT(11) NULL DEFAULT NULL,
    `realm_id` INT(11) NOT NULL,
    `username` VARCHAR(64) NOT NULL,
    `callingstationid` VARCHAR(50) NOT NULL DEFAULT '',
    `nasidentifier` VARCHAR(64) NOT NULL DEFAULT '',
    `nasipaddress` VARCHAR(45) NOT NULL DEFAULT '',
    `calledstationid` VARCHAR(128) NOT NULL DEFAULT '',
    `authdate` DATETIME(6) NOT NULL,
    `created` DATETIME(6) NOT NULL,
    `modified` DATETIME(6) NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_mdu_auth_cred_mac_nas` (`credential_ref`, `callingstationid`, `nasidentifier`, `nasipaddress`),
    KEY `idx_mdu_auth_cred` (`credential_ref`, `authdate`),
    KEY `idx_mdu_auth_occ_mac` (`occupancy_id`, `callingstationid`, `authdate`),
    KEY `idx_mdu_auth_user` (`username`, `authdate`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
