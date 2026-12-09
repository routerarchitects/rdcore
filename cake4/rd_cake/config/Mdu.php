<?php
declare(strict_types=1);

return [
    'Mdu' => [
        // Enforce HTTPS directly from the incoming TLS connection by default.
        // Forwarded protocol headers are untrusted unless both RADIUSDESK_MDU_TRUST_PROXY_PROTO=true
        // AND the immediate peer IP matches RADIUSDESK_MDU_TRUSTED_PROXIES (comma-separated IPs/CIDRs).
        // Set RADIUSDESK_MDU_REQUIRE_HTTPS=false only for isolated local/CI testing without TLS.
        'requireHttps' => filter_var(env('RADIUSDESK_MDU_REQUIRE_HTTPS', 'true'), FILTER_VALIDATE_BOOLEAN),
        'trustForwardedProto' => filter_var(env('RADIUSDESK_MDU_TRUST_PROXY_PROTO', 'false'), FILTER_VALIDATE_BOOLEAN),
        'trustedProxies' => array_values(array_filter(array_map('trim', explode(',', (string)env('RADIUSDESK_MDU_TRUSTED_PROXIES', ''))))),

        // Optional 32-byte key (raw, hex:..., or base64:...). Falls back to HKDF-SHA256 from Security::getSalt().
        'encryptionKey' => env('RADIUSDESK_MDU_ENCRYPTION_KEY', ''),

        // Optional JSON list of static service clients for bootstrap/CI environments.
        // Prefer DB-managed mdu_service_clients in production.
        'serviceClientsJson' => env('RADIUSDESK_MDU_SERVICE_TOKENS', ''),

        // PermanentUsers defaults (MDU supplies username and OWPROV-generated ppsk).
        'defaultProfileId' => env('RADIUSDESK_MDU_DEFAULT_PROFILE_ID', null),
        'defaultProfileName' => env('RADIUSDESK_MDU_DEFAULT_PROFILE_NAME', null),

        // Asynchronous Wi-Fi revocation worker settings.
        'revocation' => [
            'leaseSeconds' => (int)env('RADIUSDESK_MDU_LEASE_SECONDS', 60),
            'maxRetries' => (int)env('RADIUSDESK_MDU_MAX_RETRIES', 5),
            'retryBackoffSeconds' => [5, 15, 30, 60, 120],
            'waitingReconcileSeconds' => (int)env('RADIUSDESK_MDU_WAITING_RECONCILE_SECONDS', 15),
            'radclientPath' => env('RADIUSDESK_RADCLIENT_PATH', '/usr/bin/radclient'),
            'coaTimeoutSeconds' => (int)env('RADIUSDESK_COA_TIMEOUT_SECONDS', 3),
            'coaRetries' => (int)env('RADIUSDESK_COA_RETRIES', 2),
            'defaultCoaPort' => (int)env('RADIUSDESK_COA_DEFAULT_PORT', 3799),
            // Mandatory FreeRADIUS authentication tracking in mdu_ppsk_auth_events is enforced from initial deployment.
            'mandatoryAuthTrackingEnabled' => filter_var(env('RADIUSDESK_MDU_MANDATORY_AUTH_TRACKING', 'true'), FILTER_VALIDATE_BOOLEAN),
            // Disconnect-ACK alone is never sufficient proof of isolation without session stop or verified isolation.
            // Optional OWPROV topology/disconnect endpoint when conditional discovery/delivery is enabled.
            'owprovBaseUrl' => env('RADIUSDESK_OWPROV_BASE_URL', ''),
            'owprovToken' => env('RADIUSDESK_OWPROV_TOKEN', ''),
        ],
    ],
];
