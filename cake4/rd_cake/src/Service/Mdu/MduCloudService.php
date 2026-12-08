<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Datasource\ConnectionManager;
use Cake\ORM\TableRegistry;
use Throwable;

/**
 * Idempotent Cloud provisioning and lifecycle management for MDU Properties/Entities.
 */
class MduCloudService
{
    private MduServiceAuth $auth;
    private MduNasService $nasService;
    private MduCascadeDeletionHelper $cascadeHelper;

    public function __construct(
        ?MduServiceAuth $auth = null,
        ?MduNasService $nasService = null,
        ?MduCascadeDeletionHelper $cascadeHelper = null
    ) {
        $this->auth = $auth ?? new MduServiceAuth();
        $this->nasService = $nasService ?? new MduNasService($this->auth);
        $this->cascadeHelper = $cascadeHelper ?? new MduCascadeDeletionHelper();
    }

    public function ensureCloud(array $payload, array $client): array
    {
        $scopeError = $this->auth->checkCloudScope($client, null, true);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $externalEntityId = trim((string)($payload['externalEntityId'] ?? ''));
        $name = trim((string)($payload['name'] ?? ''));
        $description = trim((string)($payload['description'] ?? ''));

        if ($externalEntityId === '' || strlen($externalEntityId) > 128) {
            return $this->error(422, 'INVALID_EXTERNAL_ENTITY_ID', 'externalEntityId is required and must be <= 128 characters.');
        }
        if ($name === '' || strlen($name) > 64) {
            return $this->error(422, 'INVALID_CLOUD_NAME', 'name is required and must be <= 64 characters.');
        }

        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $conn = ConnectionManager::get('default');

        try {
            return $conn->transactional(function () use ($clouds, $externalEntityId, $name, $description, $payload) {
                $existing = $clouds->find()
                    ->where(['Clouds.external_entity_id' => $externalEntityId])
                    ->first();

                if ($existing) {
                    return [
                        'status' => 200,
                        'body' => [
                            'success' => true,
                            'created' => false,
                            'cloudId' => (int)$existing->id,
                            'externalEntityId' => (string)$existing->external_entity_id,
                            'name' => (string)$existing->name,
                            'description' => (string)$existing->description,
                        ],
                    ];
                }

                $entity = $clouds->newEntity([
                    'name' => $name,
                    'external_entity_id' => $externalEntityId,
                    'description' => $description !== '' ? $description : ('MDU Property ' . $name),
                    'user_id' => isset($payload['userId']) ? (int)$payload['userId'] : null,
                    'lat' => $payload['lat'] ?? null,
                    'lng' => $payload['lng'] ?? null,
                ]);

                if (!$clouds->save($entity)) {
                    return $this->error(422, 'CLOUD_VALIDATION_FAILED', 'Failed to create Cloud.', $entity->getErrors());
                }

                return [
                    'status' => 201,
                    'body' => [
                        'success' => true,
                        'created' => true,
                        'cloudId' => (int)$entity->id,
                        'externalEntityId' => (string)$entity->external_entity_id,
                        'name' => (string)$entity->name,
                        'description' => (string)$entity->description,
                    ],
                ];
            });
        } catch (Throwable $e) {
            // Handle concurrent insert race on uk_clouds_external_entity_id
            $existing = $clouds->find()->where(['Clouds.external_entity_id' => $externalEntityId])->first();
            if ($existing) {
                return [
                    'status' => 200,
                    'body' => [
                        'success' => true,
                        'created' => false,
                        'cloudId' => (int)$existing->id,
                        'externalEntityId' => (string)$existing->external_entity_id,
                        'name' => (string)$existing->name,
                        'description' => (string)$existing->description,
                    ],
                ];
            }

            return $this->error(500, 'CLOUD_ENSURE_FAILED', $e->getMessage());
        }
    }

    public function getCloud(int $cloudId, array $client): array
    {
        $scopeError = $this->auth->checkCloudScope($client, $cloudId);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $entity = $clouds->find()->where(['Clouds.id' => $cloudId])->first();
        if (!$entity) {
            return $this->error(404, 'CLOUD_NOT_FOUND', 'Cloud not found.');
        }

        return [
            'status' => 200,
            'body' => [
                'success' => true,
                'cloudId' => (int)$entity->id,
                'externalEntityId' => $entity->external_entity_id !== null ? (string)$entity->external_entity_id : null,
                'name' => (string)$entity->name,
                'description' => (string)$entity->description,
            ],
        ];
    }

    public function getCloudByExternalId(string $externalEntityId, array $client): array
    {
        $externalEntityId = trim($externalEntityId);
        if ($externalEntityId === '') {
            return $this->error(422, 'INVALID_EXTERNAL_ENTITY_ID', 'externalEntityId is required.');
        }

        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $entity = $clouds->find()->where(['Clouds.external_entity_id' => $externalEntityId])->first();
        if (!$entity) {
            return $this->error(404, 'CLOUD_NOT_FOUND', 'Cloud not found for externalEntityId.');
        }

        return $this->getCloud((int)$entity->id, $client);
    }

    public function updateCloud(int $cloudId, array $payload, array $client): array
    {
        $scopeError = $this->auth->checkCloudScope($client, $cloudId);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $entity = $clouds->find()->where(['Clouds.id' => $cloudId])->first();
        if (!$entity) {
            return $this->error(404, 'CLOUD_NOT_FOUND', 'Cloud not found.');
        }

        $updates = [];
        if (array_key_exists('name', $payload)) {
            $name = trim((string)$payload['name']);
            if ($name === '' || strlen($name) > 64) {
                return $this->error(422, 'INVALID_CLOUD_NAME', 'name must be 1..64 characters.');
            }
            $updates['name'] = $name;
        }
        if (array_key_exists('description', $payload)) {
            $updates['description'] = trim((string)$payload['description']);
        }
        if (array_key_exists('lat', $payload)) {
            $updates['lat'] = $payload['lat'];
        }
        if (array_key_exists('lng', $payload)) {
            $updates['lng'] = $payload['lng'];
        }

        if ($updates !== []) {
            $clouds->patchEntity($entity, $updates);
            if (!$clouds->save($entity)) {
                return $this->error(422, 'CLOUD_VALIDATION_FAILED', 'Failed to update Cloud.', $entity->getErrors());
            }
        }

        return [
            'status' => 200,
            'body' => [
                'success' => true,
                'cloudId' => (int)$entity->id,
                'externalEntityId' => $entity->external_entity_id !== null ? (string)$entity->external_entity_id : null,
                'name' => (string)$entity->name,
                'description' => (string)$entity->description,
            ],
        ];
    }

    public function deleteCloud(int $cloudId, array $client): array
    {
        $scopeError = $this->auth->checkCloudScope($client, $cloudId);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        return $this->performDeleteCloud($cloudId, $client);
    }

    /**
     * Legacy ExtJS UI deletion entrypoint (after UI controller permission verification).
     */
    public function deleteCloudForLegacyUi(int $cloudId): array
    {
        return $this->performDeleteCloud($cloudId, null);
    }

    private function performDeleteCloud(int $cloudId, ?array $client): array
    {
        if ($cloudId <= 0) {
            return $this->error(404, 'CLOUD_NOT_FOUND', 'Cloud not found.');
        }

        $locator = TableRegistry::getTableLocator();
        $clouds = $locator->get('Clouds');
        $conn = ConnectionManager::get('default');

        $txResult = $this->runSerializableTransaction($conn, function () use ($conn, $clouds, $cloudId, $client) {
            $entity = $clouds->find()
                ->where(['Clouds.id' => $cloudId])
                ->epilog('FOR UPDATE')
                ->first();
            if (!$entity) {
                return ['response' => $this->error(404, 'CLOUD_NOT_FOUND', 'Cloud not found.')];
            }

            if ($client !== null) {
                $lockedScopeError = $this->auth->checkCloudScope($client, (int)$entity->id);
                if ($lockedScopeError !== null) {
                    return ['response' => $this->error($lockedScopeError['status'], $lockedScopeError['errorCode'], $lockedScopeError['message'])];
                }
            }

            $cascadeResult = $this->cascadeHelper->deleteCloudResourcesInTransaction($conn, $entity, $this->nasService);
            if (isset($cascadeResult['blocked'])) {
                return ['response' => $cascadeResult['blocked']];
            }

            return ['cascadeResult' => $cascadeResult];
        });

        if (isset($txResult['response'])) {
            return $txResult['response'];
        }

        $cascade = $txResult['cascadeResult'];
        $syncTasks = $cascade['syncTasks'] ?? [];
        $syncOutcome = $this->nasService->executePostDeleteSyncTasks($syncTasks);

        $commonMeta = [
            'cloudId' => $cloudId,
            'deleted' => true,
            'dbPersisted' => true,
            'deletedRealmsCount' => $cascade['deletedRealmsCount'],
            'deletedDynamicClientsCount' => $cascade['deletedDynamicClientsCount'],
            'deletedNasCount' => $cascade['deletedNasCount'],
            'deletedPermanentUsersCount' => $cascade['deletedPermanentUsersCount'],
            'deletedVouchersCount' => $cascade['deletedVouchersCount'],
            'deletedDevicesCount' => $cascade['deletedDevicesCount'],
            'disabledCrossCloudDynamicClientIds' => $cascade['disabledCrossCloudDynamicClientIds'],
            'preservedCrossCloudDynamicClientIds' => $cascade['preservedCrossCloudDynamicClientIds'],
        ];

        if (!$syncOutcome['runtimeSynced']) {
            $pendingIps = $syncOutcome['pendingSyncIps'];
            $superseded = (bool)$syncOutcome['superseded'];
            $allDisabled = (bool)$syncOutcome['allDisabled'];
            $onlySuperseded = $pendingIps === [] && $superseded;

            return [
                'status' => 503,
                'body' => array_merge($commonMeta, [
                    'success' => false,
                    'errorCode' => $onlySuperseded
                        ? 'CONFIGURATION_SUPERSEDED'
                        : ($allDisabled ? 'RUNTIME_SYNC_DISABLED' : 'RUNTIME_SYNC_FAILED'),
                    'message' => $onlySuperseded
                        ? 'Cloud and NAS records deleted, but FreeRADIUS runtime eviction was superseded by a concurrent operation.'
                        : ($allDisabled
                            ? 'Cloud and NAS records deleted from database, but FreeRADIUS runtime synchronization is disabled by configuration.'
                            : 'Cloud and NAS records deleted from database, but FreeRADIUS runtime cache eviction failed for one or more IPs.'),
                    'runtimeSynced' => false,
                    'operational' => false,
                    'operationalStatus' => $onlySuperseded ? 'CONFIGURATION_SUPERSEDED' : 'DEGRADED_SYNC_PENDING',
                    'superseded' => $superseded,
                    'runtimeSyncDisabled' => $syncOutcome['runtimeSyncDisabled'],
                    'retryable' => !$onlySuperseded,
                    'pendingSyncIps' => $pendingIps,
                    'retryEndpoint' => '/api/v1/mdu/nas/sync/retry',
                    'runtimeSync' => $syncOutcome['runtimeSync'],
                ]),
            ];
        }

        return [
            'status' => 200,
            'body' => array_merge($commonMeta, [
                'success' => true,
                'runtimeSynced' => true,
                'operational' => true,
                'operationalStatus' => 'OPERATIONAL',
                'pendingSyncIps' => [],
                'runtimeSync' => $syncOutcome['runtimeSync'],
            ]),
        ];
    }

    private function runSerializableTransaction($conn, callable $fn, int $maxAttempts = 3)
    {
        for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
            try {
                return $conn->transactional($fn);
            } catch (\PDOException $e) {
                $sqlState = (string)($e->errorInfo[0] ?? $e->getCode());
                $driverCode = (int)($e->errorInfo[1] ?? 0);
                $retryable = $sqlState === '40001'
                    || $driverCode === 1020
                    || $driverCode === 1213
                    || str_contains($e->getMessage(), '1020 Record has changed')
                    || str_contains($e->getMessage(), '1213 Deadlock');
                if (!$retryable || $attempt >= $maxAttempts) {
                    throw $e;
                }
            }
        }

        return $conn->transactional($fn);
    }

    private function error(int $status, string $code, string $message, array $details = []): array
    {
        $body = [
            'success' => false,
            'errorCode' => $code,
            'message' => $message,
        ];
        if ($details !== []) {
            $body['details'] = $details;
        }

        return ['status' => $status, 'body' => $body];
    }
}
