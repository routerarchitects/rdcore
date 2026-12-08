<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Core\Configure;
use Cake\Datasource\ConnectionManager;
use Cake\I18n\FrozenTime;
use Cake\ORM\TableRegistry;

/**
 * Property NAS registration, IP update, secret rotation, deletion,
 * and durable FreeRADIUS runtime cache synchronization.
 */
class MduNasService
{
    private MduServiceAuth $auth;
    private ?RadiusRuntimeSyncInterface $runtimeSync;

    public function __construct(?MduServiceAuth $auth = null, ?RadiusRuntimeSyncInterface $runtimeSync = null)
    {
        $this->auth = $auth ?? new MduServiceAuth();
        $this->runtimeSync = $runtimeSync;
    }

    public function registerNas(array $payload, array $client): array
    {
        $cloudId = (int)($payload['cloudId'] ?? 0);
        $name = trim((string)($payload['name'] ?? ''));
        $publicIp = trim((string)($payload['publicIp'] ?? ''));
        $sharedSecret = (string)($payload['sharedSecret'] ?? '');

        if ($cloudId <= 0) {
            return $this->error(422, 'INVALID_CLOUD_ID', 'cloudId is required.');
        }
        $scopeError = $this->auth->checkCloudScope($client, $cloudId);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }
        if ($name === '' || strlen($name) > 32) {
            return $this->error(422, 'INVALID_NAS_NAME', 'name is required and must be <= 32 characters.');
        }
        if ($publicIp === '' || filter_var($publicIp, FILTER_VALIDATE_IP) === false) {
            return $this->error(422, 'INVALID_PUBLIC_IP', 'publicIp must be a valid IPv4 or IPv6 address.');
        }
        if ($sharedSecret === '' || strlen($sharedSecret) > 60) {
            return $this->error(422, 'INVALID_SHARED_SECRET', 'sharedSecret is required and must be <= 60 characters.');
        }

        $locator = TableRegistry::getTableLocator();
        $cloudsTable = $locator->get('Clouds');
        $nasTable = $locator->get('Nas');
        $syncTable = $locator->get('MduNasRuntimeSyncs');
        $conn = ConnectionManager::get('default');

        $ipLock = $this->acquireIpLock($conn, $publicIp);
        try {
            $txResult = $this->runSerializableNasTransaction($conn, function () use (
                $conn,
                $cloudsTable,
                $nasTable,
                $syncTable,
                $cloudId,
                $name,
                $publicIp,
                $sharedSecret,
                $payload,
                $client
            ) {
                $lockedCloud = $cloudsTable->find()
                    ->where(['Clouds.id' => $cloudId])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$lockedCloud) {
                    return $this->error(404, 'CLOUD_NOT_FOUND', 'Target Cloud does not exist.');
                }

                $existingByIp = $nasTable->find()
                    ->where(['Nas.nasname' => $publicIp])
                    ->order(['Nas.id' => 'ASC'])
                    ->epilog('FOR UPDATE')
                    ->first();
                if ($existingByIp) {
                    if ((int)$existingByIp->cloud_id !== $cloudId) {
                        return $this->error(409, 'PUBLIC_IP_CONFLICT', 'publicIp is already registered to a different Cloud.');
                    }

                    $lockedScopeError = $this->auth->checkCloudScope($client, (int)$existingByIp->cloud_id);
                    if ($lockedScopeError !== null) {
                        return $this->error($lockedScopeError['status'], $lockedScopeError['errorCode'], $lockedScopeError['message']);
                    }

                    $secretChanged = !hash_equals((string)$existingByIp->secret, $sharedSecret);
                    $wasInactive = (int)$existingByIp->active !== 1;
                    $nameChanged = (string)$existingByIp->shortname !== $name;
                    $needsOp = $secretChanged ? 'ROTATE_SECRET' : ($wasInactive ? 'ACTIVATE' : 'REGISTER');

                    if ($secretChanged || $wasInactive || $nameChanged || array_key_exists('description', $payload)) {
                        $nasTable->patchEntity($existingByIp, [
                            'shortname' => $name,
                            'secret' => $sharedSecret,
                            'active' => 1,
                            'description' => trim((string)($payload['description'] ?? $existingByIp->description ?? 'MDU Property NAS')),
                        ]);
                        if (!$nasTable->save($existingByIp)) {
                            return $this->error(422, 'NAS_VALIDATION_FAILED', 'Failed to update NAS registration.', $existingByIp->getErrors());
                        }
                    }

                    $hasPending = $syncTable->exists([
                        'status IN' => ['PENDING', 'FAILED'],
                        'OR' => [
                            ['nas_id' => (int)$existingByIp->id],
                            ['ip_address' => $publicIp],
                        ],
                    ]);

                    $syncTasksById = [];
                    if ($secretChanged || $wasInactive) {
                        $taskRef = $this->upsertSyncTask($conn, (int)$existingByIp->id, $cloudId, $publicIp, $needsOp);
                        $syncTasksById[$taskRef['id']] = $taskRef;
                    }
                    if ($secretChanged || $wasInactive || $hasPending) {
                        foreach ($this->collectPendingTaskRefsForNas($conn, (int)$existingByIp->id, $publicIp) as $pendingRef) {
                            $syncTasksById[$pendingRef['id']] = $syncTasksById[$pendingRef['id']] ?? $pendingRef;
                        }
                    }

                    return [
                        'status' => 200,
                        'entity' => clone $existingByIp,
                        'created' => false,
                        'syncTasks' => array_values($syncTasksById),
                    ];
                }

                $entity = $nasTable->newEntity([
                    'cloud_id' => $cloudId,
                    'nasname' => $publicIp,
                    'shortname' => $name,
                    'secret' => $sharedSecret,
                    'type' => (string)($payload['type'] ?? 'other'),
                    'description' => trim((string)($payload['description'] ?? 'MDU Property NAS')),
                    'connection_type' => 'direct',
                    'coa_port' => (int)($payload['coaPort'] ?? 3799),
                    'active' => 1,
                ]);
                if (!$nasTable->save($entity)) {
                    return $this->error(422, 'NAS_VALIDATION_FAILED', 'Failed to create NAS registration.', $entity->getErrors());
                }

                $syncTask = $this->upsertSyncTask($conn, (int)$entity->id, $cloudId, $publicIp, 'REGISTER');

                return [
                    'status' => 201,
                    'entity' => clone $entity,
                    'created' => true,
                    'syncTasks' => [$syncTask],
                ];
            });
        } finally {
            $this->releaseIpLock($conn, $ipLock);
        }

        if (!isset($txResult['entity'])) {
            return $txResult;
        }

        return $this->finalizeMutationWithSync(
            $txResult['entity'],
            (int)$txResult['status'],
            (bool)$txResult['created'],
            $txResult['syncTasks']
        );
    }

    public function getNas(int $nasId, array $client): array
    {
        $nas = TableRegistry::getTableLocator()->get('Nas')->find()->where(['Nas.id' => $nasId])->first();
        if (!$nas) {
            return $this->error(404, 'NAS_NOT_FOUND', 'NAS registration not found.');
        }

        $scopeError = $this->auth->checkCloudScope($client, (int)$nas->cloud_id);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $pending = $this->findPendingIpsForNas((int)$nas->id, (string)$nas->nasname);

        return ['status' => 200, 'body' => $this->formatNas($nas, null, $pending)];
    }

    public function listByCloud(int $cloudId, array $client): array
    {
        if ($cloudId <= 0) {
            return $this->error(422, 'INVALID_CLOUD_ID', 'cloudId is required.');
        }
        $scopeError = $this->auth->checkCloudScope($client, $cloudId);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $rows = TableRegistry::getTableLocator()->get('Nas')
            ->find()
            ->where(['Nas.cloud_id' => $cloudId])
            ->order(['Nas.id' => 'ASC'])
            ->all();

        $items = [];
        foreach ($rows as $row) {
            $pending = $this->findPendingIpsForNas((int)$row->id, (string)$row->nasname);
            $items[] = $this->formatNas($row, null, $pending);
        }

        return ['status' => 200, 'body' => ['success' => true, 'items' => $items]];
    }

    public function updateNas(int $nasId, array $payload, array $client): array
    {
        if ($nasId <= 0) {
            return $this->error(404, 'NAS_NOT_FOUND', 'NAS registration not found.');
        }

        $requestedIp = null;
        if (array_key_exists('publicIp', $payload)) {
            $newIp = trim((string)$payload['publicIp']);
            if ($newIp === '' || filter_var($newIp, FILTER_VALIDATE_IP) === false) {
                return $this->error(422, 'INVALID_PUBLIC_IP', 'publicIp must be a valid IP address.');
            }
            $requestedIp = $newIp;
        }

        $requestedSecret = null;
        if (array_key_exists('sharedSecret', $payload)) {
            $secret = (string)$payload['sharedSecret'];
            if ($secret === '' || strlen($secret) > 60) {
                return $this->error(422, 'INVALID_SHARED_SECRET', 'sharedSecret must be 1..60 characters.');
            }
            $requestedSecret = $secret;
        }

        $requestedName = null;
        if (array_key_exists('name', $payload)) {
            $name = trim((string)$payload['name']);
            if ($name === '' || strlen($name) > 32) {
                return $this->error(422, 'INVALID_NAS_NAME', 'name must be 1..32 characters.');
            }
            $requestedName = $name;
        }

        $requestedActive = null;
        if (array_key_exists('active', $payload)) {
            $requestedActive = !empty($payload['active']) ? 1 : 0;
        }

        $locator = TableRegistry::getTableLocator();
        $nasTable = $locator->get('Nas');
        $conn = ConnectionManager::get('default');

        $ipLock = $requestedIp !== null ? $this->acquireIpLock($conn, $requestedIp) : null;
        try {
            $txResult = $this->runSerializableNasTransaction($conn, function () use (
                $conn,
                $nasTable,
                $nasId,
                $client,
                $requestedIp,
                $requestedSecret,
                $requestedName,
                $requestedActive
            ) {
                $entity = $nasTable->find()
                    ->where(['Nas.id' => $nasId])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$entity) {
                    return $this->error(404, 'NAS_NOT_FOUND', 'NAS registration not found.');
                }

                $scopeError = $this->auth->checkCloudScope($client, (int)$entity->cloud_id);
                if ($scopeError !== null) {
                    return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
                }

                $oldIp = (string)$entity->nasname;
                $updates = [];
                $syncSpecs = [];

                if ($requestedIp !== null && $requestedIp !== $oldIp) {
                    $conflict = $nasTable->find()
                        ->where(['Nas.nasname' => $requestedIp, 'Nas.id !=' => $nasId])
                        ->epilog('FOR UPDATE')
                        ->first();
                    if ($conflict) {
                        return $this->error(409, 'PUBLIC_IP_CONFLICT', 'publicIp is already registered to another NAS.');
                    }
                    $updates['nasname'] = $requestedIp;
                    $syncSpecs[$oldIp] = 'UPDATE_IP_OLD';
                    $syncSpecs[$requestedIp] = 'UPDATE_IP_NEW';
                }

                if ($requestedSecret !== null) {
                    $updates['secret'] = $requestedSecret;
                    $targetIp = $updates['nasname'] ?? $oldIp;
                    $syncSpecs[$targetIp] = $syncSpecs[$targetIp] ?? 'ROTATE_SECRET';
                }

                if ($requestedName !== null) {
                    $updates['shortname'] = $requestedName;
                }

                if ($requestedActive !== null) {
                    $updates['active'] = $requestedActive;
                    $targetIp = $updates['nasname'] ?? $oldIp;
                    $syncSpecs[$targetIp] = $syncSpecs[$targetIp] ?? ($requestedActive === 1 ? 'ACTIVATE' : 'DEACTIVATE');
                }

                if ($updates !== []) {
                    $nasTable->patchEntity($entity, $updates);
                    if (!$nasTable->save($entity)) {
                        return $this->error(422, 'NAS_VALIDATION_FAILED', 'Failed to update NAS registration.', $entity->getErrors());
                    }
                }

                $syncTasksById = [];
                foreach ($syncSpecs as $ip => $op) {
                    $taskRef = $this->upsertSyncTask($conn, $nasId, (int)$entity->cloud_id, $ip, $op);
                    $syncTasksById[$taskRef['id']] = $taskRef;
                }

                foreach ($this->collectPendingTaskRefsForNas($conn, $nasId) as $pendingRef) {
                    $syncTasksById[$pendingRef['id']] = $syncTasksById[$pendingRef['id']] ?? $pendingRef;
                }

                return [
                    'status' => 200,
                    'entity' => clone $entity,
                    'syncTasks' => array_values($syncTasksById),
                ];
            });
        } finally {
            $this->releaseIpLock($conn, $ipLock);
        }

        if (!isset($txResult['entity'])) {
            return $txResult;
        }

        return $this->finalizeMutationWithSync(
            $txResult['entity'],
            200,
            null,
            $txResult['syncTasks']
        );
    }

    public function deleteNas(int $nasId, array $client): array
    {
        if ($nasId <= 0) {
            return $this->error(404, 'NAS_NOT_FOUND', 'NAS registration not found.');
        }

        $locator = TableRegistry::getTableLocator();
        $nasTable = $locator->get('Nas');
        $conn = ConnectionManager::get('default');

        $txResult = $this->runSerializableNasTransaction($conn, function () use ($conn, $nasTable, $nasId, $client) {
            $entity = $nasTable->find()
                ->where(['Nas.id' => $nasId])
                ->epilog('FOR UPDATE')
                ->first();
            if (!$entity) {
                return $this->error(404, 'NAS_NOT_FOUND', 'NAS registration not found.');
            }

            $scopeError = $this->auth->checkCloudScope($client, (int)$entity->cloud_id);
            if ($scopeError !== null) {
                return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
            }

            $ip = (string)$entity->nasname;
            $cloudId = (int)$entity->cloud_id;

            if (!$nasTable->delete($entity)) {
                throw new \RuntimeException('Failed to delete NAS registration.');
            }

            $taskRef = $this->upsertSyncTask($conn, $nasId, $cloudId, $ip, 'DELETE');
            $syncTasksById = [$taskRef['id'] => $taskRef];
            foreach ($this->collectPendingTaskRefsForNas($conn, $nasId) as $pendingRef) {
                $syncTasksById[$pendingRef['id']] = $syncTasksById[$pendingRef['id']] ?? $pendingRef;
            }

            return [
                'nasId' => $nasId,
                'cloudId' => $cloudId,
                'ip' => $ip,
                'syncTasks' => array_values($syncTasksById),
            ];
        });

        if (!isset($txResult['syncTasks'])) {
            return $txResult;
        }

        $cloudId = (int)$txResult['cloudId'];
        $ip = (string)$txResult['ip'];
        $syncTasks = $txResult['syncTasks'];
        $taskIds = array_map(static fn(array $t): int => (int)$t['id'], $syncTasks);
        $syncResults = $this->executeSyncTasks($syncTasks);
        $remainingFailed = array_values(array_filter(
            $this->loadTasksByIds($taskIds),
            static fn($t): bool => in_array((string)$t->status, ['PENDING', 'FAILED'], true)
        ));
        $pendingIps = array_map(static fn($t): string => (string)$t->ip_address, $remainingFailed);
        $superseded = $this->hasSupersededSyncResult($syncResults) || $nasTable->exists(['Nas.nasname' => $ip]);

        if ($pendingIps !== [] || $superseded) {
            $allDisabled = $pendingIps !== [] && $this->areResultsDisabledOnly($syncResults);
            $onlySuperseded = $pendingIps === [] && $superseded;
            return [
                'status' => 503,
                'body' => [
                    'success' => false,
                    'errorCode' => $onlySuperseded
                        ? 'CONFIGURATION_SUPERSEDED'
                        : ($allDisabled ? 'RUNTIME_SYNC_DISABLED' : 'RUNTIME_SYNC_FAILED'),
                    'message' => $onlySuperseded
                        ? 'NAS deletion was superseded by a concurrent operation before runtime synchronization completed.'
                        : ($allDisabled
                            ? 'NAS deleted from database, but FreeRADIUS runtime synchronization is disabled by configuration.'
                            : 'NAS deleted from database, but FreeRADIUS runtime cache eviction failed.'),
                    'nasId' => $nasId,
                    'cloudId' => $cloudId,
                    'publicIp' => $ip,
                    'deleted' => true,
                    'dbPersisted' => true,
                    'runtimeSynced' => false,
                    'operational' => false,
                    'operationalStatus' => $onlySuperseded ? 'CONFIGURATION_SUPERSEDED' : 'DEGRADED_SYNC_PENDING',
                    'superseded' => $superseded,
                    'runtimeSyncDisabled' => $this->hasDisabledSyncResult($syncResults),
                    'retryable' => !$onlySuperseded,
                    'pendingSyncIps' => $pendingIps,
                    'retryEndpoint' => '/api/v1/mdu/nas/sync/retry',
                    'runtimeSync' => $syncResults,
                ],
            ];
        }

        return [
            'status' => 200,
            'body' => [
                'success' => true,
                'nasId' => $nasId,
                'cloudId' => $cloudId,
                'publicIp' => $ip,
                'deleted' => true,
                'dbPersisted' => true,
                'runtimeSynced' => true,
                'operational' => true,
                'operationalStatus' => 'OPERATIONAL',
                'pendingSyncIps' => [],
                'runtimeSync' => $syncResults,
            ],
        ];
    }

    /**
     * Atomically delete all NAS rows belonging to a Cloud inside the caller's
     * open transaction and enqueue DELETE runtime sync tasks before lock release.
     *
     * @return array{deletedNasCount:int,deletedNasIds:int[],deletedIps:string[],syncTasks:array<int,array{id:int,ip:string,syncGeneration:int}>}
     */
    public function deleteCloudNasInTransaction($conn, int $cloudId): array
    {
        $nasTable = TableRegistry::getTableLocator()->get('Nas');
        $nasEntities = $nasTable->find()
            ->where(['Nas.cloud_id' => $cloudId])
            ->order(['Nas.id' => 'ASC'])
            ->epilog('FOR UPDATE')
            ->all()
            ->toList();

        $deletedNasIds = [];
        $deletedIps = [];
        $syncTasksById = [];

        foreach ($nasEntities as $entity) {
            $nasId = (int)$entity->id;
            $ip = (string)$entity->nasname;

            if (!$nasTable->delete($entity, ['atomic' => false])) {
                throw new \RuntimeException(sprintf('Failed to delete NAS registration %d.', $nasId));
            }

            $deletedNasIds[] = $nasId;
            if ($ip !== '') {
                $deletedIps[] = $ip;
                $taskRef = $this->upsertSyncTask($conn, $nasId, $cloudId, $ip, 'DELETE');
                $syncTasksById[$taskRef['id']] = $taskRef;
                foreach ($this->collectPendingTaskRefsForNas($conn, $nasId, $ip) as $pendingRef) {
                    $syncTasksById[$pendingRef['id']] = $syncTasksById[$pendingRef['id']] ?? $pendingRef;
                }
            } else {
                foreach ($this->collectPendingTaskRefsForNas($conn, $nasId) as $pendingRef) {
                    $syncTasksById[$pendingRef['id']] = $syncTasksById[$pendingRef['id']] ?? $pendingRef;
                }
            }
        }

        return [
            'deletedNasCount' => count($deletedNasIds),
            'deletedNasIds' => $deletedNasIds,
            'deletedIps' => array_values(array_unique($deletedIps)),
            'syncTasks' => array_values($syncTasksById),
        ];
    }

    /**
     * Execute post-commit DELETE runtime sync tasks outside any DB lock/transaction.
     *
     * @param array<int, array{id:int,ip:string,syncGeneration:int}> $syncTasks
     */
    public function executePostDeleteSyncTasks(array $syncTasks): array
    {
        if ($syncTasks === []) {
            return [
                'runtimeSynced' => true,
                'pendingSyncIps' => [],
                'superseded' => false,
                'runtimeSyncDisabled' => false,
                'allDisabled' => false,
                'runtimeSync' => [],
            ];
        }

        $taskIds = array_map(static fn(array $t): int => (int)$t['id'], $syncTasks);
        $syncResults = $this->executeSyncTasks($syncTasks);
        $remainingFailed = array_values(array_filter(
            $this->loadTasksByIds($taskIds),
            static fn($t): bool => in_array((string)$t->status, ['PENDING', 'FAILED'], true)
        ));
        $pendingIps = array_values(array_map(static fn($t): string => (string)$t->ip_address, $remainingFailed));
        $superseded = $this->hasSupersededSyncResult($syncResults);

        return [
            'runtimeSynced' => $pendingIps === [] && !$superseded,
            'pendingSyncIps' => $pendingIps,
            'superseded' => $superseded,
            'runtimeSyncDisabled' => $this->hasDisabledSyncResult($syncResults),
            'allDisabled' => $pendingIps !== [] && $this->areResultsDisabledOnly($syncResults),
            'runtimeSync' => $syncResults,
        ];
    }

    /**
     * Retry failed/pending runtime cache synchronization without repeating DB NAS writes.
     */
    public function retrySync(array $payload, array $client): array
    {
        $cloudId = null;
        if (array_key_exists('cloudId', $payload) && $payload['cloudId'] !== null) {
            if (is_bool($payload['cloudId']) || filter_var($payload['cloudId'], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) === false) {
                return $this->error(422, 'INVALID_CLOUD_ID', 'cloudId must be a positive integer.');
            }
            $cloudId = (int)$payload['cloudId'];
        }

        $nasId = null;
        if (array_key_exists('nasId', $payload) && $payload['nasId'] !== null) {
            if (is_bool($payload['nasId']) || filter_var($payload['nasId'], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) === false) {
                return $this->error(422, 'INVALID_NAS_ID', 'nasId must be a positive integer.');
            }
            $nasId = (int)$payload['nasId'];
        }

        $ipAddress = null;
        if (array_key_exists('ipAddress', $payload) && $payload['ipAddress'] !== null) {
            if (!is_scalar($payload['ipAddress']) || is_bool($payload['ipAddress'])) {
                return $this->error(422, 'INVALID_IP_ADDRESS', 'ipAddress must be a valid IPv4 or IPv6 address.');
            }
            $trimmedIp = trim((string)$payload['ipAddress']);
            if ($trimmedIp === '' || filter_var($trimmedIp, FILTER_VALIDATE_IP) === false) {
                return $this->error(422, 'INVALID_IP_ADDRESS', 'ipAddress must be a valid IPv4 or IPv6 address.');
            }
            $ipAddress = $trimmedIp;
        }

        $scopeError = $this->auth->checkCloudScope($client, $cloudId);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $locator = TableRegistry::getTableLocator();
        $nasTable = $locator->get('Nas');
        $syncTable = $locator->get('MduNasRuntimeSyncs');

        if ($nasId !== null) {
            $nas = $nasTable->find()->where(['Nas.id' => $nasId])->first();
            if ($nas) {
                $nasCloudError = $this->auth->checkCloudScope($client, (int)$nas->cloud_id);
                if ($nasCloudError !== null) {
                    return $this->error($nasCloudError['status'], $nasCloudError['errorCode'], $nasCloudError['message']);
                }
                if ($cloudId !== null && (int)$nas->cloud_id !== $cloudId) {
                    return $this->error(422, 'INVALID_SYNC_FILTER', 'nasId does not belong to the specified cloudId.');
                }
                if (
                    $ipAddress !== null
                    && $ipAddress !== (string)$nas->nasname
                    && !$syncTable->exists(['nas_id' => $nasId, 'ip_address' => $ipAddress])
                ) {
                    return $this->error(422, 'INVALID_SYNC_FILTER', 'ipAddress does not belong to the specified nasId.');
                }
            } else {
                $nasSyncRow = $syncTable->find()->where(['nas_id' => $nasId])->first();
                if ($nasSyncRow) {
                    $nasCloudError = $this->auth->checkCloudScope($client, (int)$nasSyncRow->cloud_id);
                    if ($nasCloudError !== null) {
                        return $this->error($nasCloudError['status'], $nasCloudError['errorCode'], $nasCloudError['message']);
                    }
                    if ($cloudId !== null && (int)$nasSyncRow->cloud_id !== $cloudId) {
                        return $this->error(422, 'INVALID_SYNC_FILTER', 'nasId does not belong to the specified cloudId.');
                    }
                }
                if ($ipAddress !== null) {
                    $ipSyncRow = $syncTable->find()->where(['ip_address' => $ipAddress])->first();
                    if ($ipSyncRow && (int)$ipSyncRow->nas_id !== $nasId) {
                        return $this->error(422, 'INVALID_SYNC_FILTER', 'ipAddress does not belong to the specified nasId.');
                    }
                }
            }
        }

        if ($ipAddress !== null) {
            $ipNas = $nasTable->find()->where(['Nas.nasname' => $ipAddress])->first();
            $ipSyncRow = $syncTable->find()->where(['ip_address' => $ipAddress])->first();
            $ownerCloudId = $ipNas ? (int)$ipNas->cloud_id : ($ipSyncRow ? (int)$ipSyncRow->cloud_id : null);
            if ($ownerCloudId !== null) {
                $ipCloudError = $this->auth->checkCloudScope($client, $ownerCloudId);
                if ($ipCloudError !== null) {
                    return $this->error($ipCloudError['status'], $ipCloudError['errorCode'], $ipCloudError['message']);
                }
                if ($cloudId !== null && $ownerCloudId !== $cloudId) {
                    return $this->error(422, 'INVALID_SYNC_FILTER', 'ipAddress does not belong to the specified cloudId.');
                }
            }
        }

        $query = $syncTable->find()->where(['MduNasRuntimeSyncs.status IN' => ['PENDING', 'FAILED']]);

        if ($cloudId !== null) {
            $query->where(['MduNasRuntimeSyncs.cloud_id' => $cloudId]);
        } elseif ($client['cloudId'] !== null) {
            $query->where(['MduNasRuntimeSyncs.cloud_id' => (int)$client['cloudId']]);
        }
        if ($nasId !== null) {
            $query->where(['MduNasRuntimeSyncs.nas_id' => $nasId]);
        }
        if ($ipAddress !== null) {
            $query->where(['MduNasRuntimeSyncs.ip_address' => $ipAddress]);
        }

        $tasks = $query->order(['MduNasRuntimeSyncs.id' => 'ASC'])->all()->toList();
        $taskRefs = array_map(static fn($t): array => [
            'id' => (int)$t->id,
            'ip' => (string)$t->ip_address,
            'syncGeneration' => (int)($t->sync_generation ?? 1),
        ], $tasks);
        $taskIds = array_map(static fn(array $t): int => (int)$t['id'], $taskRefs);

        if ($taskRefs === []) {
            return [
                'status' => 200,
                'body' => [
                    'success' => true,
                    'runtimeSynced' => true,
                    'operational' => true,
                    'operationalStatus' => 'OPERATIONAL',
                    'retriedCount' => 0,
                    'pendingSyncIps' => [],
                    'runtimeSync' => [],
                ],
            ];
        }

        $syncResults = $this->executeSyncTasks($taskRefs);
        $afterTasks = $this->loadTasksByIds($taskIds);
        $pendingIps = [];
        foreach ($afterTasks as $t) {
            if (in_array((string)$t->status, ['PENDING', 'FAILED'], true)) {
                $pendingIps[] = (string)$t->ip_address;
            }
        }

        if ($pendingIps !== []) {
            $allDisabled = $this->areResultsDisabledOnly($syncResults);
            return [
                'status' => 503,
                'body' => [
                    'success' => false,
                    'errorCode' => $allDisabled ? 'RUNTIME_SYNC_DISABLED' : 'RUNTIME_SYNC_FAILED',
                    'message' => $allDisabled
                        ? 'FreeRADIUS runtime synchronization is disabled by configuration; tasks remain pending.'
                        : 'One or more FreeRADIUS runtime cache evictions failed.',
                    'runtimeSynced' => false,
                    'operational' => false,
                    'operationalStatus' => 'DEGRADED_SYNC_PENDING',
                    'runtimeSyncDisabled' => $this->hasDisabledSyncResult($syncResults),
                    'retryable' => true,
                    'retriedCount' => count($taskIds),
                    'pendingSyncIps' => $pendingIps,
                    'runtimeSync' => $syncResults,
                ],
            ];
        }

        return [
            'status' => 200,
            'body' => [
                'success' => true,
                'runtimeSynced' => true,
                'operational' => true,
                'operationalStatus' => 'OPERATIONAL',
                'retriedCount' => count($taskIds),
                'pendingSyncIps' => [],
                'runtimeSync' => $syncResults,
            ],
        ];
    }

    private function finalizeMutationWithSync($entity, int $okStatus, ?bool $created, array $syncTasks): array
    {
        $syncResults = $syncTasks !== [] ? $this->executeSyncTasks($syncTasks) : [];
        $pendingIps = $this->findPendingIpsForNas((int)$entity->id, (string)$entity->nasname);
        $latest = TableRegistry::getTableLocator()->get('Nas')->find()->where(['Nas.id' => (int)$entity->id])->first();
        $dbStateChanged = $latest === null
            || (string)$latest->nasname !== (string)$entity->nasname
            || !hash_equals((string)$latest->secret, (string)$entity->secret)
            || (int)$latest->active !== (int)$entity->active;
        $superseded = $this->hasSupersededSyncResult($syncResults) || $dbStateChanged;

        $body = $this->formatNas($entity, $created, $pendingIps);
        $body['dbPersisted'] = true;
        $body['runtimeSync'] = $syncResults;

        if ($pendingIps !== [] || $superseded) {
            $allDisabled = $pendingIps !== [] && $this->areResultsDisabledOnly($syncResults);
            $onlySuperseded = $pendingIps === [] && $superseded;
            $body['success'] = false;
            $body['runtimeSynced'] = false;
            $body['operational'] = false;
            $body['operationalStatus'] = $onlySuperseded ? 'CONFIGURATION_SUPERSEDED' : 'DEGRADED_SYNC_PENDING';
            $body['superseded'] = $superseded;
            $body['errorCode'] = $onlySuperseded
                ? 'CONFIGURATION_SUPERSEDED'
                : ($allDisabled ? 'RUNTIME_SYNC_DISABLED' : 'RUNTIME_SYNC_FAILED');
            $body['message'] = $onlySuperseded
                ? 'NAS configuration was superseded by a concurrent update before runtime synchronization completed.'
                : ($allDisabled
                    ? 'NAS database state persisted, but FreeRADIUS runtime synchronization is disabled by configuration.'
                    : 'NAS database state persisted, but FreeRADIUS runtime cache synchronization failed.');
            $body['runtimeSyncDisabled'] = $this->hasDisabledSyncResult($syncResults);
            $body['retryable'] = !$onlySuperseded;
            if (!$onlySuperseded) {
                $body['retryEndpoint'] = '/api/v1/mdu/nas/sync/retry';
            }

            return ['status' => 503, 'body' => $body];
        }

        return ['status' => $okStatus, 'body' => $body];
    }

    private function runSerializableNasTransaction($conn, callable $fn, int $maxAttempts = 3)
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

    private function acquireIpLock($conn, string $ip): string
    {
        $lockName = 'mdu_nas_ip:' . sha1($ip);
        $row = $conn->execute(
            'SELECT GET_LOCK(:lock_name, 10) AS acquired',
            ['lock_name' => $lockName]
        )->fetch('assoc');

        if ((int)($row['acquired'] ?? 0) !== 1) {
            throw new \RuntimeException(sprintf('Timed out waiting for NAS registration lock for IP %s.', $ip));
        }

        return $lockName;
    }

    private function releaseIpLock($conn, ?string $lockName): void
    {
        if ($lockName === null) {
            return;
        }

        try {
            $conn->execute('SELECT RELEASE_LOCK(:lock_name)', ['lock_name' => $lockName]);
        } catch (\Throwable $e) {
            // Preserve the primary transaction outcome or error.
        }
    }

    private function hasSupersededSyncResult(array $syncResults): bool
    {
        foreach ($syncResults as $res) {
            if (!empty($res['superseded'])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Atomically insert or reset a per-IP sync task inside the caller's DB transaction
     * and increment sync_generation so in-flight older workers cannot clobber it.
     *
     * @return array{id:int,ip:string,syncGeneration:int}
     */
    private function upsertSyncTask($conn, int $nasId, int $cloudId, string $ip, string $operation): array
    {
        $nowStr = FrozenTime::now('UTC')->format('Y-m-d H:i:s.u');
        $conn->execute(
            'INSERT INTO mdu_nas_runtime_syncs
                (nas_id, cloud_id, ip_address, operation, status, sync_generation, attempts, last_error, created, modified)
             VALUES
                (:nas_id, :cloud_id, :ip_address, :operation, \'PENDING\', 1, 0, NULL, :created, :modified)
             ON DUPLICATE KEY UPDATE
                nas_id = VALUES(nas_id),
                cloud_id = VALUES(cloud_id),
                operation = VALUES(operation),
                status = \'PENDING\',
                sync_generation = sync_generation + 1,
                last_error = NULL,
                modified = VALUES(modified)',
            [
                'nas_id' => $nasId,
                'cloud_id' => $cloudId,
                'ip_address' => $ip,
                'operation' => $operation,
                'created' => $nowStr,
                'modified' => $nowStr,
            ]
        );

        $row = $conn->execute(
            'SELECT id, ip_address, sync_generation
             FROM mdu_nas_runtime_syncs
             WHERE ip_address = :ip_address
             FOR UPDATE',
            ['ip_address' => $ip]
        )->fetch('assoc');

        if (!is_array($row)) {
            throw new \RuntimeException(sprintf('Failed to read upserted runtime sync row for IP %s.', $ip));
        }

        return [
            'id' => (int)$row['id'],
            'ip' => (string)$row['ip_address'],
            'syncGeneration' => (int)$row['sync_generation'],
        ];
    }

    /**
     * Collect existing PENDING/FAILED sync task references for a NAS inside its transaction.
     *
     * @return array<int, array{id:int,ip:string,syncGeneration:int}>
     */
    private function collectPendingTaskRefsForNas($conn, int $nasId, ?string $ipAddress = null): array
    {
        if ($ipAddress !== null) {
            $rows = $conn->execute(
                'SELECT id, ip_address, sync_generation
                 FROM mdu_nas_runtime_syncs
                 WHERE status IN (\'PENDING\', \'FAILED\')
                   AND (nas_id = :nas_id OR ip_address = :ip_address)
                 ORDER BY id ASC
                 FOR UPDATE',
                ['nas_id' => $nasId, 'ip_address' => $ipAddress]
            )->fetchAll('assoc');
        } else {
            $rows = $conn->execute(
                'SELECT id, ip_address, sync_generation
                 FROM mdu_nas_runtime_syncs
                 WHERE status IN (\'PENDING\', \'FAILED\')
                   AND nas_id = :nas_id
                 ORDER BY id ASC
                 FOR UPDATE',
                ['nas_id' => $nasId]
            )->fetchAll('assoc');
        }

        $refs = [];
        foreach ($rows as $row) {
            $refs[] = [
                'id' => (int)$row['id'],
                'ip' => (string)$row['ip_address'],
                'syncGeneration' => (int)$row['sync_generation'],
            ];
        }

        return $refs;
    }

    /**
     * Execute runtime cache eviction outside any DB transaction/lock, then update
     * mdu_nas_runtime_syncs only if sync_generation has not been superseded.
     *
     * @param array<int, array{id:int,ip:string,syncGeneration:int}> $taskRefs
     */
    private function executeSyncTasks(array $taskRefs): array
    {
        $conn = ConnectionManager::get('default');
        $syncResults = [];
        $syncClient = $this->getRuntimeSync();

        foreach ($taskRefs as $taskRef) {
            $taskId = (int)$taskRef['id'];
            $ip = (string)$taskRef['ip'];
            $expectedGen = (int)$taskRef['syncGeneration'];

            $currentBefore = $conn->execute(
                'SELECT status, sync_generation FROM mdu_nas_runtime_syncs WHERE id = :id',
                ['id' => $taskId]
            )->fetch('assoc');

            if (!is_array($currentBefore) || (int)$currentBefore['sync_generation'] !== $expectedGen) {
                $syncResults[$ip] = [
                    'ok' => false,
                    'status' => 'superseded',
                    'skipped' => true,
                    'alreadyAbsent' => false,
                    'disabled' => false,
                    'exitCode' => 0,
                    'output' => 'Skipped runtime eviction because sync generation was superseded before execution.',
                    'expectedGeneration' => $expectedGen,
                    'currentGeneration' => is_array($currentBefore) ? (int)$currentBefore['sync_generation'] : null,
                    'applied' => false,
                    'alreadySynced' => false,
                    'superseded' => true,
                ];
                continue;
            }

            if ((string)$currentBefore['status'] === 'SYNCED') {
                $syncResults[$ip] = [
                    'ok' => true,
                    'status' => 'already_synced',
                    'skipped' => true,
                    'alreadyAbsent' => false,
                    'disabled' => false,
                    'exitCode' => 0,
                    'output' => 'Skipped redundant runtime eviction because generation is already SYNCED.',
                    'expectedGeneration' => $expectedGen,
                    'currentGeneration' => $expectedGen,
                    'applied' => false,
                    'alreadySynced' => true,
                    'superseded' => false,
                ];
                continue;
            }

            $res = $syncClient->evictClient($ip);
            $nowStr = FrozenTime::now('UTC')->format('Y-m-d H:i:s.u');
            $outcome = strtolower((string)($res['status'] ?? (!empty($res['ok']) ? 'evicted' : 'failed')));
            $isDisabled = $outcome === 'disabled' || !empty($res['disabled']);
            $isSynced = !$isDisabled && in_array($outcome, ['evicted', 'already_absent'], true) && !empty($res['ok']);

            if ($isSynced) {
                $stmt = $conn->execute(
                    'UPDATE mdu_nas_runtime_syncs
                     SET attempts = attempts + 1,
                         last_attempt_at = :last_attempt_at,
                         status = \'SYNCED\',
                         last_error = NULL,
                         synced_at = :synced_at,
                         modified = :modified
                     WHERE id = :id
                       AND sync_generation = :expected_gen
                       AND status IN (\'PENDING\', \'FAILED\')',
                    [
                        'last_attempt_at' => $nowStr,
                        'synced_at' => $nowStr,
                        'modified' => $nowStr,
                        'id' => $taskId,
                        'expected_gen' => $expectedGen,
                    ]
                );
            } elseif ($isDisabled) {
                $err = substr((string)($res['output'] ?? 'Runtime synchronization is disabled by configuration'), 0, 512);
                $stmt = $conn->execute(
                    'UPDATE mdu_nas_runtime_syncs
                     SET attempts = attempts + 1,
                         last_attempt_at = :last_attempt_at,
                         status = \'PENDING\',
                         last_error = :last_error,
                         modified = :modified
                     WHERE id = :id
                       AND sync_generation = :expected_gen
                       AND status IN (\'PENDING\', \'FAILED\')',
                    [
                        'last_attempt_at' => $nowStr,
                        'last_error' => $err,
                        'modified' => $nowStr,
                        'id' => $taskId,
                        'expected_gen' => $expectedGen,
                    ]
                );
            } else {
                $err = substr((string)($res['output'] ?? 'Runtime sync failed'), 0, 512);
                $stmt = $conn->execute(
                    'UPDATE mdu_nas_runtime_syncs
                     SET attempts = attempts + 1,
                         last_attempt_at = :last_attempt_at,
                         status = \'FAILED\',
                         last_error = :last_error,
                         modified = :modified
                     WHERE id = :id
                       AND sync_generation = :expected_gen
                       AND status IN (\'PENDING\', \'FAILED\')',
                    [
                        'last_attempt_at' => $nowStr,
                        'last_error' => $err,
                        'modified' => $nowStr,
                        'id' => $taskId,
                        'expected_gen' => $expectedGen,
                    ]
                );
            }

            $applied = $stmt->rowCount() > 0;
            $alreadySynced = false;
            $superseded = false;
            if (!$applied) {
                $currentRow = $conn->execute(
                    'SELECT status, sync_generation FROM mdu_nas_runtime_syncs WHERE id = :id',
                    ['id' => $taskId]
                )->fetch('assoc');
                if (
                    is_array($currentRow)
                    && (int)$currentRow['sync_generation'] === $expectedGen
                    && (string)$currentRow['status'] === 'SYNCED'
                ) {
                    $alreadySynced = true;
                } else {
                    $superseded = true;
                }
            }

            $res['ok'] = $isSynced || $alreadySynced;
            $res['expectedGeneration'] = $expectedGen;
            $res['applied'] = $applied;
            $res['alreadySynced'] = $alreadySynced;
            $res['superseded'] = $superseded;
            $syncResults[$ip] = $res;
        }

        return $syncResults;
    }

    private function hasDisabledSyncResult(array $syncResults): bool
    {
        foreach ($syncResults as $res) {
            if (($res['status'] ?? '') === 'disabled' || !empty($res['disabled'])) {
                return true;
            }
        }

        return false;
    }

    private function areResultsDisabledOnly(array $syncResults): bool
    {
        $sawDisabled = false;
        foreach ($syncResults as $res) {
            if (!empty($res['ok'])) {
                continue;
            }
            if (($res['status'] ?? '') === 'disabled' || !empty($res['disabled'])) {
                $sawDisabled = true;
                continue;
            }
            return false;
        }

        return $sawDisabled;
    }

    private function loadTasksByIds(array $taskIds): array
    {
        if ($taskIds === []) {
            return [];
        }

        return TableRegistry::getTableLocator()->get('MduNasRuntimeSyncs')
            ->find()
            ->where(['id IN' => $taskIds])
            ->order(['id' => 'ASC'])
            ->all()
            ->toList();
    }

    private function findPendingIpsForNas(int $nasId, string $currentIp): array
    {
        $rows = TableRegistry::getTableLocator()->get('MduNasRuntimeSyncs')
            ->find()
            ->where([
                'status IN' => ['PENDING', 'FAILED'],
                'OR' => [
                    ['nas_id' => $nasId],
                    ['ip_address' => $currentIp],
                ],
            ])
            ->order(['id' => 'ASC'])
            ->all();

        $ips = [];
        foreach ($rows as $row) {
            $ips[] = (string)$row->ip_address;
        }

        return array_values(array_unique($ips));
    }

    private function getRuntimeSync(): RadiusRuntimeSyncInterface
    {
        if ($this->runtimeSync !== null) {
            return $this->runtimeSync;
        }
        $configured = Configure::read('Mdu.nas.runtimeSyncInstance');
        if ($configured instanceof RadiusRuntimeSyncInterface) {
            return $configured;
        }

        return new RadminClientSync();
    }

    private function formatNas($entity, ?bool $created = null, array $pendingSyncIps = []): array
    {
        $synced = $pendingSyncIps === [];
        $out = [
            'success' => $synced,
            'nasId' => (int)$entity->id,
            'cloudId' => (int)$entity->cloud_id,
            'name' => (string)$entity->shortname,
            'publicIp' => (string)$entity->nasname,
            'active' => (bool)$entity->active,
            'hasSecret' => (string)$entity->secret !== '',
            'runtimeSynced' => $synced,
            'operational' => $synced,
            'operationalStatus' => $synced ? 'OPERATIONAL' : 'DEGRADED_SYNC_PENDING',
            'pendingSyncIps' => $pendingSyncIps,
        ];
        if ($created !== null) {
            $out['created'] = $created;
        }

        return $out;
    }

    private function error(int $status, string $code, string $message, array $details = []): array
    {
        $body = ['success' => false, 'errorCode' => $code, 'message' => $message];
        if ($details !== []) {
            $body['details'] = $details;
        }

        return ['status' => $status, 'body' => $body];
    }
}
