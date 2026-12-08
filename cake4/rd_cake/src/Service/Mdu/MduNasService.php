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
        if (!$locator->get('Clouds')->exists(['Clouds.id' => $cloudId])) {
            return $this->error(404, 'CLOUD_NOT_FOUND', 'Target Cloud does not exist.');
        }

        $nasTable = $locator->get('Nas');
        $syncTable = $locator->get('MduNasRuntimeSyncs');
        $conn = ConnectionManager::get('default');

        $txResult = $conn->transactional(function () use (
            $nasTable,
            $syncTable,
            $cloudId,
            $name,
            $publicIp,
            $sharedSecret,
            $payload
        ) {
            $existingByIp = $nasTable->find()->where(['Nas.nasname' => $publicIp])->first();
            if ($existingByIp) {
                if ((int)$existingByIp->cloud_id !== $cloudId) {
                    return $this->error(409, 'PUBLIC_IP_CONFLICT', 'publicIp is already registered to a different Cloud.');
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

                $syncIds = [];
                if ($secretChanged || $wasInactive) {
                    $syncIds[] = $this->upsertSyncTask($syncTable, (int)$existingByIp->id, $cloudId, $publicIp, $needsOp);
                } elseif ($hasPending) {
                    foreach ($syncTable->find()->where([
                        'status IN' => ['PENDING', 'FAILED'],
                        'OR' => [
                            ['nas_id' => (int)$existingByIp->id],
                            ['ip_address' => $publicIp],
                        ],
                    ])->all() as $pendingTask) {
                        $syncIds[] = (int)$pendingTask->id;
                    }
                }

                return [
                    'status' => 200,
                    'entity' => $existingByIp,
                    'created' => false,
                    'syncTaskIds' => array_values(array_unique($syncIds)),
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

            $syncId = $this->upsertSyncTask($syncTable, (int)$entity->id, $cloudId, $publicIp, 'REGISTER');

            return [
                'status' => 201,
                'entity' => $entity,
                'created' => true,
                'syncTaskIds' => [$syncId],
            ];
        });

        if (!isset($txResult['entity'])) {
            return $txResult;
        }

        return $this->finalizeMutationWithSync(
            $txResult['entity'],
            (int)$txResult['status'],
            (bool)$txResult['created'],
            $txResult['syncTaskIds']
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
        $locator = TableRegistry::getTableLocator();
        $nasTable = $locator->get('Nas');
        $entity = $nasTable->find()->where(['Nas.id' => $nasId])->first();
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

        if (array_key_exists('publicIp', $payload)) {
            $newIp = trim((string)$payload['publicIp']);
            if ($newIp === '' || filter_var($newIp, FILTER_VALIDATE_IP) === false) {
                return $this->error(422, 'INVALID_PUBLIC_IP', 'publicIp must be a valid IP address.');
            }
            if ($newIp !== $oldIp) {
                if ($nasTable->exists(['Nas.nasname' => $newIp, 'Nas.id !=' => $nasId])) {
                    return $this->error(409, 'PUBLIC_IP_CONFLICT', 'publicIp is already registered to another NAS.');
                }
                $updates['nasname'] = $newIp;
                $syncSpecs[$oldIp] = 'UPDATE_IP_OLD';
                $syncSpecs[$newIp] = 'UPDATE_IP_NEW';
            }
        }

        if (array_key_exists('sharedSecret', $payload)) {
            $secret = (string)$payload['sharedSecret'];
            if ($secret === '' || strlen($secret) > 60) {
                return $this->error(422, 'INVALID_SHARED_SECRET', 'sharedSecret must be 1..60 characters.');
            }
            $updates['secret'] = $secret;
            $targetIp = $updates['nasname'] ?? $oldIp;
            $syncSpecs[$targetIp] = $syncSpecs[$targetIp] ?? 'ROTATE_SECRET';
        }

        if (array_key_exists('name', $payload)) {
            $name = trim((string)$payload['name']);
            if ($name === '' || strlen($name) > 32) {
                return $this->error(422, 'INVALID_NAS_NAME', 'name must be 1..32 characters.');
            }
            $updates['shortname'] = $name;
        }

        if (array_key_exists('active', $payload)) {
            $newActive = !empty($payload['active']) ? 1 : 0;
            $updates['active'] = $newActive;
            $targetIp = $updates['nasname'] ?? $oldIp;
            $syncSpecs[$targetIp] = $syncSpecs[$targetIp] ?? ($newActive === 1 ? 'ACTIVATE' : 'DEACTIVATE');
        }

        $syncTable = $locator->get('MduNasRuntimeSyncs');
        $conn = ConnectionManager::get('default');

        $txResult = $conn->transactional(function () use ($nasTable, $syncTable, $entity, $updates, $syncSpecs, $nasId) {
            if ($updates !== []) {
                $nasTable->patchEntity($entity, $updates);
                if (!$nasTable->save($entity)) {
                    return $this->error(422, 'NAS_VALIDATION_FAILED', 'Failed to update NAS registration.', $entity->getErrors());
                }
            }

            $syncIds = [];
            foreach ($syncSpecs as $ip => $op) {
                $syncIds[] = $this->upsertSyncTask($syncTable, $nasId, (int)$entity->cloud_id, $ip, $op);
            }

            foreach ($syncTable->find()->where([
                'status IN' => ['PENDING', 'FAILED'],
                'nas_id' => $nasId,
            ])->all() as $pendingTask) {
                $syncIds[] = (int)$pendingTask->id;
            }

            return [
                'status' => 200,
                'entity' => $entity,
                'syncTaskIds' => array_values(array_unique($syncIds)),
            ];
        });

        if (!isset($txResult['entity'])) {
            return $txResult;
        }

        return $this->finalizeMutationWithSync(
            $txResult['entity'],
            200,
            null,
            $txResult['syncTaskIds']
        );
    }

    public function deleteNas(int $nasId, array $client): array
    {
        $locator = TableRegistry::getTableLocator();
        $nasTable = $locator->get('Nas');
        $entity = $nasTable->find()->where(['Nas.id' => $nasId])->first();
        if (!$entity) {
            return $this->error(404, 'NAS_NOT_FOUND', 'NAS registration not found.');
        }

        $scopeError = $this->auth->checkCloudScope($client, (int)$entity->cloud_id);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $ip = (string)$entity->nasname;
        $cloudId = (int)$entity->cloud_id;
        $syncTable = $locator->get('MduNasRuntimeSyncs');
        $conn = ConnectionManager::get('default');

        $syncIds = $conn->transactional(function () use ($nasTable, $syncTable, $entity, $nasId, $cloudId, $ip) {
            if (!$nasTable->delete($entity)) {
                throw new \RuntimeException('Failed to delete NAS registration.');
            }

            $ids = [$this->upsertSyncTask($syncTable, $nasId, $cloudId, $ip, 'DELETE')];
            foreach ($syncTable->find()->where([
                'status IN' => ['PENDING', 'FAILED'],
                'nas_id' => $nasId,
            ])->all() as $pendingTask) {
                $ids[] = (int)$pendingTask->id;
            }

            return array_values(array_unique($ids));
        });

        $syncResults = $this->executeSyncTasks($syncIds);
        $remainingFailed = array_values(array_filter(
            $this->loadTasksByIds($syncIds),
            static fn($t): bool => in_array((string)$t->status, ['PENDING', 'FAILED'], true)
        ));
        $pendingIps = array_map(static fn($t): string => (string)$t->ip_address, $remainingFailed);

        if ($pendingIps !== []) {
            return [
                'status' => 503,
                'body' => [
                    'success' => false,
                    'errorCode' => 'RUNTIME_SYNC_FAILED',
                    'message' => 'NAS deleted from database, but FreeRADIUS runtime cache eviction failed.',
                    'nasId' => $nasId,
                    'cloudId' => $cloudId,
                    'publicIp' => $ip,
                    'deleted' => true,
                    'dbPersisted' => true,
                    'runtimeSynced' => false,
                    'operational' => false,
                    'operationalStatus' => 'DEGRADED_SYNC_PENDING',
                    'retryable' => true,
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
     * Retry failed/pending runtime cache synchronization without repeating DB NAS writes.
     */
    public function retrySync(array $payload, array $client): array
    {
        $cloudId = isset($payload['cloudId']) ? (int)$payload['cloudId'] : null;
        $nasId = isset($payload['nasId']) ? (int)$payload['nasId'] : null;
        $ipAddress = isset($payload['ipAddress']) ? trim((string)$payload['ipAddress']) : '';

        if ($nasId !== null && $nasId > 0) {
            $nas = TableRegistry::getTableLocator()->get('Nas')->find()->where(['Nas.id' => $nasId])->first();
            if ($nas) {
                $cloudId = (int)$nas->cloud_id;
            }
        }

        $scopeError = $this->auth->checkCloudScope($client, $cloudId);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $syncTable = TableRegistry::getTableLocator()->get('MduNasRuntimeSyncs');
        $query = $syncTable->find()->where(['MduNasRuntimeSyncs.status IN' => ['PENDING', 'FAILED']]);

        if ($cloudId !== null && $cloudId > 0) {
            $query->where(['MduNasRuntimeSyncs.cloud_id' => $cloudId]);
        } elseif ($client['cloudId'] !== null) {
            $query->where(['MduNasRuntimeSyncs.cloud_id' => (int)$client['cloudId']]);
        }
        if ($nasId !== null && $nasId > 0) {
            $query->where(['MduNasRuntimeSyncs.nas_id' => $nasId]);
        }
        if ($ipAddress !== '') {
            $query->where(['MduNasRuntimeSyncs.ip_address' => $ipAddress]);
        }

        $tasks = $query->order(['MduNasRuntimeSyncs.id' => 'ASC'])->all()->toList();
        $taskIds = array_map(static fn($t): int => (int)$t->id, $tasks);

        if ($taskIds === []) {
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

        $syncResults = $this->executeSyncTasks($taskIds);
        $afterTasks = $this->loadTasksByIds($taskIds);
        $pendingIps = [];
        foreach ($afterTasks as $t) {
            if (in_array((string)$t->status, ['PENDING', 'FAILED'], true)) {
                $pendingIps[] = (string)$t->ip_address;
            }
        }

        if ($pendingIps !== []) {
            return [
                'status' => 503,
                'body' => [
                    'success' => false,
                    'errorCode' => 'RUNTIME_SYNC_FAILED',
                    'message' => 'One or more FreeRADIUS runtime cache evictions failed.',
                    'runtimeSynced' => false,
                    'operational' => false,
                    'operationalStatus' => 'DEGRADED_SYNC_PENDING',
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

    private function finalizeMutationWithSync($entity, int $okStatus, ?bool $created, array $syncTaskIds): array
    {
        $syncResults = $syncTaskIds !== [] ? $this->executeSyncTasks($syncTaskIds) : [];
        $pendingIps = $this->findPendingIpsForNas((int)$entity->id, (string)$entity->nasname);
        $body = $this->formatNas($entity, $created, $pendingIps);
        $body['dbPersisted'] = true;
        $body['runtimeSync'] = $syncResults;

        if ($pendingIps !== []) {
            $body['success'] = false;
            $body['errorCode'] = 'RUNTIME_SYNC_FAILED';
            $body['message'] = 'NAS database state persisted, but FreeRADIUS runtime cache synchronization failed.';
            $body['retryable'] = true;
            $body['retryEndpoint'] = '/api/v1/mdu/nas/sync/retry';

            return ['status' => 503, 'body' => $body];
        }

        return ['status' => $okStatus, 'body' => $body];
    }

    private function upsertSyncTask($syncTable, int $nasId, int $cloudId, string $ip, string $operation): int
    {
        $now = FrozenTime::now('UTC');
        $existing = $syncTable->find()->where(['ip_address' => $ip])->first();
        if ($existing) {
            $syncTable->patchEntity($existing, [
                'nas_id' => $nasId,
                'cloud_id' => $cloudId,
                'operation' => $operation,
                'status' => 'PENDING',
                'last_error' => null,
                'modified' => $now,
            ]);
            $syncTable->saveOrFail($existing);

            return (int)$existing->id;
        }

        $created = $syncTable->newEntity([
            'nas_id' => $nasId,
            'cloud_id' => $cloudId,
            'ip_address' => $ip,
            'operation' => $operation,
            'status' => 'PENDING',
            'attempts' => 0,
            'created' => $now,
            'modified' => $now,
        ]);
        $syncTable->saveOrFail($created);

        return (int)$created->id;
    }

    private function executeSyncTasks(array $taskIds): array
    {
        $syncTable = TableRegistry::getTableLocator()->get('MduNasRuntimeSyncs');
        $tasks = $this->loadTasksByIds($taskIds);
        $syncResults = [];
        $syncClient = $this->getRuntimeSync();

        foreach ($tasks as $task) {
            $ip = (string)$task->ip_address;
            $res = $syncClient->evictClient($ip);
            $syncResults[$ip] = $res;
            $now = FrozenTime::now('UTC');

            $syncTable->patchEntity($task, [
                'attempts' => (int)$task->attempts + 1,
                'last_attempt_at' => $now,
                'status' => !empty($res['ok']) ? 'SYNCED' : 'FAILED',
                'last_error' => !empty($res['ok']) ? null : substr((string)($res['output'] ?? 'Runtime sync failed'), 0, 512),
                'synced_at' => !empty($res['ok']) ? $now : $task->synced_at,
                'modified' => $now,
            ]);
            $syncTable->saveOrFail($task);
        }

        return $syncResults;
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
