<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Datasource\ConnectionManager;
use Cake\ORM\TableRegistry;
use Throwable;

/**
 * Explicit and automatic Realm provisioning (including realm_ssids, realm_vlans, and profiles prerequisites).
 */
class MduRealmService
{
    private MduServiceAuth $auth;

    public function __construct(?MduServiceAuth $auth = null)
    {
        $this->auth = $auth ?? new MduServiceAuth();
    }

    public function ensureRealm(array $payload, array $client): array
    {
        $cloudId = (int)($payload['cloudId'] ?? 0);
        $name = trim((string)($payload['name'] ?? ''));
        $externalReference = trim((string)($payload['externalReference'] ?? ''));

        if ($cloudId <= 0) {
            return $this->error(422, 'INVALID_CLOUD_ID', 'cloudId is required.');
        }
        $scopeError = $this->auth->checkCloudScope($client, $cloudId);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }
        if ($name === '' || strlen($name) > 64) {
            return $this->error(422, 'INVALID_REALM_NAME', 'name is required and must be <= 64 characters.');
        }
        if (strlen($externalReference) > 128) {
            return $this->error(422, 'INVALID_EXTERNAL_REFERENCE', 'externalReference must be <= 128 characters.');
        }

        $locator = TableRegistry::getTableLocator();
        $clouds = $locator->get('Clouds');
        $realms = $locator->get('Realms');
        $conn = ConnectionManager::get('default');

        try {
            return $this->runSerializableTransaction($conn, function () use ($locator, $clouds, $realms, $cloudId, $name, $externalReference, $payload) {
                // Level 1 lock: parent Cloud (serialized with deleteCloud)
                $lockedCloud = $clouds->find()
                    ->where(['Clouds.id' => $cloudId])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$lockedCloud) {
                    return $this->error(404, 'CLOUD_NOT_FOUND', 'Target Cloud does not exist.');
                }

                $existing = null;
                if ($externalReference !== '') {
                    $existing = $realms->find()
                        ->where([
                            'Realms.cloud_id' => $cloudId,
                            'Realms.external_reference' => $externalReference,
                        ])
                        ->epilog('FOR UPDATE')
                        ->first();
                } else {
                    $existing = $realms->find()
                        ->where([
                            'Realms.cloud_id' => $cloudId,
                            'Realms.name' => $name,
                        ])
                        ->epilog('FOR UPDATE')
                        ->first();
                }

                $created = false;
                if ($existing) {
                    $realm = $existing;
                } else {
                    $resolvedName = $name;
                    if ($realms->exists(['Realms.name' => $resolvedName])) {
                        if ($externalReference === '') {
                            return $this->error(409, 'REALM_NAME_CONFLICT', 'A Realm with this name already exists.');
                        }
                        // Automatic SSID Realm creation disambiguates globally unique realms.name deterministically.
                        $suffix = '-' . substr(hash('sha256', $cloudId . ':' . $externalReference), 0, 8);
                        $resolvedName = substr($name, 0, 64 - strlen($suffix)) . $suffix;
                    }

                    $realm = $realms->newEntity([
                        'cloud_id' => $cloudId,
                        'name' => $resolvedName,
                        'external_reference' => $externalReference !== '' ? $externalReference : null,
                        't_c_content' => '',
                        'suffix' => trim((string)($payload['suffix'] ?? '')),
                        'suffix_permanent_users' => !empty($payload['suffixPermanentUsers']) ? 1 : 0,
                        'suffix_vouchers' => !empty($payload['suffixVouchers']) ? 1 : 0,
                        'suffix_devices' => !empty($payload['suffixDevices']) ? 1 : 0,
                    ]);

                    if (!$realms->save($realm)) {
                        return $this->error(422, 'REALM_VALIDATION_FAILED', 'Failed to create Realm.', $realm->getErrors());
                    }
                    $created = true;
                }

                $prereqs = $this->ensurePrerequisites($locator, $realm, $payload);

                return [
                    'status' => $created ? 201 : 200,
                    'body' => [
                        'success' => true,
                        'created' => $created,
                        'realmId' => (int)$realm->id,
                        'cloudId' => (int)$realm->cloud_id,
                        'name' => (string)$realm->name,
                        'externalReference' => $realm->external_reference !== null ? (string)$realm->external_reference : null,
                        'prerequisites' => $prereqs,
                    ],
                ];
            });
        } catch (Throwable $e) {
            if ($externalReference !== '' && $this->isDuplicateConstraintException($e)) {
                $existing = $realms->find()
                    ->where(['Realms.cloud_id' => $cloudId, 'Realms.external_reference' => $externalReference])
                    ->first();
                if ($existing) {
                    return [
                        'status' => 200,
                        'body' => [
                            'success' => true,
                            'created' => false,
                            'realmId' => (int)$existing->id,
                            'cloudId' => (int)$existing->cloud_id,
                            'name' => (string)$existing->name,
                            'externalReference' => (string)$existing->external_reference,
                        ],
                    ];
                }
            }

            return $this->error(500, 'REALM_ENSURE_FAILED', $e->getMessage());
        }
    }

    public function listByCloud(int $cloudId, array $client): array
    {
        if ($cloudId <= 0) {
            return $this->error(422, 'INVALID_CLOUD_ID', 'cloudId is required.');
        }

        if ($client['cloudId'] !== null && (int)$client['cloudId'] !== $cloudId) {
            return $this->error(403, 'FORBIDDEN_CLOUD_SCOPE', 'Service client is not authorized for the target cloud.');
        }

        $realms = TableRegistry::getTableLocator()->get('Realms');
        $query = $realms->find()->where(['Realms.cloud_id' => $cloudId])->order(['Realms.id' => 'ASC']);
        if ($client['realmId'] !== null) {
            $query->where(['Realms.id' => (int)$client['realmId']]);
        }

        $items = [];
        foreach ($query->all() as $r) {
            $items[] = [
                'realmId' => (int)$r->id,
                'cloudId' => (int)$r->cloud_id,
                'name' => (string)$r->name,
                'externalReference' => $r->external_reference !== null ? (string)$r->external_reference : null,
            ];
        }

        return ['status' => 200, 'body' => ['success' => true, 'items' => $items]];
    }

    public function getRealm(int $realmId, array $client): array
    {
        $realms = TableRegistry::getTableLocator()->get('Realms');
        $entity = $realms->find()->where(['Realms.id' => $realmId])->first();
        if (!$entity) {
            return $this->error(404, 'REALM_NOT_FOUND', 'Realm not found.');
        }

        $scopeError = $this->auth->checkTenantScope($client, $realmId, (int)$entity->cloud_id);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        return [
            'status' => 200,
            'body' => [
                'success' => true,
                'realmId' => (int)$entity->id,
                'cloudId' => (int)$entity->cloud_id,
                'name' => (string)$entity->name,
                'externalReference' => $entity->external_reference !== null ? (string)$entity->external_reference : null,
            ],
        ];
    }

    public function updateRealm(int $realmId, array $payload, array $client): array
    {
        $realms = TableRegistry::getTableLocator()->get('Realms');
        $entity = $realms->find()->where(['Realms.id' => $realmId])->first();
        if (!$entity) {
            return $this->error(404, 'REALM_NOT_FOUND', 'Realm not found.');
        }

        $scopeError = $this->auth->checkTenantScope($client, $realmId, (int)$entity->cloud_id);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $updates = [];
        if (array_key_exists('name', $payload)) {
            $name = trim((string)$payload['name']);
            if ($name === '' || strlen($name) > 64) {
                return $this->error(422, 'INVALID_REALM_NAME', 'name must be 1..64 characters.');
            }
            $updates['name'] = $name;
        }

        if ($updates !== []) {
            $realms->patchEntity($entity, $updates);
            if (!$realms->save($entity)) {
                return $this->error(422, 'REALM_VALIDATION_FAILED', 'Failed to update Realm.', $entity->getErrors());
            }
        }

        return [
            'status' => 200,
            'body' => [
                'success' => true,
                'realmId' => (int)$entity->id,
                'cloudId' => (int)$entity->cloud_id,
                'name' => (string)$entity->name,
                'externalReference' => $entity->external_reference !== null ? (string)$entity->external_reference : null,
            ],
        ];
    }

    public function deleteRealm(int $realmId, array $client): array
    {
        if ($realmId <= 0) {
            return $this->error(404, 'REALM_NOT_FOUND', 'Realm not found.');
        }

        $locator = TableRegistry::getTableLocator();
        $realms = $locator->get('Realms');
        $conn = ConnectionManager::get('default');

        return $this->runSerializableTransaction($conn, function () use ($conn, $realms, $realmId, $client) {
            $entity = $realms->find()
                ->where(['Realms.id' => $realmId])
                ->epilog('FOR UPDATE')
                ->first();
            if (!$entity) {
                return $this->error(404, 'REALM_NOT_FOUND', 'Realm not found.');
            }

            $scopeError = $this->auth->checkTenantScope(
                $client,
                (int)$entity->id,
                $entity->cloud_id !== null ? (int)$entity->cloud_id : null
            );
            if ($scopeError !== null) {
                return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
            }

            $deps = [
                'mduCredentials' => $this->lockedDependencyCount($conn, 'mdu_credentials', 'realm_id', $realmId),
                'mduOccupancyFences' => $this->lockedDependencyCount($conn, 'mdu_occupancy_fences', 'realm_id', $realmId),
                'permanentUsers' => $this->lockedDependencyCount($conn, 'permanent_users', 'realm_id', $realmId),
                'dynamicClientRealms' => $this->lockedDependencyCount($conn, 'dynamic_client_realms', 'realm_id', $realmId),
            ];
            $blocking = array_filter($deps, static fn(int $cnt): bool => $cnt > 0);
            if ($blocking !== []) {
                return [
                    'status' => 409,
                    'body' => [
                        'success' => false,
                        'errorCode' => 'REALM_HAS_DEPENDENCIES',
                        'message' => 'Cannot delete Realm while dependent credentials, fences, permanent users, or dynamic clients exist.',
                        'dependencies' => $blocking,
                    ],
                ];
            }

            if (!$realms->delete($entity)) {
                throw new \RuntimeException('Failed to delete Realm.');
            }

            return ['status' => 200, 'body' => ['success' => true, 'realmId' => $realmId, 'deleted' => true]];
        });
    }

    public function ensureSsid(int $realmId, array $payload, array $client): array
    {
        if ($realmId <= 0) {
            return $this->error(404, 'REALM_NOT_FOUND', 'Realm not found.');
        }

        $ssidName = trim((string)($payload['name'] ?? ''));
        if ($ssidName === '' || strlen($ssidName) > 32) {
            return $this->error(422, 'INVALID_SSID_NAME', 'SSID name is required and must be <= 32 characters.');
        }

        $locator = TableRegistry::getTableLocator();
        $realms = $locator->get('Realms');
        $ssids = $locator->get('RealmSsids');
        $conn = ConnectionManager::get('default');

        return $this->runSerializableTransaction($conn, function () use ($realms, $ssids, $realmId, $ssidName, $payload, $client) {
            $realm = $realms->find()->where(['Realms.id' => $realmId])->epilog('FOR UPDATE')->first();
            if (!$realm) {
                return $this->error(404, 'REALM_NOT_FOUND', 'Realm not found.');
            }
            $scopeError = $this->auth->checkTenantScope($client, $realmId, $realm->cloud_id !== null ? (int)$realm->cloud_id : null);
            if ($scopeError !== null) {
                return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
            }

            $existing = $ssids->find()->where(['RealmSsids.realm_id' => $realmId, 'RealmSsids.name' => $ssidName])->first();
            if ($existing) {
                return [
                    'status' => 200,
                    'body' => ['success' => true, 'created' => false, 'realmSsidId' => (int)$existing->id, 'realmId' => $realmId, 'name' => (string)$existing->name],
                ];
            }

            $entity = $ssids->newEntity([
                'realm_id' => $realmId,
                'name' => $ssidName,
                'ssid_type' => (string)($payload['ssidType'] ?? 'standalone'),
            ]);
            $ssids->saveOrFail($entity);

            return [
                'status' => 201,
                'body' => ['success' => true, 'created' => true, 'realmSsidId' => (int)$entity->id, 'realmId' => $realmId, 'name' => (string)$entity->name],
            ];
        });
    }

    public function ensureVlan(int $realmId, array $payload, array $client): array
    {
        if ($realmId <= 0) {
            return $this->error(404, 'REALM_NOT_FOUND', 'Realm not found.');
        }

        $vlan = (int)($payload['vlan'] ?? 0);
        if ($vlan < 1 || $vlan > 4094) {
            return $this->error(422, 'INVALID_VLAN', 'vlan must be between 1 and 4094.');
        }

        $locator = TableRegistry::getTableLocator();
        $realms = $locator->get('Realms');
        $vlans = $locator->get('RealmVlans');
        $conn = ConnectionManager::get('default');

        return $this->runSerializableTransaction($conn, function () use ($realms, $vlans, $realmId, $vlan, $payload, $client) {
            $realm = $realms->find()->where(['Realms.id' => $realmId])->epilog('FOR UPDATE')->first();
            if (!$realm) {
                return $this->error(404, 'REALM_NOT_FOUND', 'Realm not found.');
            }
            $scopeError = $this->auth->checkTenantScope($client, $realmId, $realm->cloud_id !== null ? (int)$realm->cloud_id : null);
            if ($scopeError !== null) {
                return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
            }

            $existing = $vlans->find()->where(['RealmVlans.realm_id' => $realmId, 'RealmVlans.vlan' => $vlan])->first();
            if ($existing) {
                return [
                    'status' => 200,
                    'body' => ['success' => true, 'created' => false, 'realmVlanId' => (int)$existing->id, 'realmId' => $realmId, 'vlan' => (int)$existing->vlan, 'name' => (string)$existing->name],
                ];
            }

            $vName = trim((string)($payload['name'] ?? ('VLAN-' . $vlan)));
            $entity = $vlans->newEntity([
                'realm_id' => $realmId,
                'vlan' => $vlan,
                'name' => substr($vName, 0, 100),
                'comment' => substr(trim((string)($payload['comment'] ?? '')), 0, 255),
            ]);
            $vlans->saveOrFail($entity);

            return [
                'status' => 201,
                'body' => ['success' => true, 'created' => true, 'realmVlanId' => (int)$entity->id, 'realmId' => $realmId, 'vlan' => (int)$entity->vlan, 'name' => (string)$entity->name],
            ];
        });
    }

    private function ensurePrerequisites($locator, $realm, array $payload): array
    {
        $out = ['ssidIds' => [], 'vlanIds' => [], 'profileId' => null];
        $realmId = (int)$realm->id;
        $cloudId = (int)$realm->cloud_id;

        $ssidName = trim((string)($payload['ssidName'] ?? $payload['ssid'] ?? ''));
        if ($ssidName !== '') {
            $ssids = $locator->get('RealmSsids');
            $s = $ssids->find()->where(['realm_id' => $realmId, 'name' => $ssidName])->first();
            if (!$s) {
                $s = $ssids->newEntity(['realm_id' => $realmId, 'name' => substr($ssidName, 0, 32), 'ssid_type' => 'standalone']);
                $ssids->saveOrFail($s);
            }
            $out['ssidIds'][] = (int)$s->id;
        }

        if (!empty($payload['vlans']) && is_array($payload['vlans'])) {
            $vlans = $locator->get('RealmVlans');
            foreach ($payload['vlans'] as $item) {
                $vlanNum = is_array($item) ? (int)($item['vlan'] ?? 0) : (int)$item;
                if ($vlanNum < 1 || $vlanNum > 4094) {
                    continue;
                }
                $v = $vlans->find()->where(['realm_id' => $realmId, 'vlan' => $vlanNum])->first();
                if (!$v) {
                    $vName = is_array($item) ? trim((string)($item['name'] ?? ('VLAN-' . $vlanNum))) : ('VLAN-' . $vlanNum);
                    $v = $vlans->newEntity(['realm_id' => $realmId, 'vlan' => $vlanNum, 'name' => substr($vName, 0, 100), 'comment' => '']);
                    $vlans->saveOrFail($v);
                }
                $out['vlanIds'][] = (int)$v->id;
            }
        }

        $ensureProfile = $payload['ensureDefaultProfile'] ?? true;
        if ($ensureProfile) {
            $profiles = $locator->get('Profiles');
            $p = $profiles->find()->where(['cloud_id' => $cloudId])->order(['id' => 'ASC'])->first();
            if (!$p) {
                $pName = trim((string)($payload['profileName'] ?? ('MDU-Default-' . $cloudId)));
                $p = $profiles->newEntity(['name' => substr($pName, 0, 128), 'cloud_id' => $cloudId]);
                $profiles->saveOrFail($p);
            }
            $out['profileId'] = (int)$p->id;
        }

        return $out;
    }

    private function lockedDependencyCount($conn, string $table, string $column, int $parentId): int
    {
        $allowed = [
            'mdu_credentials' => 'realm_id',
            'mdu_occupancy_fences' => 'realm_id',
            'permanent_users' => 'realm_id',
            'dynamic_client_realms' => 'realm_id',
        ];
        if (!isset($allowed[$table]) || $allowed[$table] !== $column) {
            throw new \InvalidArgumentException('Unsupported dependency check table.');
        }

        $row = $conn->execute(
            sprintf('SELECT COUNT(*) AS cnt FROM `%s` WHERE `%s` = :parent_id LOCK IN SHARE MODE', $table, $column),
            ['parent_id' => $parentId]
        )->fetch('assoc');

        return (int)($row['cnt'] ?? 0);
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

    private function isDuplicateConstraintException(Throwable $e): bool
    {
        for ($cur = $e; $cur !== null; $cur = $cur->getPrevious()) {
            if ($cur instanceof \PDOException) {
                $sqlState = (string)($cur->errorInfo[0] ?? $cur->getCode());
                $driverCode = (int)($cur->errorInfo[1] ?? 0);
                if ($sqlState === '23000' || $driverCode === 1062) {
                    return true;
                }
            }
            $msg = strtolower($cur->getMessage());
            if (str_contains($msg, 'duplicate entry') || str_contains($msg, '1062') || str_contains($msg, 'unique constraint')) {
                return true;
            }
        }

        return false;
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
