<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Datasource\ConnectionManager;
use Cake\ORM\TableRegistry;
use PDOException;
use Throwable;

/**
 * Atomic, idempotent Dynamic Client registration and Realm association management.
 */
class MduDynamicClientService
{
    private MduServiceAuth $auth;

    public function __construct(?MduServiceAuth $auth = null)
    {
        $this->auth = $auth ?? new MduServiceAuth();
    }

    public function registerDynamicClient(array $payload, array $client): array
    {
        $parsed = $this->normalizeRegistrationConfig($payload, $client);
        if (!$parsed['ok']) {
            return $parsed['error'];
        }
        $config = $parsed['config'];
        $cloudId = $config['cloudId'];
        $name = $config['name'];
        $nasIdentifier = $config['nasIdentifier'];
        $effectiveRealmIds = $config['realmIds'];

        $locator = TableRegistry::getTableLocator();
        $cloudsTable = $locator->get('Clouds');
        $realmsTable = $locator->get('Realms');
        $dcTable = $locator->get('DynamicClients');
        $dcrTable = $locator->get('DynamicClientRealms');
        $dcsTable = $locator->get('DynamicClientSettings');
        $conn = ConnectionManager::get('default');

        try {
            return MduTransactionRetry::runWithRetry($conn, function () use (
                $cloudsTable,
                $realmsTable,
                $dcTable,
                $dcrTable,
                $dcsTable,
                $cloudId,
                $name,
                $nasIdentifier,
                $effectiveRealmIds,
                $config
            ) {
                // Level 1 lock: parent Cloud (serialized with deleteCloud)
                $lockedCloud = $cloudsTable->find()
                    ->where(['Clouds.id' => $cloudId])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$lockedCloud) {
                    return $this->error(404, 'CLOUD_NOT_FOUND', 'Target Cloud does not exist.');
                }

                // Level 2 lock: referenced Realms in deterministic ascending order (supports cross-Cloud Realms)
                if ($effectiveRealmIds !== []) {
                    $lockedRealms = $realmsTable->find()
                        ->where(['Realms.id IN' => $effectiveRealmIds])
                        ->order(['Realms.id' => 'ASC'])
                        ->epilog('FOR UPDATE')
                        ->all()
                        ->toList();
                    $foundIds = array_map(static fn($r): int => (int)$r->id, $lockedRealms);
                    foreach ($effectiveRealmIds as $rid) {
                        if (!in_array($rid, $foundIds, true)) {
                            return $this->error(422, 'REALM_NOT_FOUND', sprintf('Referenced Realm %d does not exist.', $rid));
                        }
                    }
                }

                // Level 3 lock: Dynamic Client by globally unique nasIdentifier
                $existing = $dcTable->find()
                    ->where(['DynamicClients.nasidentifier' => $nasIdentifier])
                    ->epilog('FOR UPDATE')
                    ->first();

                if ($existing) {
                    if ((int)$existing->cloud_id !== $cloudId) {
                        return $this->error(409, 'NAS_IDENTIFIER_CONFLICT', 'nasIdentifier is already registered to another Cloud.');
                    }

                    $assignedRealms = $this->normalizeIntList(
                        $dcrTable->find()
                            ->where(['dynamic_client_id' => $existing->id])
                            ->all()
                            ->extract('realm_id')
                            ->toList()
                    );
                    $existingSettings = $this->loadSettingsMap($dcsTable, (int)$existing->id);

                    if ($this->matchesRequestedConfig($existing, $assignedRealms, $existingSettings, $config)) {
                        return [
                            'status' => 200,
                            'body' => $this->formatDynamicClient($existing, $assignedRealms, false, $existingSettings),
                        ];
                    }

                    return $this->error(
                        409,
                        'DYNAMIC_CLIENT_CONFLICT',
                        'Dynamic Client already exists with a different configuration; use PATCH or PUT to modify it.'
                    );
                }

                // Only check same-Cloud name uniqueness when creating a new Dynamic Client.
                $nameConflict = $dcTable->find()
                    ->where([
                        'DynamicClients.cloud_id' => $cloudId,
                        'DynamicClients.name' => $name,
                    ])
                    ->epilog('FOR UPDATE')
                    ->first();
                if ($nameConflict) {
                    return $this->error(409, 'DYNAMIC_CLIENT_NAME_CONFLICT', 'Dynamic Client name is already in use within this Cloud.');
                }

                $dc = $dcTable->newEntity([
                    'cloud_id' => $cloudId,
                    'name' => $name,
                    'nasidentifier' => $nasIdentifier,
                    'calledstationid' => $config['calledStationId'],
                    'last_contact_ip' => '',
                    'timezone' => $config['timezone'],
                    'active' => $config['active'],
                    'type' => $config['type'],
                    'default_vlan' => $config['defaultVlan'],
                    'default_key' => $config['defaultKey'],
                ]);
                if (!$dcTable->save($dc)) {
                    $errors = $dc->getErrors();
                    if (!empty($errors['nasidentifier'])) {
                        throw new \RuntimeException('DYNAMIC_CLIENT_CONCURRENT_DUP');
                    }
                    throw new \RuntimeException('DYNAMIC_CLIENT_VALIDATION_FAILED:' . json_encode($errors));
                }

                $this->syncRealms($dcrTable, (int)$dc->id, $effectiveRealmIds);
                $this->syncPpskSettings($dcsTable, (int)$dc->id, $config['settings']);
                $savedSettings = $this->loadSettingsMap($dcsTable, (int)$dc->id);

                return [
                    'status' => 201,
                    'body' => $this->formatDynamicClient($dc, $effectiveRealmIds, true, $savedSettings),
                ];
            });
        } catch (Throwable $e) {
            if ($this->isValidationFailure($e)) {
                return $this->error(422, 'DYNAMIC_CLIENT_VALIDATION_FAILED', 'Failed to save Dynamic Client.');
            }

            if ($e->getMessage() === 'DYNAMIC_CLIENT_CONCURRENT_DUP' || $this->isDuplicateConstraintException($e)) {
                $existing = $dcTable->find()->where(['DynamicClients.nasidentifier' => $nasIdentifier])->first();
                if ($existing) {
                    if ((int)$existing->cloud_id !== $cloudId) {
                        return $this->error(409, 'NAS_IDENTIFIER_CONFLICT', 'nasIdentifier is already registered to another Cloud.');
                    }

                    $assignedRealms = $this->normalizeIntList(
                        $dcrTable->find()
                            ->where(['dynamic_client_id' => $existing->id])
                            ->all()
                            ->extract('realm_id')
                            ->toList()
                    );
                    $existingSettings = $this->loadSettingsMap($dcsTable, (int)$existing->id);

                    if ($this->matchesRequestedConfig($existing, $assignedRealms, $existingSettings, $config)) {
                        return [
                            'status' => 200,
                            'body' => $this->formatDynamicClient($existing, $assignedRealms, false, $existingSettings),
                        ];
                    }

                    return $this->error(
                        409,
                        'DYNAMIC_CLIENT_CONFLICT',
                        'Dynamic Client already exists with a different configuration; use PATCH or PUT to modify it.'
                    );
                }

                return $this->error(409, 'DYNAMIC_CLIENT_CONFLICT', 'Concurrent uniqueness conflict during Dynamic Client registration.');
            }

            return $this->error(500, 'DYNAMIC_CLIENT_REGISTER_FAILED', $e->getMessage());
        }
    }

    public function getByNasIdentifier(string $nasIdentifier, array $client): array
    {
        $nasIdentifier = trim($nasIdentifier);
        if ($nasIdentifier === '') {
            return $this->error(422, 'INVALID_NAS_IDENTIFIER', 'nasIdentifier is required.');
        }

        $locator = TableRegistry::getTableLocator();
        $dc = $locator->get('DynamicClients')->find()
            ->where(['DynamicClients.nasidentifier' => $nasIdentifier])
            ->first();
        if (!$dc) {
            return $this->error(404, 'DYNAMIC_CLIENT_NOT_FOUND', 'Dynamic Client not found.');
        }

        $scopeError = $this->auth->checkCloudScope($client, (int)$dc->cloud_id);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $realmIds = $locator->get('DynamicClientRealms')->find()
            ->where(['dynamic_client_id' => $dc->id])
            ->all()
            ->extract('realm_id')
            ->toList();
        $settings = $this->loadSettingsMap($locator->get('DynamicClientSettings'), (int)$dc->id);

        return ['status' => 200, 'body' => $this->formatDynamicClient($dc, array_map('intval', $realmIds), null, $settings)];
    }

    public function updateDynamicClient(int $dynamicClientId, array $payload, array $client): array
    {
        if ($dynamicClientId <= 0) {
            return $this->error(404, 'DYNAMIC_CLIENT_NOT_FOUND', 'Dynamic Client not found.');
        }

        $locator = TableRegistry::getTableLocator();
        $cloudsTable = $locator->get('Clouds');
        $dcTable = $locator->get('DynamicClients');
        $dcrTable = $locator->get('DynamicClientRealms');
        $dcsTable = $locator->get('DynamicClientSettings');
        $realmsTable = $locator->get('Realms');

        $dcPreview = $dcTable->find()->where(['DynamicClients.id' => $dynamicClientId])->first();
        if (!$dcPreview) {
            return $this->error(404, 'DYNAMIC_CLIENT_NOT_FOUND', 'Dynamic Client not found.');
        }

        $scopeError = $this->auth->checkCloudScope($client, (int)$dcPreview->cloud_id);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $parsedUpdate = $this->normalizeUpdateConfig($payload);
        if (!$parsedUpdate['ok']) {
            return $parsedUpdate['error'];
        }
        $updatesPrecheck = $parsedUpdate['updates'];
        $settingsUpdate = $parsedUpdate['settings'];
        $targetRealmIds = $parsedUpdate['targetRealmIds'];
        $explicitAvailableForAll = $parsedUpdate['explicitAvailableForAll'];

        $conn = ConnectionManager::get('default');
        $cloudIdToLock = (int)$dcPreview->cloud_id;

        try {
            return MduTransactionRetry::runWithRetry($conn, function () use (
                $cloudsTable,
                $realmsTable,
                $dcTable,
                $dcrTable,
                $dcsTable,
                $dynamicClientId,
                $cloudIdToLock,
                $client,
                $updatesPrecheck,
                $settingsUpdate,
                $targetRealmIds,
                $explicitAvailableForAll
            ) {
                // Level 1 lock: parent Cloud
                $cloudsTable->find()->where(['Clouds.id' => $cloudIdToLock])->epilog('FOR UPDATE')->first();

                // Level 2 lock: referenced Realms in ascending ID order
                if ($targetRealmIds !== null && $targetRealmIds !== []) {
                    $lockedRealms = $realmsTable->find()
                        ->where(['Realms.id IN' => $targetRealmIds])
                        ->order(['Realms.id' => 'ASC'])
                        ->epilog('FOR UPDATE')
                        ->all()
                        ->toList();
                    $foundIds = array_map(static fn($r): int => (int)$r->id, $lockedRealms);
                    foreach ($targetRealmIds as $rid) {
                        if (!in_array($rid, $foundIds, true)) {
                            return $this->error(422, 'REALM_NOT_FOUND', sprintf('Referenced Realm %d does not exist.', $rid));
                        }
                    }
                }

                // Level 3 lock: Dynamic Client row
                $dc = $dcTable->find()
                    ->where(['DynamicClients.id' => $dynamicClientId])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$dc) {
                    return $this->error(404, 'DYNAMIC_CLIENT_NOT_FOUND', 'Dynamic Client not found.');
                }

                $lockedScopeError = $this->auth->checkCloudScope($client, (int)$dc->cloud_id);
                if ($lockedScopeError !== null) {
                    return $this->error($lockedScopeError['status'], $lockedScopeError['errorCode'], $lockedScopeError['message']);
                }

                if ($explicitAvailableForAll === false && $targetRealmIds === null) {
                    $existingRealmCount = $dcrTable->find()->where(['dynamic_client_id' => $dc->id])->count();
                    if ($existingRealmCount === 0) {
                        return $this->error(422, 'REALM_IDS_REQUIRED', 'realmIds cannot be empty unless availableForAll is true.');
                    }
                }

                if (isset($updatesPrecheck['name'])) {
                    $nameConflict = $dcTable->find()
                        ->where([
                            'DynamicClients.cloud_id' => (int)$dc->cloud_id,
                            'DynamicClients.name' => $updatesPrecheck['name'],
                            'DynamicClients.id !=' => $dynamicClientId,
                        ])
                        ->epilog('FOR UPDATE')
                        ->first();
                    if ($nameConflict) {
                        return $this->error(409, 'DYNAMIC_CLIENT_NAME_CONFLICT', 'Dynamic Client name is already in use within this Cloud.');
                    }
                }

                $existingSettings = $this->loadSettingsMap($dcsTable, (int)$dc->id);
                $mergedSettings = $existingSettings;
                foreach ($settingsUpdate as $k => $v) {
                    if ($v === null) {
                        unset($mergedSettings[$k]);
                    } else {
                        $mergedSettings[$k] = $v;
                    }
                }
                $routingErr = $this->validateMergedRoutingSettings($mergedSettings, $settingsUpdate);
                if ($routingErr !== null) {
                    return $routingErr;
                }

                if ($updatesPrecheck !== []) {
                    $dcTable->patchEntity($dc, $updatesPrecheck);
                    if (!$dcTable->save($dc)) {
                        throw new \RuntimeException('DYNAMIC_CLIENT_VALIDATION_FAILED:' . json_encode($dc->getErrors()));
                    }
                }

                if ($targetRealmIds !== null) {
                    $this->syncRealms($dcrTable, (int)$dc->id, $targetRealmIds);
                }

                $this->syncPpskSettings($dcsTable, (int)$dc->id, $settingsUpdate);
                $savedSettings = $this->loadSettingsMap($dcsTable, (int)$dc->id);

                $currentRealms = $this->normalizeIntList(
                    $dcrTable->find()
                        ->where(['dynamic_client_id' => $dc->id])
                        ->all()
                        ->extract('realm_id')
                        ->toList()
                );

                return ['status' => 200, 'body' => $this->formatDynamicClient($dc, $currentRealms, null, $savedSettings)];
            });
        } catch (Throwable $e) {
            if ($this->isValidationFailure($e)) {
                return $this->error(422, 'DYNAMIC_CLIENT_VALIDATION_FAILED', 'Failed to update Dynamic Client.');
            }

            return $this->error(500, 'DYNAMIC_CLIENT_UPDATE_FAILED', $e->getMessage());
        }
    }

    public function deleteDynamicClient(int $dynamicClientId, array $client): array
    {
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dc = $dcTable->find()->where(['DynamicClients.id' => $dynamicClientId])->first();
        if (!$dc) {
            return $this->error(404, 'DYNAMIC_CLIENT_NOT_FOUND', 'Dynamic Client not found.');
        }

        $scopeError = $this->auth->checkCloudScope($client, (int)$dc->cloud_id);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        if (!$dcTable->delete($dc)) {
            return $this->error(500, 'DYNAMIC_CLIENT_DELETE_FAILED', 'Failed to delete Dynamic Client.');
        }

        return ['status' => 200, 'body' => ['success' => true, 'dynamicClientId' => $dynamicClientId, 'deleted' => true]];
    }

    private function syncRealms($dcrTable, int $dynamicClientId, array $realmIds): void
    {
        $dcrTable->deleteAll(['dynamic_client_id' => $dynamicClientId]);
        foreach ($realmIds as $rid) {
            $dcrTable->saveOrFail($dcrTable->newEntity([
                'dynamic_client_id' => $dynamicClientId,
                'realm_id' => $rid,
            ]));
        }
    }

    private function syncPpskSettings($dcsTable, int $dynamicClientId, array $normalizedSettings): void
    {
        foreach ($normalizedSettings as $settingName => $val) {
            if ($val === null) {
                $dcsTable->deleteAll(['dynamic_client_id' => $dynamicClientId, 'name' => $settingName]);
                continue;
            }
            $row = $dcsTable->find()
                ->where(['dynamic_client_id' => $dynamicClientId, 'name' => $settingName])
                ->first();
            if ($row) {
                $dcsTable->patchEntity($row, ['value' => $val]);
                $dcsTable->saveOrFail($row);
            } else {
                $dcsTable->saveOrFail($dcsTable->newEntity([
                    'dynamic_client_id' => $dynamicClientId,
                    'name' => $settingName,
                    'value' => $val,
                ]));
            }
        }
    }

    private function normalizeRegistrationConfig(array $payload, array $client): array
    {
        $cloudId = (int)($payload['cloudId'] ?? 0);
        if ($cloudId <= 0) {
            return ['ok' => false, 'error' => $this->error(422, 'INVALID_CLOUD_ID', 'cloudId is required.')];
        }
        $scopeError = $this->auth->checkCloudScope($client, $cloudId);
        if ($scopeError !== null) {
            return ['ok' => false, 'error' => $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message'])];
        }

        $nameRes = $this->normalizeTrimmedString($payload['name'] ?? null, 1, 64, 'INVALID_DYNAMIC_CLIENT_NAME', 'name is required and must be <= 64 characters.');
        if (!$nameRes['ok']) {
            return $nameRes;
        }
        $nasIdRes = $this->normalizeTrimmedString($payload['nasIdentifier'] ?? null, 1, 128, 'INVALID_NAS_IDENTIFIER', 'nasIdentifier is required and must be <= 128 characters.');
        if (!$nasIdRes['ok']) {
            return $nasIdRes;
        }

        $availableForAll = false;
        if (array_key_exists('availableForAll', $payload) && $payload['availableForAll'] !== null) {
            $parsedAvail = $this->normalizeStrictBoolean($payload['availableForAll']);
            if ($parsedAvail === null) {
                return ['ok' => false, 'error' => $this->error(422, 'INVALID_AVAILABLE_FOR_ALL', 'availableForAll must be a boolean value.')];
            }
            $availableForAll = $parsedAvail;
        }

        $active = 1;
        if (array_key_exists('active', $payload) && $payload['active'] !== null) {
            $parsedActive = $this->normalizeStrictBoolean($payload['active']);
            if ($parsedActive === null) {
                return ['ok' => false, 'error' => $this->error(422, 'INVALID_ACTIVE_FLAG', 'active must be a boolean value.')];
            }
            $active = $parsedActive ? 1 : 0;
        }

        $typeRes = $this->normalizeTrimmedString(
            array_key_exists('type', $payload) && $payload['type'] !== null ? $payload['type'] : 'private_psk',
            1,
            30,
            'INVALID_DYNAMIC_CLIENT_TYPE',
            'type must be 1..30 characters.'
        );
        if (!$typeRes['ok']) {
            return $typeRes;
        }

        $calledStationRes = $this->normalizeTrimmedString(
            $payload['calledStationId'] ?? '',
            0,
            128,
            'INVALID_CALLED_STATION_ID',
            'calledStationId must be <= 128 characters.',
            ''
        );
        if (!$calledStationRes['ok']) {
            return $calledStationRes;
        }

        $timezoneRes = $this->normalizeTrimmedString(
            $payload['timezone'] ?? 'UTC',
            1,
            255,
            'INVALID_TIMEZONE',
            'timezone must be <= 255 characters.',
            'UTC'
        );
        if (!$timezoneRes['ok']) {
            return $timezoneRes;
        }

        $realmsRes = $this->normalizeRealmIdsInput($payload['realmIds'] ?? null);
        if (!$realmsRes['ok']) {
            return $realmsRes;
        }
        $realmIds = $realmsRes['value'];
        if ($availableForAll && $realmIds !== []) {
            return ['ok' => false, 'error' => $this->error(422, 'REALM_IDS_CONFLICT', 'realmIds cannot be specified when availableForAll is true.')];
        }
        if (!$availableForAll && $realmIds === []) {
            return ['ok' => false, 'error' => $this->error(422, 'REALM_IDS_REQUIRED', 'realmIds must be provided unless availableForAll is true.')];
        }

        $defaultVlanRes = $this->normalizeVlanSetting($payload['defaultVlan'] ?? null, 100, 'INVALID_DEFAULT_VLAN', 'defaultVlan must be between 0 and 4094.');
        if (!$defaultVlanRes['ok']) {
            return $defaultVlanRes;
        }

        $defaultKeyRes = $this->normalizeOptionalKeyString($payload['defaultKey'] ?? null, 255, 'INVALID_DEFAULT_KEY', 'defaultKey must be a string <= 255 characters.');
        if (!$defaultKeyRes['ok']) {
            return $defaultKeyRes;
        }

        $ppskVlanRes = $this->normalizeVlanSetting($payload['ppskDefaultVlan'] ?? null, null, 'INVALID_PPSK_DEFAULT_VLAN', 'ppskDefaultVlan must be between 0 and 4094.');
        if (!$ppskVlanRes['ok']) {
            return $ppskVlanRes;
        }

        $ppskKeyRes = $this->normalizeOptionalKeyString($payload['ppskDefaultKey'] ?? null, 255, 'INVALID_PPSK_DEFAULT_KEY', 'ppskDefaultKey must be a string <= 255 characters.');
        if (!$ppskKeyRes['ok']) {
            return $ppskKeyRes;
        }

        $ppskRecordMac = null;
        if (array_key_exists('ppskRecordMac', $payload) && $payload['ppskRecordMac'] !== null) {
            $parsedMac = $this->normalizeStrictBoolean($payload['ppskRecordMac']);
            if ($parsedMac === null) {
                return ['ok' => false, 'error' => $this->error(422, 'INVALID_PPSK_RECORD_MAC', 'ppskRecordMac must be a boolean value.')];
            }
            $ppskRecordMac = $parsedMac ? '1' : '0';
        }

        $routingRes = $this->normalizeRoutingRegistrationFields($payload);
        if (!$routingRes['ok']) {
            return $routingRes;
        }

        return [
            'ok' => true,
            'config' => [
                'cloudId' => $cloudId,
                'name' => $nameRes['value'],
                'nasIdentifier' => $nasIdRes['value'],
                'active' => $active,
                'type' => $typeRes['value'],
                'calledStationId' => $calledStationRes['value'],
                'timezone' => $timezoneRes['value'],
                'defaultVlan' => $defaultVlanRes['value'],
                'defaultKey' => $defaultKeyRes['value'] ?? '',
                'availableForAll' => $availableForAll,
                'realmIds' => $availableForAll ? [] : $realmIds,
                'settings' => array_merge([
                    'ppsk_default_vlan' => $ppskVlanRes['value'] !== null ? (string)$ppskVlanRes['value'] : null,
                    'ppsk_default_key' => $ppskKeyRes['value'],
                    'ppsk_record_mac' => $ppskRecordMac,
                ], $routingRes['settings']),
            ],
        ];
    }

    private function normalizeUpdateConfig(array $payload): array
    {
        $updates = [];
        $settings = [];

        if (array_key_exists('name', $payload)) {
            $res = $this->normalizeTrimmedString($payload['name'], 1, 64, 'INVALID_DYNAMIC_CLIENT_NAME', 'name must be 1..64 characters.');
            if (!$res['ok']) {
                return $res;
            }
            $updates['name'] = $res['value'];
        }
        if (array_key_exists('type', $payload)) {
            $rawType = $payload['type'] === null ? 'private_psk' : $payload['type'];
            $res = $this->normalizeTrimmedString($rawType, 1, 30, 'INVALID_DYNAMIC_CLIENT_TYPE', 'type must be 1..30 characters.');
            if (!$res['ok']) {
                return $res;
            }
            $updates['type'] = $res['value'];
        }
        if (array_key_exists('active', $payload)) {
            if ($payload['active'] === null) {
                $updates['active'] = 1;
            } else {
                $parsedActive = $this->normalizeStrictBoolean($payload['active']);
                if ($parsedActive === null) {
                    return ['ok' => false, 'error' => $this->error(422, 'INVALID_ACTIVE_FLAG', 'active must be a boolean value.')];
                }
                $updates['active'] = $parsedActive ? 1 : 0;
            }
        }
        if (array_key_exists('calledStationId', $payload)) {
            $res = $this->normalizeTrimmedString($payload['calledStationId'], 0, 128, 'INVALID_CALLED_STATION_ID', 'calledStationId must be <= 128 characters.', '');
            if (!$res['ok']) {
                return $res;
            }
            $updates['calledstationid'] = $res['value'];
        }
        if (array_key_exists('timezone', $payload)) {
            $res = $this->normalizeTrimmedString($payload['timezone'], 1, 255, 'INVALID_TIMEZONE', 'timezone must be <= 255 characters.', 'UTC');
            if (!$res['ok']) {
                return $res;
            }
            $updates['timezone'] = $res['value'];
        }
        if (array_key_exists('defaultVlan', $payload)) {
            $res = $this->normalizeVlanSetting($payload['defaultVlan'], 100, 'INVALID_DEFAULT_VLAN', 'defaultVlan must be between 0 and 4094.');
            if (!$res['ok']) {
                return $res;
            }
            $updates['default_vlan'] = $res['value'];
        }
        if (array_key_exists('defaultKey', $payload)) {
            $res = $this->normalizeOptionalKeyString($payload['defaultKey'], 255, 'INVALID_DEFAULT_KEY', 'defaultKey must be a string <= 255 characters.');
            if (!$res['ok']) {
                return $res;
            }
            $updates['default_key'] = $res['value'] ?? '';
        }

        if (array_key_exists('ppskDefaultVlan', $payload)) {
            $res = $this->normalizeVlanSetting($payload['ppskDefaultVlan'], null, 'INVALID_PPSK_DEFAULT_VLAN', 'ppskDefaultVlan must be between 0 and 4094.');
            if (!$res['ok']) {
                return $res;
            }
            $settings['ppsk_default_vlan'] = $res['value'] !== null ? (string)$res['value'] : null;
        }
        if (array_key_exists('ppskDefaultKey', $payload)) {
            $res = $this->normalizeOptionalKeyString($payload['ppskDefaultKey'], 255, 'INVALID_PPSK_DEFAULT_KEY', 'ppskDefaultKey must be a string <= 255 characters.');
            if (!$res['ok']) {
                return $res;
            }
            $settings['ppsk_default_key'] = $res['value'];
        }
        if (array_key_exists('ppskRecordMac', $payload)) {
            if ($payload['ppskRecordMac'] === null) {
                $settings['ppsk_record_mac'] = null;
            } else {
                $parsedMac = $this->normalizeStrictBoolean($payload['ppskRecordMac']);
                if ($parsedMac === null) {
                    return ['ok' => false, 'error' => $this->error(422, 'INVALID_PPSK_RECORD_MAC', 'ppskRecordMac must be a boolean value.')];
                }
                $settings['ppsk_record_mac'] = $parsedMac ? '1' : '0';
            }
        }

        $routingUpdateRes = $this->normalizeRoutingUpdateFields($payload);
        if (!$routingUpdateRes['ok']) {
            return $routingUpdateRes;
        }
        $settings = array_merge($settings, $routingUpdateRes['settings']);

        $explicitAvailableForAll = null;
        if (array_key_exists('availableForAll', $payload) && $payload['availableForAll'] !== null) {
            $parsedAvail = $this->normalizeStrictBoolean($payload['availableForAll']);
            if ($parsedAvail === null) {
                return ['ok' => false, 'error' => $this->error(422, 'INVALID_AVAILABLE_FOR_ALL', 'availableForAll must be a boolean value.')];
            }
            $explicitAvailableForAll = $parsedAvail;
        }

        $targetRealmIds = null;
        $hasRealmIds = array_key_exists('realmIds', $payload) && $payload['realmIds'] !== null;
        $parsedRealmIds = [];
        if ($hasRealmIds) {
            $realmRes = $this->normalizeRealmIdsInput($payload['realmIds']);
            if (!$realmRes['ok']) {
                return $realmRes;
            }
            $parsedRealmIds = $realmRes['value'];
        }

        if ($explicitAvailableForAll === true) {
            if ($parsedRealmIds !== []) {
                return ['ok' => false, 'error' => $this->error(422, 'REALM_IDS_CONFLICT', 'realmIds cannot be specified when availableForAll is true.')];
            }
            $targetRealmIds = [];
        } elseif ($hasRealmIds) {
            if ($parsedRealmIds === []) {
                return ['ok' => false, 'error' => $this->error(422, 'REALM_IDS_REQUIRED', 'realmIds cannot be empty unless availableForAll is true.')];
            }
            $targetRealmIds = $parsedRealmIds;
        } elseif (array_key_exists('realmIds', $payload) && $payload['realmIds'] === null && $explicitAvailableForAll !== true) {
            return ['ok' => false, 'error' => $this->error(422, 'REALM_IDS_REQUIRED', 'realmIds cannot be empty unless availableForAll is true.')];
        }

        return [
            'ok' => true,
            'updates' => $updates,
            'settings' => $settings,
            'targetRealmIds' => $targetRealmIds,
            'explicitAvailableForAll' => $explicitAvailableForAll,
        ];
    }

    private function normalizeStrictBoolean($raw): ?bool
    {
        if (is_bool($raw)) {
            return $raw;
        }
        if (is_int($raw)) {
            return match ($raw) {
                1 => true,
                0 => false,
                default => null,
            };
        }
        if (is_string($raw)) {
            return match (strtolower(trim($raw))) {
                '1', 'true' => true,
                '0', 'false' => false,
                default => null,
            };
        }

        return null;
    }

    private function normalizeVlanSetting($raw, ?int $defaultOnNull, string $errorCode, string $message): array
    {
        if ($raw === null) {
            return ['ok' => true, 'value' => $defaultOnNull];
        }

        $vlan = null;
        if (is_int($raw)) {
            $vlan = $raw;
        } elseif (is_string($raw)) {
            $trimmed = trim($raw);
            if ($trimmed === '' || !preg_match('/^\d+$/', $trimmed)) {
                return ['ok' => false, 'error' => $this->error(422, $errorCode, $message)];
            }
            $vlan = (int)$trimmed;
        } else {
            return ['ok' => false, 'error' => $this->error(422, $errorCode, $message)];
        }

        if ($vlan < 0 || $vlan > 4094) {
            return ['ok' => false, 'error' => $this->error(422, $errorCode, $message)];
        }

        return ['ok' => true, 'value' => $vlan];
    }

    private function normalizeOptionalKeyString($raw, int $maxLen, string $errorCode, string $message): array
    {
        if ($raw === null) {
            return ['ok' => true, 'value' => null];
        }
        if (is_bool($raw) || !is_scalar($raw)) {
            return ['ok' => false, 'error' => $this->error(422, $errorCode, $message)];
        }
        $str = (string)$raw;
        if ($str === '') {
            return ['ok' => true, 'value' => null];
        }
        if (strlen($str) > $maxLen) {
            return ['ok' => false, 'error' => $this->error(422, $errorCode, $message)];
        }

        return ['ok' => true, 'value' => $str];
    }

    private function normalizeTrimmedString(
        $raw,
        int $minLen,
        int $maxLen,
        string $errorCode,
        string $message,
        ?string $defaultOnEmpty = null
    ): array {
        if ($raw === null) {
            if ($defaultOnEmpty !== null) {
                return ['ok' => true, 'value' => $defaultOnEmpty];
            }
            if ($minLen === 0) {
                return ['ok' => true, 'value' => ''];
            }

            return ['ok' => false, 'error' => $this->error(422, $errorCode, $message)];
        }
        if (is_bool($raw) || !is_scalar($raw)) {
            return ['ok' => false, 'error' => $this->error(422, $errorCode, $message)];
        }

        $str = trim((string)$raw);
        if ($str === '') {
            if ($defaultOnEmpty !== null) {
                return ['ok' => true, 'value' => $defaultOnEmpty];
            }
            if ($minLen === 0) {
                return ['ok' => true, 'value' => ''];
            }

            return ['ok' => false, 'error' => $this->error(422, $errorCode, $message)];
        }

        if (strlen($str) < $minLen || strlen($str) > $maxLen) {
            return ['ok' => false, 'error' => $this->error(422, $errorCode, $message)];
        }

        return ['ok' => true, 'value' => $str];
    }

    private function normalizeRealmIdsInput($raw): array
    {
        if ($raw === null) {
            return ['ok' => true, 'value' => []];
        }
        if (!is_array($raw)) {
            return ['ok' => false, 'error' => $this->error(422, 'INVALID_REALM_IDS', 'realmIds must be an array of positive integer IDs.')];
        }

        $out = [];
        foreach ($raw as $item) {
            $rid = null;
            if (is_int($item)) {
                $rid = $item;
            } elseif (is_string($item)) {
                $trimmed = trim($item);
                if ($trimmed === '' || !preg_match('/^\d+$/', $trimmed)) {
                    return ['ok' => false, 'error' => $this->error(422, 'INVALID_REALM_IDS', 'realmIds must contain only positive integer IDs.')];
                }
                $rid = (int)$trimmed;
            } else {
                return ['ok' => false, 'error' => $this->error(422, 'INVALID_REALM_IDS', 'realmIds must contain only positive integer IDs.')];
            }

            if ($rid <= 0) {
                return ['ok' => false, 'error' => $this->error(422, 'INVALID_REALM_IDS', 'realmIds must contain only positive integer IDs.')];
            }
            $out[] = $rid;
        }

        $unique = array_values(array_unique($out));
        sort($unique);

        return ['ok' => true, 'value' => $unique];
    }

    private function normalizeDbSettingValue(string $settingName, string $raw): ?string
    {
        if ($settingName === 'ppsk_record_mac') {
            $parsed = $this->normalizeStrictBoolean($raw);
            return $parsed === null ? null : ($parsed ? '1' : '0');
        }
        if ($settingName === 'ppsk_default_vlan') {
            $res = $this->normalizeVlanSetting($raw, null, 'INVALID_PPSK_DEFAULT_VLAN', '');
            return ($res['ok'] && $res['value'] !== null) ? (string)$res['value'] : null;
        }
        if ($settingName === 'coa_port') {
            $res = $this->normalizeCoaPort($raw, null);
            return ($res['ok'] && $res['value'] !== null) ? (string)$res['value'] : null;
        }
        if ($settingName === 'coa_delivery_mode') {
            $norm = strtolower(trim($raw));
            return in_array($norm, ['direct', 'owgw_proxy'], true) ? $norm : null;
        }
        if ($settingName === 'ap_serial') {
            $norm = strtolower(trim($raw));
            return $norm === '' ? null : $norm;
        }

        return $raw === '' ? null : $raw;
    }

    private function normalizeIntList($raw): array
    {
        if (!is_array($raw)) {
            return [];
        }
        $out = [];
        foreach ($raw as $v) {
            $iv = (int)$v;
            if ($iv > 0) {
                $out[] = $iv;
            }
        }

        $unique = array_values(array_unique($out));
        sort($unique);

        return $unique;
    }

    private function formatDynamicClient($dc, array $realmIds, ?bool $created = null, array $settings = []): array
    {
        $coaDeliveryMode = isset($settings['coa_delivery_mode']) && $settings['coa_delivery_mode'] !== ''
            ? (string)$settings['coa_delivery_mode']
            : null;
        $apSerial = isset($settings['ap_serial']) && $settings['ap_serial'] !== ''
            ? (string)$settings['ap_serial']
            : null;
        $coaIp = isset($settings['coa_ip']) && $settings['coa_ip'] !== ''
            ? (string)$settings['coa_ip']
            : null;
        $coaPort = isset($settings['coa_port']) && $settings['coa_port'] !== ''
            ? (int)$settings['coa_port']
            : null;

        $out = [
            'success' => true,
            'dynamicClientId' => (int)$dc->id,
            'cloudId' => (int)$dc->cloud_id,
            'name' => (string)$dc->name,
            'nasIdentifier' => (string)$dc->nasidentifier,
            'type' => (string)$dc->type,
            'active' => (bool)$dc->active,
            'availableForAll' => $realmIds === [],
            'realmIds' => $realmIds,
            'coaDeliveryMode' => $coaDeliveryMode,
            'apSerial' => $apSerial,
            'coaIp' => $coaIp,
            'coaPort' => $coaPort,
        ];
        if ($created !== null) {
            $out['created'] = $created;
        }

        return $out;
    }

    private function normalizeRoutingRegistrationFields(array $payload): array
    {
        $updateRes = $this->normalizeRoutingUpdateFields($payload);
        if (!$updateRes['ok']) {
            return $updateRes;
        }
        $settings = $updateRes['settings'];
        $merged = [];
        foreach (['coa_delivery_mode', 'ap_serial', 'coa_ip', 'coa_port', 'coa_secret'] as $key) {
            if (isset($settings[$key]) && $settings[$key] !== null) {
                $merged[$key] = $settings[$key];
            } else {
                $settings[$key] = null;
            }
        }
        $err = $this->validateMergedRoutingSettings($merged, $settings);
        if ($err !== null) {
            return ['ok' => false, 'error' => $err];
        }

        return ['ok' => true, 'settings' => $settings];
    }

    private function normalizeRoutingUpdateFields(array $payload): array
    {
        $settings = [];

        if (array_key_exists('coaDeliveryMode', $payload)) {
            if ($payload['coaDeliveryMode'] === null) {
                $settings['coa_delivery_mode'] = null;
            } else {
                if (!is_string($payload['coaDeliveryMode'])) {
                    return ['ok' => false, 'error' => $this->error(422, 'INVALID_COA_DELIVERY_MODE', 'coaDeliveryMode must be direct or owgw_proxy.')];
                }
                $mode = strtolower(trim($payload['coaDeliveryMode']));
                if (!in_array($mode, ['direct', 'owgw_proxy'], true)) {
                    return ['ok' => false, 'error' => $this->error(422, 'INVALID_COA_DELIVERY_MODE', 'coaDeliveryMode must be direct or owgw_proxy.')];
                }
                $settings['coa_delivery_mode'] = $mode;
            }
        }

        if (array_key_exists('apSerial', $payload)) {
            if ($payload['apSerial'] === null) {
                $settings['ap_serial'] = null;
            } else {
                if (!is_string($payload['apSerial'])) {
                    return ['ok' => false, 'error' => $this->error(422, 'INVALID_AP_SERIAL', 'apSerial must be a non-empty string <= 64 characters.')];
                }
                $serial = strtolower(trim($payload['apSerial']));
                if ($serial === '' || strlen($serial) > 64 || preg_match('/^[a-z0-9:-]+$/', $serial) !== 1) {
                    return ['ok' => false, 'error' => $this->error(422, 'INVALID_AP_SERIAL', 'apSerial must be 1..64 alphanumeric/colon/hyphen characters.')];
                }
                $settings['ap_serial'] = $serial;
            }
        }

        if (array_key_exists('coaIp', $payload)) {
            if ($payload['coaIp'] === null) {
                $settings['coa_ip'] = null;
            } else {
                if (!is_string($payload['coaIp'])) {
                    return ['ok' => false, 'error' => $this->error(422, 'INVALID_COA_IP', 'coaIp must be a valid IPv4 or IPv6 address.')];
                }
                $ip = trim($payload['coaIp']);
                if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) {
                    return ['ok' => false, 'error' => $this->error(422, 'INVALID_COA_IP', 'coaIp must be a valid IPv4 or IPv6 address.')];
                }
                $settings['coa_ip'] = $ip;
            }
        }

        if (array_key_exists('coaPort', $payload)) {
            $portRes = $this->normalizeCoaPort($payload['coaPort'], null);
            if (!$portRes['ok']) {
                return $portRes;
            }
            $settings['coa_port'] = $portRes['value'] !== null ? (string)$portRes['value'] : null;
        }

        if (array_key_exists('coaSecret', $payload)) {
            $secRes = $this->normalizeOptionalKeyString($payload['coaSecret'], 255, 'INVALID_COA_SECRET', 'coaSecret must be a string <= 255 characters.');
            if (!$secRes['ok']) {
                return $secRes;
            }
            $settings['coa_secret'] = $secRes['value'];
        }

        return ['ok' => true, 'settings' => $settings];
    }

    private function normalizeCoaPort($raw, ?int $default): array
    {
        if ($raw === null) {
            return ['ok' => true, 'value' => $default];
        }
        if (is_int($raw)) {
            $val = $raw;
        } elseif (is_string($raw) && $raw !== '' && ctype_digit(trim($raw))) {
            $val = (int)trim($raw);
        } else {
            return ['ok' => false, 'error' => $this->error(422, 'INVALID_COA_PORT', 'coaPort must be a valid UDP port (1..65535).')];
        }
        if ($val < 1 || $val > 65535) {
            return ['ok' => false, 'error' => $this->error(422, 'INVALID_COA_PORT', 'coaPort must be a valid UDP port (1..65535).')];
        }

        return ['ok' => true, 'value' => $val];
    }

    private function validateMergedRoutingSettings(array $mergedSettings, array &$settingsUpdate): ?array
    {
        $mode = $mergedSettings['coa_delivery_mode'] ?? null;
        $apSerial = $mergedSettings['ap_serial'] ?? null;
        $coaIp = $mergedSettings['coa_ip'] ?? null;
        $coaPort = $mergedSettings['coa_port'] ?? null;

        if ($mode === null) {
            if ($apSerial !== null || $coaIp !== null || $coaPort !== null) {
                return $this->error(422, 'COA_DELIVERY_MODE_REQUIRED', 'coaDeliveryMode (direct or owgw_proxy) is required when routing fields are configured.');
            }

            return null;
        }

        if ($coaIp === null || filter_var($coaIp, FILTER_VALIDATE_IP) === false) {
            return $this->error(422, 'COA_IP_REQUIRED', 'coaIp is required when coaDeliveryMode is configured.');
        }

        if ($coaPort === null) {
            $settingsUpdate['coa_port'] = '3799';
        }

        if ($mode === 'owgw_proxy' && ($apSerial === null || $apSerial === '')) {
            return $this->error(422, 'AP_SERIAL_REQUIRED', 'apSerial is required when coaDeliveryMode is owgw_proxy.');
        }

        return null;
    }

    private function isValidationFailure(Throwable $e): bool
    {
        return str_starts_with($e->getMessage(), 'DYNAMIC_CLIENT_VALIDATION_FAILED:');
    }

    private function isDuplicateConstraintException(Throwable $e): bool
    {
        for ($cur = $e; $cur !== null; $cur = $cur->getPrevious()) {
            if ($cur instanceof PDOException) {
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

    private function loadSettingsMap($dcsTable, int $dynamicClientId): array
    {
        $map = [];
        foreach ($dcsTable->find()->where(['dynamic_client_id' => $dynamicClientId])->all() as $row) {
            $map[(string)$row->name] = (string)$row->value;
        }

        return $map;
    }

    private function matchesRequestedConfig(
        $existing,
        array $assignedRealms,
        array $existingSettings,
        array $config
    ): bool {
        if ((int)$existing->cloud_id !== $config['cloudId']
            || (string)$existing->name !== $config['name']
            || (int)$existing->active !== $config['active']
            || (string)$existing->type !== $config['type']
            || (string)$existing->calledstationid !== $config['calledStationId']
            || (string)$existing->timezone !== $config['timezone']
            || (int)$existing->default_vlan !== $config['defaultVlan']
            || (string)$existing->default_key !== $config['defaultKey']
        ) {
            return false;
        }

        $actualSorted = $this->normalizeIntList($assignedRealms);
        $expectedSorted = $this->normalizeIntList($config['realmIds']);
        if ($actualSorted !== $expectedSorted) {
            return false;
        }

        foreach ($config['settings'] as $settingName => $expectedVal) {
            $actualVal = array_key_exists($settingName, $existingSettings)
                ? $this->normalizeDbSettingValue($settingName, $existingSettings[$settingName])
                : null;
            if ($expectedVal === null) {
                if ($actualVal !== null) {
                    return false;
                }
                continue;
            }
            if ($actualVal !== $expectedVal) {
                return false;
            }
        }

        return true;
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
