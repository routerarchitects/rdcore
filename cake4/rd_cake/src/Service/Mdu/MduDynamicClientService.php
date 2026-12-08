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
        $cloudId = (int)($payload['cloudId'] ?? 0);
        $name = trim((string)($payload['name'] ?? ''));
        $nasIdentifier = trim((string)($payload['nasIdentifier'] ?? ''));
        $availableForAll = !empty($payload['availableForAll']);
        $active = array_key_exists('active', $payload) ? (!empty($payload['active']) ? 1 : 0) : 1;
        $type = trim((string)($payload['type'] ?? 'private_psk'));
        $calledStationId = trim((string)($payload['calledStationId'] ?? ''));
        $timezone = trim((string)($payload['timezone'] ?? 'UTC'));
        if ($timezone === '') {
            $timezone = 'UTC';
        }
        $realmIds = $this->normalizeIntList($payload['realmIds'] ?? []);

        if ($cloudId <= 0) {
            return $this->error(422, 'INVALID_CLOUD_ID', 'cloudId is required.');
        }
        $scopeError = $this->auth->checkCloudScope($client, $cloudId);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }
        if ($name === '' || strlen($name) > 64) {
            return $this->error(422, 'INVALID_DYNAMIC_CLIENT_NAME', 'name is required and must be <= 64 characters.');
        }
        if ($nasIdentifier === '' || strlen($nasIdentifier) > 128) {
            return $this->error(422, 'INVALID_NAS_IDENTIFIER', 'nasIdentifier is required and must be <= 128 characters.');
        }
        if (!$availableForAll && $realmIds === []) {
            return $this->error(422, 'REALM_IDS_REQUIRED', 'realmIds must be provided unless availableForAll is true.');
        }

        if ($type === '' || strlen($type) > 30) {
            return $this->error(422, 'INVALID_DYNAMIC_CLIENT_TYPE', 'type must be 1..30 characters.');
        }

        $defaultVlan = 100;
        if (array_key_exists('defaultVlan', $payload) && $payload['defaultVlan'] !== null && $payload['defaultVlan'] !== '') {
            if (is_bool($payload['defaultVlan']) || filter_var($payload['defaultVlan'], FILTER_VALIDATE_INT) === false) {
                return $this->error(422, 'INVALID_DEFAULT_VLAN', 'defaultVlan must be between 0 and 4094.');
            }
            $defaultVlan = (int)$payload['defaultVlan'];
            if ($defaultVlan < 0 || $defaultVlan > 4094) {
                return $this->error(422, 'INVALID_DEFAULT_VLAN', 'defaultVlan must be between 0 and 4094.');
            }
        }

        if (array_key_exists('ppskDefaultVlan', $payload) && $payload['ppskDefaultVlan'] !== null && $payload['ppskDefaultVlan'] !== '') {
            if (is_bool($payload['ppskDefaultVlan']) || filter_var($payload['ppskDefaultVlan'], FILTER_VALIDATE_INT) === false) {
                return $this->error(422, 'INVALID_PPSK_DEFAULT_VLAN', 'ppskDefaultVlan must be between 0 and 4094.');
            }
            $ppskVlan = (int)$payload['ppskDefaultVlan'];
            if ($ppskVlan < 0 || $ppskVlan > 4094) {
                return $this->error(422, 'INVALID_PPSK_DEFAULT_VLAN', 'ppskDefaultVlan must be between 0 and 4094.');
            }
        }

        $defaultKey = array_key_exists('defaultKey', $payload) && $payload['defaultKey'] !== null
            ? (string)$payload['defaultKey']
            : '';

        $locator = TableRegistry::getTableLocator();
        $cloudsTable = $locator->get('Clouds');
        $realmsTable = $locator->get('Realms');
        $dcTable = $locator->get('DynamicClients');
        $dcrTable = $locator->get('DynamicClientRealms');
        $dcsTable = $locator->get('DynamicClientSettings');
        $effectiveRealmIds = $availableForAll ? [] : $realmIds;
        $conn = ConnectionManager::get('default');

        try {
            return $this->runSerializableTransaction($conn, function () use (
                $cloudsTable,
                $realmsTable,
                $dcTable,
                $dcrTable,
                $dcsTable,
                $cloudId,
                $name,
                $nasIdentifier,
                $active,
                $type,
                $calledStationId,
                $timezone,
                $defaultVlan,
                $defaultKey,
                $effectiveRealmIds,
                $payload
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

                    if ($this->matchesRequestedConfig(
                        $existing,
                        $assignedRealms,
                        $existingSettings,
                        $cloudId,
                        $name,
                        $active,
                        $type,
                        $effectiveRealmIds,
                        $payload
                    )) {
                        return [
                            'status' => 200,
                            'body' => $this->formatDynamicClient($existing, $assignedRealms, false),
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
                    'calledstationid' => $calledStationId,
                    'last_contact_ip' => '',
                    'timezone' => $timezone,
                    'active' => $active,
                    'type' => $type,
                    'default_vlan' => $defaultVlan,
                    'default_key' => $defaultKey,
                ]);
                if (!$dcTable->save($dc)) {
                    $errors = $dc->getErrors();
                    if (!empty($errors['nasidentifier'])) {
                        throw new \RuntimeException('DYNAMIC_CLIENT_CONCURRENT_DUP');
                    }
                    throw new \RuntimeException('DYNAMIC_CLIENT_VALIDATION_FAILED:' . json_encode($errors));
                }

                $this->syncRealms($dcrTable, (int)$dc->id, $effectiveRealmIds);
                $this->syncPpskSettings($dcsTable, (int)$dc->id, $payload);

                return [
                    'status' => 201,
                    'body' => $this->formatDynamicClient($dc, $effectiveRealmIds, true),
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

                    if ($this->matchesRequestedConfig(
                        $existing,
                        $assignedRealms,
                        $existingSettings,
                        $cloudId,
                        $name,
                        $active,
                        $type,
                        $effectiveRealmIds,
                        $payload
                    )) {
                        return [
                            'status' => 200,
                            'body' => $this->formatDynamicClient($existing, $assignedRealms, false),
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

        return ['status' => 200, 'body' => $this->formatDynamicClient($dc, array_map('intval', $realmIds))];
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

        $updatesPrecheck = [];
        if (array_key_exists('name', $payload)) {
            $name = trim((string)$payload['name']);
            if ($name === '' || strlen($name) > 64) {
                return $this->error(422, 'INVALID_DYNAMIC_CLIENT_NAME', 'name must be 1..64 characters.');
            }
            $updatesPrecheck['name'] = $name;
        }
        if (array_key_exists('type', $payload)) {
            $typeVal = trim((string)$payload['type']);
            if ($typeVal === '' || strlen($typeVal) > 30) {
                return $this->error(422, 'INVALID_DYNAMIC_CLIENT_TYPE', 'type must be 1..30 characters.');
            }
            $updatesPrecheck['type'] = $typeVal;
        }
        if (array_key_exists('active', $payload)) {
            $updatesPrecheck['active'] = !empty($payload['active']) ? 1 : 0;
        }
        if (array_key_exists('calledStationId', $payload)) {
            $updatesPrecheck['calledstationid'] = trim((string)($payload['calledStationId'] ?? ''));
        }
        if (array_key_exists('timezone', $payload)) {
            $tz = trim((string)($payload['timezone'] ?? 'UTC'));
            $updatesPrecheck['timezone'] = $tz !== '' ? $tz : 'UTC';
        }
        if (array_key_exists('defaultVlan', $payload) && $payload['defaultVlan'] !== null && $payload['defaultVlan'] !== '') {
            if (is_bool($payload['defaultVlan']) || filter_var($payload['defaultVlan'], FILTER_VALIDATE_INT) === false) {
                return $this->error(422, 'INVALID_DEFAULT_VLAN', 'defaultVlan must be between 0 and 4094.');
            }
            $defaultVlan = (int)$payload['defaultVlan'];
            if ($defaultVlan < 0 || $defaultVlan > 4094) {
                return $this->error(422, 'INVALID_DEFAULT_VLAN', 'defaultVlan must be between 0 and 4094.');
            }
            $updatesPrecheck['default_vlan'] = $defaultVlan;
        }
        if (array_key_exists('defaultKey', $payload)) {
            $updatesPrecheck['default_key'] = (string)($payload['defaultKey'] ?? '');
        }
        if (array_key_exists('ppskDefaultVlan', $payload) && $payload['ppskDefaultVlan'] !== null && $payload['ppskDefaultVlan'] !== '') {
            if (is_bool($payload['ppskDefaultVlan']) || filter_var($payload['ppskDefaultVlan'], FILTER_VALIDATE_INT) === false) {
                return $this->error(422, 'INVALID_PPSK_DEFAULT_VLAN', 'ppskDefaultVlan must be between 0 and 4094.');
            }
            $ppskVlan = (int)$payload['ppskDefaultVlan'];
            if ($ppskVlan < 0 || $ppskVlan > 4094) {
                return $this->error(422, 'INVALID_PPSK_DEFAULT_VLAN', 'ppskDefaultVlan must be between 0 and 4094.');
            }
        }

        $targetRealmIds = null;
        if (!empty($payload['availableForAll'])) {
            $targetRealmIds = [];
        } elseif (array_key_exists('realmIds', $payload)) {
            $targetRealmIds = $this->normalizeIntList($payload['realmIds']);
            if ($targetRealmIds === []) {
                return $this->error(422, 'REALM_IDS_REQUIRED', 'realmIds cannot be empty unless availableForAll is true.');
            }
        }

        $conn = ConnectionManager::get('default');
        $cloudIdToLock = (int)$dcPreview->cloud_id;

        try {
            return $this->runSerializableTransaction($conn, function () use (
                $cloudsTable,
                $realmsTable,
                $dcTable,
                $dcrTable,
                $dcsTable,
                $dynamicClientId,
                $cloudIdToLock,
                $client,
                $payload,
                $updatesPrecheck,
                $targetRealmIds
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

                if ($updatesPrecheck !== []) {
                    $dcTable->patchEntity($dc, $updatesPrecheck);
                    if (!$dcTable->save($dc)) {
                        throw new \RuntimeException('DYNAMIC_CLIENT_VALIDATION_FAILED:' . json_encode($dc->getErrors()));
                    }
                }

                if ($targetRealmIds !== null) {
                    $this->syncRealms($dcrTable, (int)$dc->id, $targetRealmIds);
                }

                $this->syncPpskSettings($dcsTable, (int)$dc->id, $payload);

                $currentRealms = $this->normalizeIntList(
                    $dcrTable->find()
                        ->where(['dynamic_client_id' => $dc->id])
                        ->all()
                        ->extract('realm_id')
                        ->toList()
                );

                return ['status' => 200, 'body' => $this->formatDynamicClient($dc, $currentRealms)];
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

    private function syncPpskSettings($dcsTable, int $dynamicClientId, array $payload): void
    {
        $map = [
            'ppskDefaultVlan' => 'ppsk_default_vlan',
            'ppskDefaultKey' => 'ppsk_default_key',
            'ppskRecordMac' => 'ppsk_record_mac',
        ];
        foreach ($map as $key => $settingName) {
            if (!array_key_exists($key, $payload)) {
                continue;
            }
            $raw = $payload[$key];
            if ($raw === null) {
                $dcsTable->deleteAll(['dynamic_client_id' => $dynamicClientId, 'name' => $settingName]);
                continue;
            }
            $val = $this->normalizeSettingValue($settingName, $raw);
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

    private function normalizeSettingValue(string $settingName, $raw): string
    {
        if ($settingName === 'ppsk_record_mac') {
            if (is_bool($raw)) {
                return $raw ? '1' : '0';
            }
            if (is_int($raw)) {
                return $raw !== 0 ? '1' : '0';
            }
            $lower = strtolower(trim((string)$raw));
            if ($lower === 'true' || $lower === '1') {
                return '1';
            }
            if ($lower === 'false' || $lower === '0' || $lower === '') {
                return '0';
            }
        }

        if ($settingName === 'ppsk_default_vlan') {
            return (string)(int)$raw;
        }

        return (string)$raw;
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

    private function formatDynamicClient($dc, array $realmIds, ?bool $created = null): array
    {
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
        ];
        if ($created !== null) {
            $out['created'] = $created;
        }

        return $out;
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
        int $cloudId,
        string $name,
        int $active,
        string $type,
        array $requestedRealmIds,
        array $payload
    ): bool {
        $expectedCalledStationId = trim((string)($payload['calledStationId'] ?? ''));
        $expectedTimezone = trim((string)($payload['timezone'] ?? 'UTC'));
        if ($expectedTimezone === '') {
            $expectedTimezone = 'UTC';
        }
        $expectedDefaultVlan = (array_key_exists('defaultVlan', $payload) && $payload['defaultVlan'] !== null && $payload['defaultVlan'] !== '')
            ? (int)$payload['defaultVlan']
            : 100;
        $expectedDefaultKey = (array_key_exists('defaultKey', $payload) && $payload['defaultKey'] !== null)
            ? (string)$payload['defaultKey']
            : '';

        if ((int)$existing->cloud_id !== $cloudId
            || (string)$existing->name !== $name
            || (int)$existing->active !== $active
            || (string)$existing->type !== $type
            || (string)$existing->calledstationid !== $expectedCalledStationId
            || (string)$existing->timezone !== $expectedTimezone
            || (int)$existing->default_vlan !== $expectedDefaultVlan
            || (string)$existing->default_key !== $expectedDefaultKey
        ) {
            return false;
        }

        $actualSorted = $this->normalizeIntList($assignedRealms);
        $expectedSorted = $this->normalizeIntList($requestedRealmIds);
        if ($actualSorted !== $expectedSorted) {
            return false;
        }

        $settingMap = [
            'ppskDefaultVlan' => 'ppsk_default_vlan',
            'ppskDefaultKey' => 'ppsk_default_key',
            'ppskRecordMac' => 'ppsk_record_mac',
        ];
        foreach ($settingMap as $payloadKey => $settingName) {
            $actualPresent = array_key_exists($settingName, $existingSettings);
            $actualVal = $actualPresent ? $this->normalizeSettingValue($settingName, $existingSettings[$settingName]) : null;
            $hasRequested = array_key_exists($payloadKey, $payload) && $payload[$payloadKey] !== null && $payload[$payloadKey] !== '';
            if (!$hasRequested) {
                if ($actualPresent && $actualVal !== '') {
                    return false;
                }
                continue;
            }
            $expectedVal = $this->normalizeSettingValue($settingName, $payload[$payloadKey]);
            if (!$actualPresent || $actualVal !== $expectedVal) {
                return false;
            }
        }

        return true;
    }

    private function runSerializableTransaction($conn, callable $fn, int $maxAttempts = 3)
    {
        for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
            try {
                return $conn->transactional($fn);
            } catch (PDOException $e) {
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
        $body = ['success' => false, 'errorCode' => $code, 'message' => $message];
        if ($details !== []) {
            $body['details'] = $details;
        }

        return ['status' => $status, 'body' => $body];
    }
}
