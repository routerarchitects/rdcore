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

        $locator = TableRegistry::getTableLocator();
        if (!$locator->get('Clouds')->exists(['Clouds.id' => $cloudId])) {
            return $this->error(404, 'CLOUD_NOT_FOUND', 'Target Cloud does not exist.');
        }

        $realmsTable = $locator->get('Realms');
        foreach ($realmIds as $rid) {
            if (!$realmsTable->exists(['Realms.id' => $rid])) {
                return $this->error(422, 'REALM_NOT_FOUND', sprintf('Referenced Realm %d does not exist.', $rid));
            }
        }

        if ($type === '' || strlen($type) > 30) {
            return $this->error(422, 'INVALID_DYNAMIC_CLIENT_TYPE', 'type must be 1..30 characters.');
        }

        if (isset($payload['defaultVlan']) && ((int)$payload['defaultVlan'] < 0 || (int)$payload['defaultVlan'] > 4094)) {
            return $this->error(422, 'INVALID_DEFAULT_VLAN', 'defaultVlan must be between 0 and 4094.');
        }

        if (array_key_exists('ppskDefaultVlan', $payload) && ((int)$payload['ppskDefaultVlan'] < 0 || (int)$payload['ppskDefaultVlan'] > 4094)) {
            return $this->error(422, 'INVALID_PPSK_DEFAULT_VLAN', 'ppskDefaultVlan must be between 0 and 4094.');
        }

        $dcTable = $locator->get('DynamicClients');
        $dcrTable = $locator->get('DynamicClientRealms');
        $dcsTable = $locator->get('DynamicClientSettings');
        $effectiveRealmIds = $availableForAll ? [] : $realmIds;

        // Check name uniqueness up front before mutating persistent state.
        $nameConflict = $dcTable->find()
            ->where([
                'DynamicClients.cloud_id' => $cloudId,
                'DynamicClients.name' => $name,
                'DynamicClients.nasidentifier !=' => $nasIdentifier,
            ])
            ->first();
        if ($nameConflict) {
            return $this->error(409, 'DYNAMIC_CLIENT_NAME_CONFLICT', 'Dynamic Client name is already in use within this Cloud.');
        }

        $conn = ConnectionManager::get('default');

        try {
            return $conn->transactional(function () use (
                $dcTable,
                $dcrTable,
                $dcsTable,
                $cloudId,
                $name,
                $nasIdentifier,
                $active,
                $type,
                $effectiveRealmIds,
                $payload
            ) {
                $existing = $dcTable->find()
                    ->where(['DynamicClients.nasidentifier' => $nasIdentifier])
                    ->first();

                $created = false;
                if ($existing) {
                    if ((int)$existing->cloud_id !== $cloudId) {
                        return $this->error(409, 'NAS_IDENTIFIER_CONFLICT', 'nasIdentifier is already registered to another Cloud.');
                    }
                    $dcTable->patchEntity($existing, [
                        'name' => $name,
                        'active' => $active,
                        'type' => $type,
                        'default_vlan' => isset($payload['defaultVlan']) ? (int)$payload['defaultVlan'] : (int)$existing->default_vlan,
                        'default_key' => array_key_exists('defaultKey', $payload) ? (string)($payload['defaultKey'] ?? '') : (string)$existing->default_key,
                    ]);
                    if (!$dcTable->save($existing)) {
                        throw new \RuntimeException('DYNAMIC_CLIENT_VALIDATION_FAILED:' . json_encode($existing->getErrors()));
                    }
                    $dc = $existing;
                } else {
                    $dc = $dcTable->newEntity([
                        'cloud_id' => $cloudId,
                        'name' => $name,
                        'nasidentifier' => $nasIdentifier,
                        'calledstationid' => trim((string)($payload['calledStationId'] ?? '')),
                        'last_contact_ip' => '',
                        'timezone' => trim((string)($payload['timezone'] ?? 'UTC')),
                        'active' => $active,
                        'type' => $type,
                        'default_vlan' => (int)($payload['defaultVlan'] ?? 100),
                        'default_key' => array_key_exists('defaultKey', $payload) ? (string)($payload['defaultKey'] ?? '') : '',
                    ]);
                    if (!$dcTable->save($dc)) {
                        $errors = $dc->getErrors();
                        if (!empty($errors['nasidentifier'])) {
                            throw new \RuntimeException('DYNAMIC_CLIENT_CONCURRENT_DUP');
                        }
                        throw new \RuntimeException('DYNAMIC_CLIENT_VALIDATION_FAILED:' . json_encode($errors));
                    }
                    $created = true;
                }

                $this->syncRealms($dcrTable, (int)$dc->id, $effectiveRealmIds);
                $this->syncPpskSettings($dcsTable, (int)$dc->id, $payload);

                return [
                    'status' => $created ? 201 : 200,
                    'body' => $this->formatDynamicClient($dc, $effectiveRealmIds, $created),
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

                    $assignedRealms = array_map('intval', $dcrTable->find()
                        ->where(['dynamic_client_id' => $existing->id])
                        ->all()
                        ->extract('realm_id')
                        ->toList());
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
                        'Dynamic Client already exists with a different configuration.'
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
        $locator = TableRegistry::getTableLocator();
        $dcTable = $locator->get('DynamicClients');
        $dc = $dcTable->find()->where(['DynamicClients.id' => $dynamicClientId])->first();
        if (!$dc) {
            return $this->error(404, 'DYNAMIC_CLIENT_NOT_FOUND', 'Dynamic Client not found.');
        }

        $scopeError = $this->auth->checkCloudScope($client, (int)$dc->cloud_id);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $conn = ConnectionManager::get('default');
        $dcrTable = $locator->get('DynamicClientRealms');
        $dcsTable = $locator->get('DynamicClientSettings');
        $realmsTable = $locator->get('Realms');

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
        if (array_key_exists('realmIds', $payload)) {
            $realmIds = $this->normalizeIntList($payload['realmIds']);
            if (empty($payload['availableForAll']) && $realmIds === []) {
                return $this->error(422, 'REALM_IDS_REQUIRED', 'realmIds cannot be empty unless availableForAll is true.');
            }
            foreach ($realmIds as $rid) {
                if (!$realmsTable->exists(['Realms.id' => $rid])) {
                    return $this->error(422, 'REALM_NOT_FOUND', sprintf('Referenced Realm %d does not exist.', $rid));
                }
            }
        }

        try {
            return $conn->transactional(function () use ($dcTable, $dcrTable, $dcsTable, $dc, $payload, $updatesPrecheck) {
                if ($updatesPrecheck !== []) {
                    $dcTable->patchEntity($dc, $updatesPrecheck);
                    if (!$dcTable->save($dc)) {
                        throw new \RuntimeException('DYNAMIC_CLIENT_VALIDATION_FAILED:' . json_encode($dc->getErrors()));
                    }
                }

                if (!empty($payload['availableForAll'])) {
                    $this->syncRealms($dcrTable, (int)$dc->id, []);
                } elseif (array_key_exists('realmIds', $payload)) {
                    $realmIds = $this->normalizeIntList($payload['realmIds']);
                    $this->syncRealms($dcrTable, (int)$dc->id, $realmIds);
                }

                $this->syncPpskSettings($dcsTable, (int)$dc->id, $payload);

                $currentRealms = $dcrTable->find()
                    ->where(['dynamic_client_id' => $dc->id])
                    ->all()
                    ->extract('realm_id')
                    ->toList();

                return ['status' => 200, 'body' => $this->formatDynamicClient($dc, array_map('intval', $currentRealms))];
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
            $val = (string)$payload[$key];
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

        return array_values(array_unique($out));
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
        if ((int)$existing->cloud_id !== $cloudId
            || (string)$existing->name !== $name
            || (int)$existing->active !== $active
            || (string)$existing->type !== $type
        ) {
            return false;
        }

        if (isset($payload['defaultVlan']) && (int)$existing->default_vlan !== (int)$payload['defaultVlan']) {
            return false;
        }
        if (array_key_exists('defaultKey', $payload) && (string)$existing->default_key !== (string)$payload['defaultKey']) {
            return false;
        }

        $actualSorted = $assignedRealms;
        sort($actualSorted);
        $expectedSorted = $requestedRealmIds;
        sort($expectedSorted);
        if ($actualSorted !== $expectedSorted) {
            return false;
        }

        $settingMap = [
            'ppskDefaultVlan' => 'ppsk_default_vlan',
            'ppskDefaultKey' => 'ppsk_default_key',
            'ppskRecordMac' => 'ppsk_record_mac',
        ];
        foreach ($settingMap as $payloadKey => $settingName) {
            if (!array_key_exists($payloadKey, $payload)) {
                continue;
            }
            if (($existingSettings[$settingName] ?? null) !== (string)$payload[$payloadKey]) {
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
