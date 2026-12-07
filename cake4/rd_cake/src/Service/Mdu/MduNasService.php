<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Datasource\ConnectionManager;
use Cake\ORM\TableRegistry;

/**
 * Property NAS registration, IP update, secret rotation, and FreeRADIUS runtime cache sync.
 */
class MduNasService
{
    private MduServiceAuth $auth;
    private RadiusRuntimeSyncInterface $runtimeSync;

    public function __construct(?MduServiceAuth $auth = null, ?RadiusRuntimeSyncInterface $runtimeSync = null)
    {
        $this->auth = $auth ?? new MduServiceAuth();
        $this->runtimeSync = $runtimeSync ?? new RadminClientSync();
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
        $conn = ConnectionManager::get('default');

        $result = $conn->transactional(function () use ($nasTable, $cloudId, $name, $publicIp, $sharedSecret, $payload) {
            $existingByIp = $nasTable->find()->where(['Nas.nasname' => $publicIp])->first();
            if ($existingByIp) {
                if ((int)$existingByIp->cloud_id !== $cloudId) {
                    return $this->error(409, 'PUBLIC_IP_CONFLICT', 'publicIp is already registered to a different Cloud.');
                }

                $secretChanged = !hash_equals((string)$existingByIp->secret, $sharedSecret) || (int)$existingByIp->active !== 1;
                $nasTable->patchEntity($existingByIp, [
                    'shortname' => $name,
                    'secret' => $sharedSecret,
                    'active' => 1,
                    'description' => trim((string)($payload['description'] ?? $existingByIp->description ?? 'MDU Property NAS')),
                ]);
                if (!$nasTable->save($existingByIp)) {
                    return $this->error(422, 'NAS_VALIDATION_FAILED', 'Failed to update NAS registration.', $existingByIp->getErrors());
                }

                return [
                    'status' => 200,
                    'evictIps' => $secretChanged ? [$publicIp] : [],
                    'body' => $this->formatNas($existingByIp, false),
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

            return [
                'status' => 201,
                'evictIps' => [$publicIp],
                'body' => $this->formatNas($entity, true),
            ];
        });

        if (!empty($result['evictIps'])) {
            $syncResults = [];
            foreach ($result['evictIps'] as $ip) {
                $syncResults[$ip] = $this->runtimeSync->evictClient($ip);
            }
            $result['body']['runtimeSync'] = $syncResults;
        }
        unset($result['evictIps']);

        return $result;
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

        return ['status' => 200, 'body' => $this->formatNas($nas)];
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
            $items[] = $this->formatNas($row);
        }

        return ['status' => 200, 'body' => ['success' => true, 'items' => $items]];
    }

    public function updateNas(int $nasId, array $payload, array $client): array
    {
        $nasTable = TableRegistry::getTableLocator()->get('Nas');
        $entity = $nasTable->find()->where(['Nas.id' => $nasId])->first();
        if (!$entity) {
            return $this->error(404, 'NAS_NOT_FOUND', 'NAS registration not found.');
        }

        $scopeError = $this->auth->checkCloudScope($client, (int)$entity->cloud_id);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $oldIp = (string)$entity->nasname;
        $evictIps = [];
        $updates = [];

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
                $evictIps[] = $oldIp;
                $evictIps[] = $newIp;
            }
        }

        if (array_key_exists('sharedSecret', $payload)) {
            $secret = (string)$payload['sharedSecret'];
            if ($secret === '' || strlen($secret) > 60) {
                return $this->error(422, 'INVALID_SHARED_SECRET', 'sharedSecret must be 1..60 characters.');
            }
            $updates['secret'] = $secret;
            $evictIps[] = $updates['nasname'] ?? $oldIp;
        }

        if (array_key_exists('name', $payload)) {
            $name = trim((string)$payload['name']);
            if ($name === '' || strlen($name) > 32) {
                return $this->error(422, 'INVALID_NAS_NAME', 'name must be 1..32 characters.');
            }
            $updates['shortname'] = $name;
        }

        if (array_key_exists('active', $payload)) {
            $updates['active'] = !empty($payload['active']) ? 1 : 0;
            $evictIps[] = $updates['nasname'] ?? $oldIp;
        }

        if ($updates !== []) {
            $nasTable->patchEntity($entity, $updates);
            if (!$nasTable->save($entity)) {
                return $this->error(422, 'NAS_VALIDATION_FAILED', 'Failed to update NAS registration.', $entity->getErrors());
            }
        }

        $syncResults = [];
        foreach (array_values(array_unique($evictIps)) as $ip) {
            $syncResults[$ip] = $this->runtimeSync->evictClient($ip);
        }

        $body = $this->formatNas($entity);
        $body['runtimeSync'] = $syncResults;

        return ['status' => 200, 'body' => $body];
    }

    public function deleteNas(int $nasId, array $client): array
    {
        $nasTable = TableRegistry::getTableLocator()->get('Nas');
        $entity = $nasTable->find()->where(['Nas.id' => $nasId])->first();
        if (!$entity) {
            return $this->error(404, 'NAS_NOT_FOUND', 'NAS registration not found.');
        }

        $scopeError = $this->auth->checkCloudScope($client, (int)$entity->cloud_id);
        if ($scopeError !== null) {
            return $this->error($scopeError['status'], $scopeError['errorCode'], $scopeError['message']);
        }

        $ip = (string)$entity->nasname;
        if (!$nasTable->delete($entity)) {
            return $this->error(500, 'NAS_DELETE_FAILED', 'Failed to delete NAS registration.');
        }

        $sync = $this->runtimeSync->evictClient($ip);

        return [
            'status' => 200,
            'body' => [
                'success' => true,
                'nasId' => $nasId,
                'deleted' => true,
                'runtimeSync' => [$ip => $sync],
            ],
        ];
    }

    private function formatNas($entity, ?bool $created = null): array
    {
        $out = [
            'success' => true,
            'nasId' => (int)$entity->id,
            'cloudId' => (int)$entity->cloud_id,
            'name' => (string)$entity->shortname,
            'publicIp' => (string)$entity->nasname,
            'active' => (bool)$entity->active,
            'hasSecret' => (string)$entity->secret !== '',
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
