<?php
declare(strict_types=1);

namespace App\Test\TestCase\Controller\Api\V1;

use Cake\Core\Configure;
use Cake\Datasource\ConnectionManager;
use Cake\I18n\FrozenTime;
use Cake\ORM\TableRegistry;
use Cake\TestSuite\IntegrationTestTrait;
use Cake\TestSuite\TestCase;

class PpskControllerTest extends TestCase
{
    use IntegrationTestTrait;

    private int $realmId;
    private int $cloudId;
    private int $realmVlanId;
    private int $vlan = 2101;
    private int $profileId;
    private string $fullToken = 'mdu_svc_full_test_token_001';
    private string $readOnlyToken = 'mdu_svc_readonly_test_token_002';
    private string $otherTenantToken = 'mdu_svc_other_tenant_token_003';
    private string $otherCloudToken = 'mdu_svc_other_cloud_token_004';
    private string $globalToken = 'mdu_svc_global_test_token_005';
    private string $cloudOnlyToken = 'mdu_svc_cloud_only_test_token_006';

    public function setUp(): void
    {
        parent::setUp();
        Configure::write('debug', true);
        Configure::write('Mdu.requireHttps', true);
        Configure::write('Mdu.trustForwardedProto', false);
        Configure::write('Mdu.trustedProxies', []);

        $conn = ConnectionManager::get('default');
        $conn->execute('DELETE FROM mdu_ppsk_auth_events');
        $conn->execute('DELETE FROM mdu_revocation_targets');
        $conn->execute('DELETE FROM mdu_revocation_operations');
        $conn->execute('DELETE FROM mdu_ppsk_operations');
        $conn->execute('DELETE FROM mdu_credentials');
        $conn->execute('DELETE FROM mdu_occupancy_fences');
        $conn->execute('DELETE FROM mdu_service_clients');
        $conn->execute('DELETE FROM radacct');
        $conn->execute('DELETE FROM realm_pmks');
        $conn->execute('DELETE FROM realm_ssids');
        $conn->execute('DELETE FROM realm_vlans');
        $conn->execute('DELETE FROM radcheck');
        $conn->execute('DELETE FROM radreply');
        $conn->execute('DELETE FROM permanent_users');
        $conn->execute('DELETE FROM profiles');
        $conn->execute('DELETE FROM realms');
        $conn->execute('DELETE FROM clouds');

        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $cloud = $clouds->newEntity(['name' => 'MDU Test Cloud', 'description' => 'Test']);
        $clouds->saveOrFail($cloud);
        $this->cloudId = (int)$cloud->id;

        $realms = TableRegistry::getTableLocator()->get('Realms');
        $realm = $realms->newEntity(['name' => 'mdu-prop-1', 'cloud_id' => $cloud->id, 't_c_content' => '']);
        $realms->saveOrFail($realm);
        $this->realmId = (int)$realm->id;

        $vlans = TableRegistry::getTableLocator()->get('RealmVlans');
        $rv = $vlans->newEntity([
            'realm_id' => $this->realmId,
            'vlan' => $this->vlan,
            'name' => 'Apt 101',
            'comment' => 'Unit 101',
        ]);
        $vlans->saveOrFail($rv);
        $this->realmVlanId = (int)$rv->id;

        $ssids = TableRegistry::getTableLocator()->get('RealmSsids');
        $ssid = $ssids->newEntity([
            'realm_id' => $this->realmId,
            'name' => 'Mango-MDU',
            'ssid_type' => 'standalone',
        ]);
        $ssids->saveOrFail($ssid);

        $profiles = TableRegistry::getTableLocator()->get('Profiles');
        $profile = $profiles->newEntity(['name' => 'MDU-LAN-Profile', 'cloud_id' => $cloud->id]);
        $profiles->saveOrFail($profile);
        $this->profileId = (int)$profile->id;

        $clients = TableRegistry::getTableLocator()->get('MduServiceClients');
        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'mdu-full',
            'name' => 'MDU Full Client',
            'token_hash' => hash('sha256', $this->fullToken),
            'token_prefix' => 'mdu_svc_full',
            'scopes' => json_encode(['mdu:ppsk:read', 'mdu:ppsk:write', 'mdu:ppsk:revoke', 'mdu:ppsk:secret:read']),
            'cloud_id' => $cloud->id,
            'realm_id' => $this->realmId,
            'active' => 1,
        ]));
        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'mdu-readonly',
            'name' => 'MDU ReadOnly Client',
            'token_hash' => hash('sha256', $this->readOnlyToken),
            'token_prefix' => 'mdu_svc_read',
            'scopes' => json_encode(['mdu:ppsk:read']),
            'active' => 1,
        ]));
        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'mdu-other-tenant',
            'name' => 'Other Tenant Client',
            'token_hash' => hash('sha256', $this->otherTenantToken),
            'token_prefix' => 'mdu_svc_other',
            'scopes' => json_encode(['mdu:ppsk:read', 'mdu:ppsk:write', 'mdu:ppsk:revoke']),
            'realm_id' => $this->realmId + 999,
            'active' => 1,
        ]));
        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'mdu-other-cloud',
            'name' => 'Other Cloud Client',
            'token_hash' => hash('sha256', $this->otherCloudToken),
            'token_prefix' => 'mdu_svc_cloud',
            'scopes' => json_encode(['mdu:ppsk:read', 'mdu:ppsk:write', 'mdu:ppsk:revoke']),
            'cloud_id' => $this->cloudId + 999,
            'active' => 1,
        ]));
        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'mdu-global',
            'name' => 'MDU Global Service Client',
            'token_hash' => hash('sha256', $this->globalToken),
            'token_prefix' => 'mdu_svc_glob',
            'scopes' => json_encode(['mdu:ppsk:read', 'mdu:ppsk:write', 'mdu:ppsk:revoke', 'mdu:ppsk:secret:read']),
            'active' => 1,
        ]));
        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'mdu-cloud-only',
            'name' => 'MDU Same Cloud Unpinned Realm Client',
            'token_hash' => hash('sha256', $this->cloudOnlyToken),
            'token_prefix' => 'mdu_svc_co',
            'scopes' => json_encode(['mdu:ppsk:read', 'mdu:ppsk:write', 'mdu:ppsk:revoke']),
            'cloud_id' => $cloud->id,
            'active' => 1,
        ]));
    }

    public function testHistoricalOperationAuthorizationUsesStoredCloudOwnership(): void
    {
        $payload = $this->validEnsurePayload('op-historical-owner', 'occ-historical-owner');
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($payload));
        $this->assertResponseCode(201);

        $ops = TableRegistry::getTableLocator()->get('MduPpskOperations');
        $fences = TableRegistry::getTableLocator()->get('MduOccupancyFences');
        $op = $ops->find()->where(['operation_id' => 'op-historical-owner'])->firstOrFail();
        $fence = $fences->find()->where(['occupancy_id' => 'occ-historical-owner'])->firstOrFail();
        $this->assertSame($this->cloudId, (int)$op->cloud_id);
        $this->assertSame($this->cloudId, (int)$fence->cloud_id);

        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'rev-historical-owner',
            'occupancyId' => 'occ-historical-owner',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]));
        $this->assertResponseCode(202);

        // Simulate completed infrastructure deletion: historical ownership must not
        // depend on the live Realm row remaining available.
        ConnectionManager::get('default')->execute('DELETE FROM realms WHERE id = :id', ['id' => $this->realmId]);

        $this->setAuthHeaders($this->fullToken);
        $this->get('/api/v1/ppsk/operations/op-historical-owner');
        $this->assertResponseCode(200);

        $this->setAuthHeaders($this->otherCloudToken);
        $this->get('/api/v1/ppsk/operations/op-historical-owner');
        $this->assertResponseCode(403);
        $this->assertSame('FORBIDDEN_CLOUD_SCOPE', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        $this->setAuthHeaders($this->fullToken);
        $this->get('/api/v1/ppsk/operations/rev-historical-owner');
        $this->assertResponseCode(200);

        $this->setAuthHeaders($this->otherCloudToken);
        $this->get('/api/v1/ppsk/operations/rev-historical-owner');
        $this->assertResponseCode(403);
        $this->assertSame('FORBIDDEN_CLOUD_SCOPE', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        $op->cloud_id = null;
        $ops->saveOrFail($op);
        $fence->cloud_id = null;
        $fences->saveOrFail($fence);

        $this->setAuthHeaders($this->fullToken);
        $this->get('/api/v1/ppsk/operations/op-historical-owner');
        $this->assertResponseCode(403);

        $this->setAuthHeaders($this->fullToken);
        $this->get('/api/v1/ppsk/operations/rev-historical-owner');
        $this->assertResponseCode(403);

        $this->setAuthHeaders($this->readOnlyToken);
        $this->get('/api/v1/ppsk/operations/op-historical-owner');
        $this->assertResponseCode(200);

        $this->setAuthHeaders($this->readOnlyToken);
        $this->get('/api/v1/ppsk/operations/rev-historical-owner');
        $this->assertResponseCode(200);
    }

    public function testRevocationAndOccupancyStatusFallbackAuthorization(): void
    {
        $fences = TableRegistry::getTableLocator()->get('MduOccupancyFences');
        $revOps = TableRegistry::getTableLocator()->get('MduRevocationOperations');

        // 1. Provision an occupancy bound to $this->cloudId / $this->realmId.
        $payload = $this->validEnsurePayload('op-authz-1', 'occ-authz-1');
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($payload));
        $this->assertResponseCode(201);

        // Before Realm deletion: different Cloud & different Realm clients are rejected on fallback status check (without disclosing currentStatus).
        foreach ([$this->otherCloudToken, $this->otherTenantToken] as $badToken) {
            $this->setAuthHeaders($badToken);
            $this->get('/api/v1/ppsk/operations/missing-op-1?occupancyId=occ-authz-1');
            $this->assertResponseCode(403);
            $err = json_decode((string)$this->_response->getBody(), true);
            $this->assertArrayNotHasKey('currentStatus', $err);
        }

        // Before Realm deletion: authorized client gets 404 with currentStatus on fallback status check.
        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->get('/api/v1/ppsk/operations/missing-op-1?occupancyId=occ-authz-1');
        $this->assertResponseCode(404);
        $okFallback = json_decode((string)$this->_response->getBody(), true);
        $this->assertFalse($okFallback['operationFound']);
        $this->assertSame('AUTHORIZED', $okFallback['currentStatus']['authorizationState']);

        // 2. Delete the Realm row (simulating completed infrastructure deletion) so live Realm lookup would return null.
        ConnectionManager::get('default')->execute('DELETE FROM realms WHERE id = :id', ['id' => $this->realmId]);

        // After Realm deletion: different Cloud client is STILL rejected (403 FORBIDDEN_CLOUD_SCOPE) on:
        //  (a) fallback status check
        $this->setAuthHeaders($this->otherCloudToken);
        $this->get('/api/v1/ppsk/operations/missing-op-2?occupancyId=occ-authz-1');
        $this->assertResponseCode(403);
        $this->assertSame('FORBIDDEN_CLOUD_SCOPE', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        //  (b) different Realm client on fallback status check
        $this->setAuthHeaders($this->otherTenantToken);
        $this->get('/api/v1/ppsk/operations/missing-op-2?occupancyId=occ-authz-1');
        $this->assertResponseCode(403);
        $this->assertSame('FORBIDDEN_REALM_SCOPE', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        //  (c) revocation initiation by wrong Cloud or wrong Realm client -> 403, fence & revOps untouched
        $this->setAuthHeaders($this->otherCloudToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'rev-authz-denied',
            'occupancyId' => 'occ-authz-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]));
        $this->assertResponseCode(403);
        $this->assertSame('FORBIDDEN_CLOUD_SCOPE', json_decode((string)$this->_response->getBody(), true)['errorCode']);
        $this->assertFalse($revOps->exists(['operation_id' => 'rev-authz-denied']));
        $this->assertSame('AUTHORIZED', $fences->find()->where(['occupancy_id' => 'occ-authz-1'])->firstOrFail()->authorization_state);

        // Authorized Cloud client CAN initiate revocation & fallback status check even after Realm deletion.
        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->get('/api/v1/ppsk/operations/missing-op-2?occupancyId=occ-authz-1');
        $this->assertResponseCode(404);
        $this->assertSame('AUTHORIZED', json_decode((string)$this->_response->getBody(), true)['currentStatus']['authorizationState']);

        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'rev-authz-allowed',
            'occupancyId' => 'occ-authz-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]));
        $this->assertResponseCode(202);

        // Put revocation op into FAILED state with retry_count=2 to verify unauthorized retry leaves DB untouched.
        $revRow = $revOps->find()->where(['operation_id' => 'rev-authz-allowed'])->firstOrFail();
        $revRow->execution_status = 'FAILED';
        $revRow->aggregate_status = 'FAILED';
        $revRow->retry_count = 2;
        $revRow->worker_id = 'w-orig';
        $revOps->saveOrFail($revRow);

        // Different Cloud client cannot replay revocation initiation (neither matching nor mismatched intent) OR retry revocation!
        $this->setAuthHeaders($this->otherCloudToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'rev-authz-allowed',
            'occupancyId' => 'occ-authz-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]));
        $this->assertResponseCode(403);

        $this->setAuthHeaders($this->otherCloudToken);
        $this->post('/api/v1/ppsk/revocations/rev-authz-allowed/retry', '{}');
        $this->assertResponseCode(403);
        $this->assertSame('FORBIDDEN_CLOUD_SCOPE', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Verify unauthorized retry did NOT modify execution_status, aggregate_status, retry_count, or worker_id
        $unchangedRev = $revOps->find()->where(['operation_id' => 'rev-authz-allowed'])->firstOrFail();
        $this->assertSame('FAILED', (string)$unchangedRev->execution_status);
        $this->assertSame('FAILED', (string)$unchangedRev->aggregate_status);
        $this->assertSame(2, (int)$unchangedRev->retry_count);
        $this->assertSame('w-orig', (string)$unchangedRev->worker_id);

        // Authorized Cloud client CAN replay and retry after Realm deletion.
        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'rev-authz-allowed',
            'occupancyId' => 'occ-authz-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]));
        $this->assertResponseCode(202);

        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->post('/api/v1/ppsk/revocations/rev-authz-allowed/retry', '{}');
        $this->assertResponseCode(202);
        $retriedRev = $revOps->find()->where(['operation_id' => 'rev-authz-allowed'])->firstOrFail();
        $this->assertSame('PENDING', (string)$retriedRev->execution_status);

        // 3. Missing historical ownership fails closed for scoped clients across initiation, retry, and fallback status.
        $fenceRow = $fences->find()->where(['occupancy_id' => 'occ-authz-1'])->firstOrFail();
        $fenceRow->cloud_id = null;
        $fenceRow->realm_id = null;
        $fences->saveOrFail($fenceRow);

        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'rev-authz-allowed',
            'occupancyId' => 'occ-authz-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]));
        $this->assertResponseCode(403);

        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->post('/api/v1/ppsk/revocations/rev-authz-allowed/retry', '{}');
        $this->assertResponseCode(403);

        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->get('/api/v1/ppsk/operations/missing-op-2?occupancyId=occ-authz-1');
        $this->assertResponseCode(403);

        // Global client still succeeds when historical ownership is missing.
        $this->setAuthHeaders($this->globalToken);
        $this->post('/api/v1/ppsk/revocations/rev-authz-allowed/retry', '{}');
        $this->assertResponseCode(202);
        $this->setAuthHeaders($this->readOnlyToken);
        $this->get('/api/v1/ppsk/operations/missing-op-2?occupancyId=occ-authz-1');
        $this->assertResponseCode(404);
    }

    public function testTransportSecurityAndScopedAuth(): void
    {
        $payload = $this->validEnsurePayload('op-sec-1', 'occ-sec-1');

        // Plain HTTP rejected when Mdu.requireHttps = true
        $this->configRequest(['headers' => [
            'Authorization' => 'Bearer ' . $this->fullToken,
            'Content-Type' => 'application/json',
        ]]);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($payload));
        $this->assertResponseCode(426);

        // Missing token rejected (401) over direct HTTPS
        $this->configRequest([
            'environment' => ['HTTPS' => 'on'],
            'headers' => ['Content-Type' => 'application/json'],
        ]);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($payload));
        $this->assertResponseCode(401);

        // Read-only scope cannot mutate (403)
        $this->setAuthHeaders($this->readOnlyToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($payload));
        $this->assertResponseCode(403);

        // Wrong tenant realm scope rejected (403)
        $this->setAuthHeaders($this->otherTenantToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($payload));
        $this->assertResponseCode(403);
    }

    public function testMandatorySuppliedUsernameAndPpskValidationAndCollisions(): void
    {
        $base = $this->validEnsurePayload('op-val-1', 'occ-val-1');

        // Missing username rejected
        $noUser = $base;
        unset($noUser['username']);
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($noUser));
        $this->assertResponseCode(400);
        $this->assertSame('MISSING_USERNAME', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Missing ppsk rejected
        $noPpsk = $base;
        unset($noPpsk['ppsk']);
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($noPpsk));
        $this->assertResponseCode(400);
        $this->assertSame('MISSING_PPSK', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Username with whitespace or > 64 chars rejected
        $badUser = $base;
        $badUser['username'] = 'alice smith';
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($badUser));
        $this->assertResponseCode(400);
        $this->assertSame('INVALID_USERNAME', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        $longUser = $base;
        $longUser['username'] = str_repeat('a', 65);
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($longUser));
        $this->assertResponseCode(400);
        $this->assertSame('INVALID_USERNAME', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Short ppsk (< 8) rejected
        $shortPpsk = $base;
        $shortPpsk['ppsk'] = 'short';
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($shortPpsk));
        $this->assertResponseCode(400);
        $this->assertSame('INVALID_PPSK', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Create occ-val-1 with supplied username and ppsk
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($base));
        $this->assertResponseCode(201);

        // Collision: different occupancy reusing same username -> 409 USERNAME_CONFLICT
        $sameUsername = $this->validEnsurePayload('op-val-2', 'occ-val-2', 1, $base['username'], 'AnotherUniquePpsk99');
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($sameUsername));
        $this->assertResponseCode(409);
        $this->assertSame('USERNAME_CONFLICT', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Collision: different occupancy reusing same ppsk in realm -> 409 PPSK_CONFLICT
        $samePpsk = $this->validEnsurePayload('op-val-3', 'occ-val-2', 1, 'bob@apt102.mdu', $base['ppsk']);
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($samePpsk));
        $this->assertResponseCode(409);
        $this->assertSame('PPSK_CONFLICT', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Collision with pre-existing non-MDU permanent_users row -> 409 USERNAME_CONFLICT
        $puTable = TableRegistry::getTableLocator()->get('PermanentUsers');
        $puTable->saveOrFail($puTable->newEntity([
            'username' => 'legacy-pu@mdu-prop-1',
            'password' => 'LegacyPass123',
            'token' => '',
            'name' => 'Legacy',
            'surname' => 'User',
            'address' => '',
            'phone' => '',
            'email' => '',
            'realm_id' => $this->realmId,
            'realm' => 'mdu-prop-1',
            'profile_id' => $this->profileId,
            'profile' => 'MDU-LAN-Profile',
            'active' => 1,
            'admin_state' => 'active',
        ]));
        $collideLegacy = $this->validEnsurePayload('op-val-4', 'occ-val-3', 1, 'legacy-pu@mdu-prop-1', 'UniqueLegacyPpsk99');
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($collideLegacy));
        $this->assertResponseCode(409);
        $this->assertSame('USERNAME_CONFLICT', json_decode((string)$this->_response->getBody(), true)['errorCode']);
    }

    public function testEnsureActiveIdempotencyConflictAndStatusIsolation(): void
    {
        $payload = $this->validEnsurePayload('op-init-1', 'occ-101', 1, 'alice@apt101.mdu', 'OwprovSuppliedPpsk101');

        // 1. Unconfirmed gateway policy must fail-closed with 0 credentials created.
        $badGw = $payload;
        $badGw['operationId'] = 'op-bad-gw';
        $badGw['gatewayPolicyEvidence']['applied'] = false;
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($badGw));
        $this->assertResponseCode(422);
        $this->assertSame(0, TableRegistry::getTableLocator()->get('MduCredentials')->find()->count());

        // 2. Valid ensure-active stores supplied username & ppsk atomically without echoing plaintext PPSK.
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($payload));
        $this->assertResponseCode(201);
        $created = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($created['success']);
        $this->assertSame('SUCCEEDED', $created['logicalResult']);
        $this->assertNotEmpty($created['credentialRef']);
        $this->assertSame('alice@apt101.mdu', $created['username']);
        $this->assertArrayNotHasKey('ppsk', $created);
        $this->assertSame('AUTHORIZED', $created['currentStatus']['authorizationState']);
        $this->assertSame(1, TableRegistry::getTableLocator()->get('RealmPmks')->find()->count());

        // Verify plaintext PPSK is NOT persisted in mdu_ppsk_operations.
        $opRow = TableRegistry::getTableLocator()->get('MduPpskOperations')->find()
            ->where(['operation_id' => 'op-init-1'])
            ->first();
        $this->assertStringNotContainsString($payload['ppsk'], (string)$opRow->evidence_json);

        // 3. Matching replay returns original outcome WITHOUT plaintext PPSK and WITHOUT new credential.
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($payload));
        $this->assertResponseCode(200);
        $replay = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('SUCCEEDED', $replay['logicalResult']);
        $this->assertSame($created['credentialRef'], $replay['credentialRef']);
        $this->assertArrayNotHasKey('ppsk', $replay);
        $this->assertSame(1, TableRegistry::getTableLocator()->get('MduCredentials')->find()->count());

        // 4. Conflicting reuse of same operationId with changed username OR changed ppsk rejected with 409.
        $conflictUser = $payload;
        $conflictUser['username'] = 'eve@apt101.mdu';
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($conflictUser));
        $this->assertResponseCode(409);

        $conflictPpsk = $payload;
        $conflictPpsk['ppsk'] = 'DifferentSecret999';
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($conflictPpsk));
        $this->assertResponseCode(409);

        // 5. Distinct compatible initial request (same username + ppsk + binding) returns existing credential.
        $distinct = $payload;
        $distinct['operationId'] = 'op-init-1-retry-fresh-id';
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($distinct));
        $this->assertResponseCode(200);
        $distinctBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame($created['credentialRef'], $distinctBody['credentialRef']);
        $this->assertTrue($distinctBody['existingCredential']);

        // Distinct request for same occupancy with DIFFERENT ppsk or username is rejected as conflict.
        $distinctMismatch = $payload;
        $distinctMismatch['operationId'] = 'op-init-1-different-key';
        $distinctMismatch['ppsk'] = 'AnotherPpskKey101';
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($distinctMismatch));
        $this->assertResponseCode(409);

        // 6. Read-only status lookup never exposes secret.
        $this->setAuthHeaders($this->readOnlyToken);
        $this->get('/api/v1/ppsk/operations/op-init-1');
        $this->assertResponseCode(200);
        $statusBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('SUCCEEDED', $statusBody['logicalResult']);
        $this->assertArrayNotHasKey('ppsk', $statusBody);
        $this->assertStringNotContainsString($payload['ppsk'], (string)$this->_response->getBody());

        // 7. Secret retrieval works while active & authorized with secret:read scope, denied to read-only.
        $this->setAuthHeaders($this->readOnlyToken);
        $this->get('/api/v1/ppsk/credentials/' . $created['credentialRef'] . '/secret');
        $this->assertResponseCode(403);

        $this->setAuthHeaders($this->fullToken);
        $this->get('/api/v1/ppsk/credentials/' . $created['credentialRef'] . '/secret');
        $this->assertResponseCode(200);
        $secretBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame($payload['ppsk'], $secretBody['ppsk']);
    }

    public function testExpiredDeadlineAndSupersededResourceVersionRejected(): void
    {
        $expired = $this->validEnsurePayload('op-expired-1', 'occ-exp-1');
        $expired['accessValidUntil'] = FrozenTime::now('UTC')->subMinutes(5)->format('Y-m-d\TH:i:s\Z');

        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($expired));
        $this->assertResponseCode(422);
        $body = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('CREATION_DEADLINE_EXPIRED', $body['errorCode']);
        $this->assertTrue($body['authoritativeAbsence']);

        // Lookup confirms authoritative absence.
        $this->setAuthHeaders($this->readOnlyToken);
        $this->get('/api/v1/ppsk/operations/op-expired-1');
        $this->assertResponseCode(200);
        $status = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('DEFINITIVE_FAILURE', $status['logicalResult']);
        $this->assertTrue($status['authoritativeAbsence']);

        // Superseded Billing resourceVersion rejected.
        $superseded = $this->validEnsurePayload('op-sup-1', 'occ-sup-1');
        $superseded['billingResourceVersion'] = 3;
        $superseded['knownSupersedingResourceVersion'] = 5;
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($superseded));
        $this->assertResponseCode(409);
        $supBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('SUPERSEDED_AUTHORIZATION', $supBody['errorCode']);
    }

    public function testTerminalRevocationBeforeAndAfterCreationAndLegacyGuard(): void
    {
        // Case A: Scoped client cannot revoke an unestablished occupancy (missing historical ownership fails closed);
        // authorized global MDU client CAN perform revocation-before-creation.
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'rev-before-create-scoped-denied',
            'occupancyId' => 'occ-rev-early',
            'accessGeneration' => 1,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]));
        $this->assertResponseCode(403);

        $this->setAuthHeaders($this->globalToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'rev-before-create',
            'occupancyId' => 'occ-rev-early',
            'accessGeneration' => 1,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]));
        $this->assertResponseCode(202);
        $revBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($revBody['fenceConfirmation']['fenceConfirmed']);
        $this->assertTrue($revBody['fenceConfirmation']['credentialAbsent']);
        $this->assertSame('REVOKED', $revBody['currentStatus']['authorizationState']);

        // Subsequent ensure-active even with higher generation MUST be rejected.
        $lateCreate = $this->validEnsurePayload('op-late-after-rev', 'occ-rev-early', 99);
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($lateCreate));
        $this->assertResponseCode(409);
        $lateBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('OCCUPANCY_REVOKED', $lateBody['errorCode']);

        // Case B: Create, then revoke -> historical replay still returns SUCCEEDED + currentStatus REVOKED, secret blocked.
        $createPayload = $this->validEnsurePayload('op-occ2-create', 'occ-rev-after', 1, 'charlie@apt102.mdu', 'CharliePpskSecret22');
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($createPayload));
        $this->assertResponseCode(201);
        $created = json_decode((string)$this->_response->getBody(), true);

        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'rev-after-create',
            'occupancyId' => 'occ-rev-after',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]));
        $this->assertResponseCode(202);

        // Legacy PermanentUsersTable cannot reactivate or delete the revoked MDU user.
        $puTable = TableRegistry::getTableLocator()->get('PermanentUsers');
        $pu = $puTable->find()->where(['username' => 'charlie@apt102.mdu'])->first();
        $pu->active = 1;
        $this->assertFalse($puTable->save($pu));
        $this->assertFalse($puTable->delete($pu));

        // Replay of original create still returns SUCCEEDED evidence + current REVOKED status, without reactivating!
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($createPayload));
        $this->assertResponseCode(200);
        $replay = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('SUCCEEDED', $replay['logicalResult']);
        $this->assertSame('REVOKED', $replay['currentStatus']['authorizationState']);
        $this->assertSame('REVOKED', $replay['currentStatus']['credentialStatus']);
        $this->assertFalse($replay['currentStatus']['permanentUserActive']);

        // Secret retrieval blocked after revocation.
        $this->setAuthHeaders($this->fullToken);
        $this->get('/api/v1/ppsk/credentials/' . $created['credentialRef'] . '/secret');
        $this->assertResponseCode(409);

        // New occupancy reusing same apartment VLAN succeeds cleanly with its own unique username and PPSK!
        $newOcc = $this->validEnsurePayload('op-new-occ', 'occ-replacement-resident', 1, 'dana@apt102.mdu', 'DanaReplacementPpsk33');
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($newOcc));
        $this->assertResponseCode(201);
    }

    public function testAuthorizedReplaceRequiresDistinctUsernameUsesSuppliedPpskAndAtomicSessionCleanup(): void
    {
        $init = $this->validEnsurePayload('op-rep-init', 'occ-replace-1', 1, 'rep_user_g1@mdu', 'ReplaceInitialPpsk11');
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($init));
        $this->assertResponseCode(201);
        $first = json_decode((string)$this->_response->getBody(), true);

        // Seed an open accounting session for the initial credential so REPLACE atomically schedules cleanup.
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
        $radaccts->saveOrFail($radaccts->newEntity([
            'acctsessionid' => 'sess-rep-1',
            'acctuniqueid' => 'uniq-rep-1',
            'username' => 'rep_user_g1@mdu',
            'nasipaddress' => '10.20.0.50',
            'nasidentifier' => 'ap-rep-1',
            'callingstationid' => 'AA-BB-CC-DD-EE-50',
            'acctinputoctets' => 0,
            'acctoutputoctets' => 0,
            'acctstarttime' => FrozenTime::now('UTC')->subMinutes(3),
        ]));

        // Reusing the same username during REPLACE must be rejected so old and new sessions stay distinguishable.
        $reuseUsername = $this->validEnsurePayload('op-rep-reuse', 'occ-replace-1', 2, 'rep_user_g1@mdu', 'ReplaceNewPpsk2222');
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/replace', json_encode($reuseUsername));
        $this->assertResponseCode(409);
        $this->assertSame('USERNAME_CONFLICT', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Authorized replacement with distinct username & OWPROV-supplied PPSK succeeds and persists atomic cleanup op.
        $replacePayload = $this->validEnsurePayload('op-rep-2', 'occ-replace-1', 2, 'rep_user_g2@mdu', 'ReplaceNewPpsk2222');
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/replace', json_encode($replacePayload));
        $this->assertResponseCode(201);
        $second = json_decode((string)$this->_response->getBody(), true);
        $this->assertNotSame($first['credentialRef'], $second['credentialRef']);
        $this->assertSame('rep_user_g2@mdu', $second['username']);
        $this->assertSame('replace-cleanup:op-rep-2', $second['priorCredentialCleanupOperationId']);

        $creds = TableRegistry::getTableLocator()->get('MduCredentials');
        $oldCred = $creds->find()->where(['credential_ref' => $first['credentialRef']])->first();
        $newCred = $creds->find()->where(['credential_ref' => $second['credentialRef']])->first();
        $this->assertSame('REVOKED', $oldCred->status);
        $this->assertSame('ACTIVE', $newCred->status);

        // Secret retrieval denied for replaced credential, returns supplied replacement PPSK for new credential.
        $this->setAuthHeaders($this->fullToken);
        $this->get('/api/v1/ppsk/credentials/' . $first['credentialRef'] . '/secret');
        $this->assertResponseCode(409);

        $this->setAuthHeaders($this->fullToken);
        $this->get('/api/v1/ppsk/credentials/' . $second['credentialRef'] . '/secret');
        $this->assertResponseCode(200);
        $this->assertSame('ReplaceNewPpsk2222', json_decode((string)$this->_response->getBody(), true)['ppsk']);

        // Create a FAILED revocation and exercise POST /api/v1/ppsk/revocations/{operationId}/retry.
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $revTable->saveOrFail($revTable->newEntity([
            'operation_id' => 'rev-http-retry-1',
            'occupancy_id' => 'occ-replace-1',
            'access_generation' => 3,
            'revocation_scope' => 'TERMINAL_OCCUPANCY',
            'request_intent_hash' => hash('sha256', 'intent'),
            'phase' => 'REVOKING_SESSIONS',
            'execution_status' => 'FAILED',
            'aggregate_status' => 'FAILED',
            'fence_confirmed' => 1,
            'retry_count' => 5,
            'max_retries' => 5,
            'last_error' => 'simulated failure',
        ]));

        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/revocations/rev-http-retry-1/retry');
        $this->assertResponseCode(202);
        $retryResp = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('PENDING', $retryResp['execution']['executionStatus']);
        $this->assertSame('REVOKING_SESSIONS', $retryResp['execution']['phase']);
    }

    public function testOccupancyOwnershipBindingAndReplacementProtection(): void
    {
        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $realms = TableRegistry::getTableLocator()->get('Realms');
        $vlans = TableRegistry::getTableLocator()->get('RealmVlans');
        $profiles = TableRegistry::getTableLocator()->get('Profiles');
        $fences = TableRegistry::getTableLocator()->get('MduOccupancyFences');
        $creds = TableRegistry::getTableLocator()->get('MduCredentials');
        $revOps = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $clients = TableRegistry::getTableLocator()->get('MduServiceClients');

        // Additional Realm 2 in the SAME Cloud ($this->cloudId)
        $sameCloudRealm2 = $realms->saveOrFail($realms->newEntity([
            'name' => 'mdu-prop-1-r2',
            'cloud_id' => $this->cloudId,
            't_c_content' => '',
        ]));
        $sameCloudVlan2 = $vlans->saveOrFail($vlans->newEntity([
            'realm_id' => (int)$sameCloudRealm2->id,
            'vlan' => 2202,
            'name' => 'Apt 202',
            'comment' => 'Unit 202',
        ]));

        // Additional Cloud B + Realm B + VLAN B + Profile B + scoped client for Cloud B
        $cloudB = $clouds->saveOrFail($clouds->newEntity(['name' => 'MDU Cloud B', 'description' => 'B']));
        $realmB = $realms->saveOrFail($realms->newEntity([
            'name' => 'mdu-prop-b',
            'cloud_id' => (int)$cloudB->id,
            't_c_content' => '',
        ]));
        $vlanB = $vlans->saveOrFail($vlans->newEntity([
            'realm_id' => (int)$realmB->id,
            'vlan' => 2303,
            'name' => 'Apt 303',
            'comment' => 'Unit 303',
        ]));
        $profB = $profiles->saveOrFail($profiles->newEntity(['name' => 'MDU-B-Prof', 'cloud_id' => (int)$cloudB->id]));
        $cloudBToken = 'mdu_svc_cloud_b_owner_test';
        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'mdu-cloud-b-owner',
            'name' => 'Cloud B Client',
            'token_hash' => hash('sha256', $cloudBToken),
            'token_prefix' => 'mdu_svc_cldb',
            'scopes' => json_encode(['mdu:ppsk:read', 'mdu:ppsk:write', 'mdu:ppsk:revoke']),
            'cloud_id' => (int)$cloudB->id,
            'active' => 1,
        ]));
        $realm2ScopedToken = 'mdu_svc_same_cloud_r2_test';
        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'mdu-same-cloud-r2',
            'name' => 'Same Cloud Realm 2 Client',
            'token_hash' => hash('sha256', $realm2ScopedToken),
            'token_prefix' => 'mdu_svc_scr2',
            'scopes' => json_encode(['mdu:ppsk:read', 'mdu:ppsk:write']),
            'cloud_id' => $this->cloudId,
            'realm_id' => (int)$sameCloudRealm2->id,
            'active' => 1,
        ]));

        // 1. Initial provisioning establishes occupancy ownership cleanly.
        $initPayload = $this->validEnsurePayload('op-own-init', 'occ-own-1', 1, 'own_u1@mdu', 'OwnSecret111');
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($initPayload));
        $this->assertResponseCode(201);
        $initBody = json_decode((string)$this->_response->getBody(), true);
        $fence = $fences->find()->where(['occupancy_id' => 'occ-own-1'])->firstOrFail();
        $this->assertSame($this->cloudId, (int)$fence->cloud_id);
        $this->assertSame($this->realmId, (int)$fence->realm_id);

        // 2. Replacement within the SAME Cloud and Realm succeeds cleanly.
        $sameRep = $this->validEnsurePayload('op-own-rep-ok', 'occ-own-1', 2, 'own_u2@mdu', 'OwnSecret222');
        $sameRep['billingResourceVersion'] = 20;
        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->post('/api/v1/ppsk/replace', json_encode($sameRep));
        $this->assertResponseCode(201);
        $repOkBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('ACTIVE', $creds->find()->where(['credential_ref' => $repOkBody['credentialRef']])->firstOrFail()->status);

        // 3. Unauthorized client (Cloud B client requesting Cloud B Realm OR Realm-2 client requesting Realm 2) -> 403, no mutation!
        $cloudBAttempt = array_merge($this->validEnsurePayload('op-own-unauth-cb', 'occ-own-1', 3, 'own_bad_cb@mdu', 'BadSecretCb1'), [
            'realmId' => (int)$realmB->id,
            'realmVlanId' => (int)$vlanB->id,
            'vlan' => 2303,
            'profileId' => (int)$profB->id,
            'billingResourceVersion' => 30,
        ]);
        $this->setAuthHeaders($cloudBToken);
        $this->post('/api/v1/ppsk/replace', json_encode($cloudBAttempt));
        $this->assertResponseCode(403);
        $this->assertSame('FORBIDDEN_CLOUD_SCOPE', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        $sameCloudR2Attempt = array_merge($this->validEnsurePayload('op-own-unauth-r2', 'occ-own-1', 3, 'own_bad_r2@mdu', 'BadSecretR21'), [
            'realmId' => (int)$sameCloudRealm2->id,
            'realmVlanId' => (int)$sameCloudVlan2->id,
            'vlan' => 2202,
            'billingResourceVersion' => 30,
        ]);
        $this->setAuthHeaders($realm2ScopedToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($sameCloudR2Attempt));
        $this->assertResponseCode(403);
        $this->assertSame('FORBIDDEN_REALM_SCOPE', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Unauthorized replay of an existing operationId is also rejected 403 (even with mismatched intent).
        $this->setAuthHeaders($cloudBToken);
        $this->post('/api/v1/ppsk/replace', json_encode(array_merge($cloudBAttempt, ['operationId' => 'op-own-rep-ok'])));
        $this->assertResponseCode(403);

        // Verify existing active credential, fence, and revocation ops are completely unchanged.
        $activeCredCheck = $creds->find()->where(['credential_ref' => $repOkBody['credentialRef']])->firstOrFail();
        $this->assertSame('ACTIVE', (string)$activeCredCheck->status);
        $fenceCheck = $fences->find()->where(['occupancy_id' => 'occ-own-1'])->firstOrFail();
        $this->assertSame($this->cloudId, (int)$fenceCheck->cloud_id);
        $this->assertSame($this->realmId, (int)$fenceCheck->realm_id);
        $this->assertSame(2, (int)$fenceCheck->access_generation);
        $this->assertSame(1, $revOps->find()->where(['occupancy_id' => 'occ-own-1', 'revocation_scope' => 'CORRECTIVE_CREDENTIAL'])->count());

        // 4. Cross-Realm occupancy replacement within same Cloud by authorized Cloud-scoped or global client -> 409 OCCUPANCY_REALM_CONFLICT.
        foreach ([$this->cloudOnlyToken, $this->globalToken] as $idx => $tok) {
            $crossRealmAttempt = array_merge($this->validEnsurePayload('op-own-xr-' . $idx, 'occ-own-1', 3, 'own_xr_' . $idx . '@mdu', 'CrossRealmSec1'), [
                'realmId' => (int)$sameCloudRealm2->id,
                'realmVlanId' => (int)$sameCloudVlan2->id,
                'vlan' => 2202,
                'billingResourceVersion' => 30,
            ]);
            $this->setAuthHeaders($tok);
            $this->post('/api/v1/ppsk/replace', json_encode($crossRealmAttempt));
            $this->assertResponseCode(409);
            $this->assertSame('OCCUPANCY_REALM_CONFLICT', json_decode((string)$this->_response->getBody(), true)['errorCode']);
        }

        // 5. Cross-Cloud occupancy replacement by global client -> 409 OCCUPANCY_CLOUD_CONFLICT.
        $crossCloudGlobalAttempt = array_merge($this->validEnsurePayload('op-own-xc-glob', 'occ-own-1', 3, 'own_xc_glob@mdu', 'CrossCloudSec1'), [
            'realmId' => (int)$realmB->id,
            'realmVlanId' => (int)$vlanB->id,
            'vlan' => 2303,
            'profileId' => (int)$profB->id,
            'billingResourceVersion' => 30,
        ]);
        $this->setAuthHeaders($this->globalToken);
        $this->post('/api/v1/ppsk/replace', json_encode($crossCloudGlobalAttempt));
        $this->assertResponseCode(409);
        $this->assertSame('OCCUPANCY_CLOUD_CONFLICT', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Also rejected on ENSURE_ACTIVE (not only REPLACE).
        $this->setAuthHeaders($this->globalToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode(array_merge($crossCloudGlobalAttempt, ['operationId' => 'op-own-xc-ensure'])));
        $this->assertResponseCode(409);
        $this->assertSame('OCCUPANCY_CLOUD_CONFLICT', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // 6. Idempotent replay of authorized replacement still succeeds (200) and stays authorized.
        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->post('/api/v1/ppsk/replace', json_encode($sameRep));
        $this->assertResponseCode(200);
        $this->assertSame($repOkBody['credentialRef'], json_decode((string)$this->_response->getBody(), true)['credentialRef']);

        // 7. Terminally revoke occupancy -> subsequent ensure-active in same Cloud/Realm still returns 409 OCCUPANCY_REVOKED.
        $this->setAuthHeaders($this->cloudOnlyToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'rev-own-term',
            'occupancyId' => 'occ-own-1',
            'accessGeneration' => 3,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]));
        $this->assertResponseCode(202);

        $lateSameOwner = $this->validEnsurePayload('op-own-late', 'occ-own-1', 4, 'own_late@mdu', 'OwnLateSecret1');
        $lateSameOwner['billingResourceVersion'] = 40;
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode($lateSameOwner));
        $this->assertResponseCode(409);
        $this->assertSame('OCCUPANCY_REVOKED', json_decode((string)$this->_response->getBody(), true)['errorCode']);
    }

    public function testCreationDeadlineEnforcementAndRollbackBoundaries(): void
    {
        $puTable = TableRegistry::getTableLocator()->get('PermanentUsers');
        $pmksTable = TableRegistry::getTableLocator()->get('RealmPmks');
        $radcheckTable = TableRegistry::getTableLocator()->get('Radchecks');
        $credsTable = TableRegistry::getTableLocator()->get('MduCredentials');
        $fencesTable = TableRegistry::getTableLocator()->get('MduOccupancyFences');
        $opsTable = TableRegistry::getTableLocator()->get('MduPpskOperations');
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');

        $baseNow = new FrozenTime('2026-12-09T12:00:00Z');
        $deadline = $baseNow->addSeconds(30);

        try {
            // TC-01: Successful provisioning before deadline -> committedAt & authoritativeCommitTime reflect final boundary time
            $tc1Calls = 0;
            $tc1Final = $baseNow->addSeconds(5);
            Configure::write('Mdu.ppsk.commitSafetyMarginSeconds', 1.0);
            Configure::write('Mdu.ppsk.clockProvider', static function () use (&$tc1Calls, $baseNow, $tc1Final): FrozenTime {
                $tc1Calls++;
                return $tc1Calls === 1 ? $baseNow : $tc1Final;
            });

            $tc1Payload = $this->validEnsurePayload('op-dl-tc01', 'occ-dl-tc01', 1, 'dl_tc01@mdu', 'DlSecretTc01');
            $tc1Payload['accessValidUntil'] = $deadline->format('Y-m-d\TH:i:s\Z');
            $this->setAuthHeaders($this->fullToken);
            $this->post('/api/v1/ppsk/ensure-active', json_encode($tc1Payload));
            $this->assertResponseCode(201);
            $tc1Body = json_decode((string)$this->_response->getBody(), true);
            $this->assertSame('2026-12-09T12:00:05.000000Z', $tc1Body['committedAt']);
            $this->assertSame('2026-12-09T12:00:05.000000Z', $tc1Body['evidence']['authoritativeCommitTime']);
            $tc1Cred = $credsTable->find()->where(['credential_ref' => $tc1Body['credentialRef']])->firstOrFail();
            $this->assertSame('ACTIVE', (string)$tc1Cred->status);
            $tc1Fence = $fencesTable->find()->where(['occupancy_id' => 'occ-dl-tc01'])->firstOrFail();
            $this->assertSame((int)$tc1Cred->id, (int)$tc1Fence->active_credential_id);

            // TC-07 & TC-08: Advance time past accessValidUntil -> replay returns original 200 OK without duplicate,
            // and existing PPSK remains ACTIVE/usable after commercial internet expiry.
            Configure::write('Mdu.ppsk.clockProvider', static fn(): FrozenTime => $deadline->addHours(5));
            $this->setAuthHeaders($this->fullToken);
            $this->post('/api/v1/ppsk/ensure-active', json_encode($tc1Payload));
            $this->assertResponseCode(200);
            $this->assertSame($tc1Body['credentialRef'], json_decode((string)$this->_response->getBody(), true)['credentialRef']);
            $this->assertSame(1, $credsTable->find()->where(['occupancy_id' => 'occ-dl-tc01'])->count());

            $this->setAuthHeaders($this->fullToken);
            $this->get('/api/v1/ppsk/credentials/' . $tc1Body['credentialRef'] . '/secret');
            $this->assertResponseCode(200);
            $this->assertSame('DlSecretTc01', json_decode((string)$this->_response->getBody(), true)['ppsk']);

            // TC-02: Deadline already expired before initial validation -> 422 CREATION_DEADLINE_EXPIRED, zero credentials
            $tc2Payload = $this->validEnsurePayload('op-dl-tc02', 'occ-dl-tc02', 1, 'dl_tc02@mdu', 'DlSecretTc02');
            $tc2Payload['accessValidUntil'] = $deadline->format('Y-m-d\TH:i:s\Z');
            $this->setAuthHeaders($this->fullToken);
            $this->post('/api/v1/ppsk/ensure-active', json_encode($tc2Payload));
            $this->assertResponseCode(422);
            $this->assertSame('CREATION_DEADLINE_EXPIRED', json_decode((string)$this->_response->getBody(), true)['errorCode']);
            $this->assertFalse($puTable->exists(['username' => 'dl_tc02@mdu']));
            $this->assertFalse($credsTable->exists(['occupancy_id' => 'occ-dl-tc02']));

            // TC-03: Deadline expires DURING provisioning -> initial passes, final fails -> complete rollback
            $tc3Calls = 0;
            Configure::write('Mdu.ppsk.clockProvider', static function () use (&$tc3Calls, $baseNow, $deadline): FrozenTime {
                $tc3Calls++;
                return $tc3Calls === 1 ? $baseNow : $deadline->addSeconds(5);
            });
            $tc3Payload = $this->validEnsurePayload('op-dl-tc03', 'occ-dl-tc03', 1, 'dl_tc03@mdu', 'DlSecretTc03');
            $tc3Payload['accessValidUntil'] = $deadline->format('Y-m-d\TH:i:s\Z');
            $this->setAuthHeaders($this->fullToken);
            $this->post('/api/v1/ppsk/ensure-active', json_encode($tc3Payload));
            $this->assertResponseCode(422);
            $this->assertSame('CREATION_DEADLINE_EXPIRED', json_decode((string)$this->_response->getBody(), true)['errorCode']);
            $this->assertFalse($puTable->exists(['username' => 'dl_tc03@mdu']));
            $this->assertFalse($pmksTable->exists(['ppsk' => 'DlSecretTc03']));
            $this->assertFalse($radcheckTable->exists(['username' => 'dl_tc03@mdu']));
            $this->assertFalse($credsTable->exists(['occupancy_id' => 'occ-dl-tc03']));
            $f3 = $fencesTable->find()->where(['occupancy_id' => 'occ-dl-tc03'])->first();
            $this->assertNull($f3 ? $f3->active_credential_id : null);
            $op3 = $opsTable->find()->where(['operation_id' => 'op-dl-tc03'])->firstOrFail();
            $this->assertSame('DEFINITIVE_FAILURE', (string)$op3->logical_result);
            $this->assertNull($op3->committed_at);

            // TC-05: Exact deadline boundary (finalNow == accessValidUntil) -> rejected 422
            $tc5Calls = 0;
            Configure::write('Mdu.ppsk.commitSafetyMarginSeconds', 0.0);
            Configure::write('Mdu.ppsk.clockProvider', static function () use (&$tc5Calls, $baseNow, $deadline): FrozenTime {
                $tc5Calls++;
                return $tc5Calls === 1 ? $baseNow : $deadline;
            });
            $tc5Payload = $this->validEnsurePayload('op-dl-tc05', 'occ-dl-tc05', 1, 'dl_tc05@mdu', 'DlSecretTc05');
            $tc5Payload['accessValidUntil'] = $deadline->format('Y-m-d\TH:i:s\Z');
            $this->setAuthHeaders($this->fullToken);
            $this->post('/api/v1/ppsk/ensure-active', json_encode($tc5Payload));
            $this->assertResponseCode(422);
            $this->assertFalse($credsTable->exists(['occupancy_id' => 'occ-dl-tc05']));

            // TC-09: Insufficient remaining commit safety margin -> rejected 422 & rolled back
            $tc9Calls = 0;
            Configure::write('Mdu.ppsk.commitSafetyMarginSeconds', 5.0);
            Configure::write('Mdu.ppsk.clockProvider', static function () use (&$tc9Calls, $baseNow, $deadline): FrozenTime {
                $tc9Calls++;
                return $tc9Calls === 1 ? $baseNow : $deadline->subSeconds(2);
            });
            $tc9Payload = $this->validEnsurePayload('op-dl-tc09', 'occ-dl-tc09', 1, 'dl_tc09@mdu', 'DlSecretTc09');
            $tc9Payload['accessValidUntil'] = $deadline->format('Y-m-d\TH:i:s\Z');
            $this->setAuthHeaders($this->fullToken);
            $this->post('/api/v1/ppsk/ensure-active', json_encode($tc9Payload));
            $this->assertResponseCode(422);
            $this->assertSame('CREATION_DEADLINE_EXPIRED', json_decode((string)$this->_response->getBody(), true)['errorCode']);
            $this->assertFalse($credsTable->exists(['occupancy_id' => 'occ-dl-tc09']));

            // TC-06: Deadline expires DURING replacement -> rolls back, preserving original credential & PMK
            $tc6Calls = 0;
            Configure::write('Mdu.ppsk.commitSafetyMarginSeconds', 1.0);
            Configure::write('Mdu.ppsk.clockProvider', static function () use (&$tc6Calls, $baseNow, $deadline): FrozenTime {
                $tc6Calls++;
                return $tc6Calls === 1 ? $baseNow : $deadline->addSeconds(2);
            });
            $tc6Rep = $this->validEnsurePayload('op-dl-tc06-rep', 'occ-dl-tc01', 2, 'dl_tc06_new@mdu', 'DlSecretTc06New');
            $tc6Rep['accessValidUntil'] = $deadline->format('Y-m-d\TH:i:s\Z');
            $tc6Rep['billingResourceVersion'] = 20;
            $this->setAuthHeaders($this->fullToken);
            $this->post('/api/v1/ppsk/replace', json_encode($tc6Rep));
            $this->assertResponseCode(422);
            $this->assertSame('ACTIVE', (string)$credsTable->find()->where(['credential_ref' => $tc1Body['credentialRef']])->firstOrFail()->status);
            $this->assertTrue($pmksTable->exists(['ppsk' => 'DlSecretTc01']));
            $this->assertFalse($credsTable->exists(['username' => 'dl_tc06_new@mdu']));
            $this->assertFalse($revTable->exists(['operation_id' => 'replace-cleanup:op-dl-tc06-rep']));

            // TC-10: Uncertain/delayed commit verification -> fail-closed disables newly created cred without terminally revoking occupancy
            Configure::write('Mdu.ppsk.clockProvider', static fn(): FrozenTime => $baseNow);
            Configure::write('Mdu.ppsk.postCommitVerifier', static fn(): bool => false);
            $tc10Payload = $this->validEnsurePayload('op-dl-tc10', 'occ-dl-tc10', 1, 'dl_tc10@mdu', 'DlSecretTc10');
            $tc10Payload['accessValidUntil'] = $deadline->format('Y-m-d\TH:i:s\Z');
            $this->setAuthHeaders($this->fullToken);
            $this->post('/api/v1/ppsk/ensure-active', json_encode($tc10Payload));
            $this->assertResponseCode(422);
            $tc10Cred = $credsTable->find()->where(['occupancy_id' => 'occ-dl-tc10'])->firstOrFail();
            $this->assertSame('REVOKED', (string)$tc10Cred->status);
            $tc10Fence = $fencesTable->find()->where(['occupancy_id' => 'occ-dl-tc10'])->firstOrFail();
            $this->assertNotSame('REVOKED', (string)$tc10Fence->authorization_state, 'Uncertain single credential outcome must not terminally revoke whole occupancy.');
            $this->assertNull($tc10Fence->active_credential_id);
            Configure::delete('Mdu.ppsk.postCommitVerifier');

            // Retry of same operationId returns 422 without creating duplicate usable credential
            $this->setAuthHeaders($this->fullToken);
            $this->post('/api/v1/ppsk/ensure-active', json_encode($tc10Payload));
            $this->assertResponseCode(422);
            $this->assertSame(1, $credsTable->find()->where(['occupancy_id' => 'occ-dl-tc10'])->count());

            // TC-11: Authoritative DB time unavailable -> fails closed 503 AUTHORITATIVE_TIME_UNAVAILABLE
            Configure::write('Mdu.ppsk.clockProvider', static fn() => null);
            $tc11Payload = $this->validEnsurePayload('op-dl-tc11', 'occ-dl-tc11', 1, 'dl_tc11@mdu', 'DlSecretTc11');
            $tc11Payload['accessValidUntil'] = $deadline->format('Y-m-d\TH:i:s\Z');
            $this->setAuthHeaders($this->fullToken);
            $this->post('/api/v1/ppsk/ensure-active', json_encode($tc11Payload));
            $this->assertResponseCode(503);
            $this->assertSame('AUTHORITATIVE_TIME_UNAVAILABLE', json_decode((string)$this->_response->getBody(), true)['errorCode']);
            $this->assertFalse($credsTable->exists(['occupancy_id' => 'occ-dl-tc11']));
            $this->assertFalse($opsTable->exists(['operation_id' => 'op-dl-tc11']));
            Configure::delete('Mdu.ppsk.clockProvider');

            // TC-04: Deadline expires during actual DB lock wait on independent connection -> rejected, no usable credential
            $fencesTable->saveOrFail($fencesTable->newEntity([
                'occupancy_id' => 'occ-dl-lock',
                'authorization_state' => 'ABSENT',
                'access_generation' => 0,
            ]));
            $dbCfg = ConnectionManager::getConfig('test') ?? ConnectionManager::getConfig('default');
            $pdo = new \PDO(
                sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $dbCfg['host'], (int)($dbCfg['port'] ?? 3306), $dbCfg['database']),
                $dbCfg['username'],
                $dbCfg['password'],
                [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]
            );
            $timeStmt = $pdo->query('SELECT UTC_TIMESTAMP(6)');
            $dbNowRow = $timeStmt->fetchColumn();
            $timeStmt->closeCursor();
            $shortFuture = (new FrozenTime((string)$dbNowRow, new \DateTimeZone('UTC')))->addSeconds(2);

            $tmpDir = sys_get_temp_dir() . '/mdu_dl_lock_' . uniqid('', true);
            mkdir($tmpDir, 0777, true);
            $workerScript = $tmpDir . '/dl_worker.php';
            $workerBootstrap = file_exists(ROOT . '/tests/bootstrap_mdu.php')
                ? 'require ' . var_export(ROOT . '/tests/bootstrap_mdu.php', true) . ";\n"
                : 'require ' . var_export(ROOT . '/vendor/autoload.php', true) . ";\nrequire " . var_export(ROOT . '/config/bootstrap.php', true) . ";\n";
            file_put_contents($workerScript, "<?php\ndeclare(strict_types=1);\n" . $workerBootstrap . <<<'PHP'
use App\Service\Mdu\MduPpskService;
$payload = json_decode($argv[1], true);
echo json_encode((new MduPpskService())->ensureActive($payload, null));
PHP
            );
            $lockPayload = $this->validEnsurePayload('op-dl-lock-1', 'occ-dl-lock', 1, 'dl_lock@mdu', 'DlLockSecret1');
            $lockPayload['accessValidUntil'] = $shortFuture->format('Y-m-d\TH:i:s\Z');

            $pdo->beginTransaction();
            $lockStmt = $pdo->query("SELECT id FROM mdu_occupancy_fences WHERE occupancy_id = 'occ-dl-lock' FOR UPDATE");
            $lockStmt->fetchAll();
            $lockStmt->closeCursor();
            $proc = proc_open(
                ['php', $workerScript, json_encode($lockPayload)],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes
            );
            fclose($pipes[0]);
            // Hold lock across the 2-second deadline using authoritative DB clock
            sleep(3);
            $pdo->commit();
            $out = stream_get_contents($pipes[1]);
            $err = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $code = proc_close($proc);
            @unlink($workerScript);
            @rmdir($tmpDir);

            $this->assertSame(0, $code, $err . ' / ' . $out);
            $lockRes = json_decode((string)$out, true);
            $this->assertSame(422, $lockRes['status']);
            $this->assertSame('CREATION_DEADLINE_EXPIRED', $lockRes['body']['errorCode']);
            $this->assertFalse($credsTable->exists(['occupancy_id' => 'occ-dl-lock']));
        } finally {
            Configure::delete('Mdu.ppsk.clockProvider');
            Configure::delete('Mdu.ppsk.postCommitVerifier');
            Configure::delete('Mdu.ppsk.commitSafetyMarginSeconds');
        }
    }

    public function testCorrectiveRevocationVerifiedAbsenceEndToEndOverHttpApi(): void
    {
        $fencesTable = TableRegistry::getTableLocator()->get('MduOccupancyFences');
        $credsTable = TableRegistry::getTableLocator()->get('MduCredentials');

        $occId = 'occ-http-f28';
        $fencesTable->saveOrFail($fencesTable->newEntity([
            'occupancy_id' => $occId,
            'authorization_state' => 'ABSENT',
            'access_generation' => 0,
            'cloud_id' => $this->cloudId,
            'realm_id' => $this->realmId,
        ]));

        // 1. Corrective revocation targeting OP-HTTP-F28-001 that timed out before creating a PPSK.
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'REV-HTTP-F28-001',
            'occupancyId' => $occId,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-HTTP-F28-001',
            'reason' => 'timeout_before_creation',
        ]));
        $this->assertResponseCode(202);

        // 2. While unresolved, fresh provisioning is blocked with REVOCATION_UNRESOLVED.
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode(
            $this->validEnsurePayload('OP-HTTP-F28-002-EARLY', $occId, 1)
        ));
        $this->assertResponseCode(409);
        $earlyBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('REVOCATION_UNRESOLVED', $earlyBody['errorCode']);

        // 3. Worker completes zero-target corrective revocation via verified absence.
        (new \App\Service\Mdu\MduRevocationService())->processPendingOperations('worker-http-f28', 10);

        $this->setAuthHeaders($this->fullToken);
        $this->get('/api/v1/ppsk/operations/REV-HTTP-F28-001');
        $this->assertResponseCode(200);
        $statusBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('COMPLETED', $statusBody['aggregateStatus']);

        // 4. Delayed original OP-HTTP-F28-001 is rejected with 409 CORRECTIVELY_REVOKED.
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode(
            $this->validEnsurePayload('OP-HTTP-F28-001', $occId, 1)
        ));
        $this->assertResponseCode(409);
        $delayedBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('CORRECTIVELY_REVOKED', $delayedBody['errorCode']);
        $this->assertFalse($credsTable->exists(['occupancy_id' => $occId]));

        // 5. Fresh authorized OP-HTTP-F28-002 succeeds.
        $this->setAuthHeaders($this->fullToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode(
            $this->validEnsurePayload('OP-HTTP-F28-002', $occId, 1)
        ));
        $this->assertResponseCode(201);
        $freshBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('SUCCEEDED', $freshBody['logicalResult']);
    }

    private function validEnsurePayload(
        string $operationId,
        string $occupancyId,
        int $generation = 1,
        ?string $username = null,
        ?string $ppsk = null
    ): array {
        return [
            'operationId' => $operationId,
            'occupancyId' => $occupancyId,
            'accessGeneration' => $generation,
            'username' => $username ?? ('user_' . $occupancyId . '_g' . $generation . '@mdu-prop-1'),
            'ppsk' => $ppsk ?? ('OwprovPpsk_' . $occupancyId . '_g' . $generation),
            'realmId' => $this->realmId,
            'realmVlanId' => $this->realmVlanId,
            'vlan' => $this->vlan,
            'profileId' => $this->profileId,
            'billingResourceVersion' => 10,
            'accessValidUntil' => FrozenTime::now('UTC')->addHours(2)->format('Y-m-d\TH:i:s\Z'),
            'gatewayPolicyEvidence' => [
                'applied' => true,
                'policyRef' => 'gw-pol-' . $operationId,
                'appliedAt' => FrozenTime::now('UTC')->subSeconds(5)->format('Y-m-d\TH:i:s\Z'),
                'isolationVerified' => true,
            ],
        ];
    }

    private function setAuthHeaders(string $token): void
    {
        $this->configRequest([
            'environment' => ['HTTPS' => 'on'],
            'headers' => [
                'Authorization' => 'Bearer ' . $token,
                'Content-Type' => 'application/json',
            ],
        ]);
    }
}
