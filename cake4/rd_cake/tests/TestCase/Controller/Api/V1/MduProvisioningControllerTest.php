<?php
declare(strict_types=1);

namespace App\Test\TestCase\Controller\Api\V1;

use App\Service\Mdu\RadiusDisconnectExecutor;
use App\Service\Mdu\RadiusRuntimeSyncInterface;
use App\Service\Mdu\RadminClientSync;
use Cake\Core\Configure;
use Cake\Datasource\ConnectionManager;
use Cake\ORM\TableRegistry;
use Cake\TestSuite\IntegrationTestTrait;
use Cake\TestSuite\TestCase;

class MduProvisioningControllerTest extends TestCase
{
    use IntegrationTestTrait;

    private string $adminProvToken = 'mdu_prov_admin_token_001';
    private string $ppskWildcardToken = 'mdu_ppsk_wildcard_token_002';
    private string $cloud10Token = 'mdu_prov_cloud10_token_003';
    private string $realmPinnedToken = 'mdu_prov_realm_pinned_token_004';
    private int $cloud10Id;

    public function setUp(): void
    {
        parent::setUp();
        Configure::write('debug', true);
        Configure::write('Mdu.requireHttps', true);
        Configure::write('Mdu.trustForwardedProto', false);
        Configure::write('Mdu.trustedProxies', []);
        Configure::write('Mdu.nas.disableRuntimeSync', false);
        Configure::write('Mdu.nas.runtimeSyncInstance', new class implements RadiusRuntimeSyncInterface {
            public function evictClient(string $ipAddress): array
            {
                return [
                    'ok' => true,
                    'status' => 'evicted',
                    'alreadyAbsent' => false,
                    'disabled' => false,
                    'exitCode' => 0,
                    'output' => '',
                ];
            }
        });

        $conn = ConnectionManager::get('default');
        foreach ([
            'mdu_revocation_targets',
            'mdu_revocation_operations',
            'mdu_ppsk_operations',
            'mdu_nas_runtime_syncs',
            'mdu_credentials',
            'mdu_occupancy_fences',
            'mdu_service_clients',
            'dynamic_client_settings',
            'dynamic_client_realms',
            'dynamic_clients',
            'na_realms',
            'na_settings',
            'na_states',
            'nas',
            'realm_pmks',
            'realm_ssids',
            'realm_vlans',
            'profiles',
            'realms',
            'clouds',
        ] as $tbl) {
            $conn->execute("DELETE FROM `$tbl`");
        }

        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $cloud = $clouds->newEntity([
            'name' => 'Seed Cloud 10',
            'external_entity_id' => 'seed-entity-10',
            'description' => 'Seed',
        ]);
        $clouds->saveOrFail($cloud);
        $this->cloud10Id = (int)$cloud->id;

        $clients = TableRegistry::getTableLocator()->get('MduServiceClients');
        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'prov-admin',
            'name' => 'Provisioning Admin',
            'token_hash' => hash('sha256', $this->adminProvToken),
            'token_prefix' => 'mdu_prov_adm',
            'scopes' => json_encode([
                'mdu:cloud:read', 'mdu:cloud:write',
                'mdu:realm:read', 'mdu:realm:write',
                'mdu:nas:read', 'mdu:nas:write',
                'mdu:dynamic-client:read', 'mdu:dynamic-client:write',
            ]),
            'cloud_id' => null,
            'realm_id' => null,
            'active' => 1,
        ]));

        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'ppsk-only',
            'name' => 'PPSK Wildcard Only',
            'token_hash' => hash('sha256', $this->ppskWildcardToken),
            'token_prefix' => 'mdu_ppsk_w',
            'scopes' => json_encode(['mdu:ppsk:*']),
            'cloud_id' => null,
            'realm_id' => null,
            'active' => 1,
        ]));

        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'cloud10-client',
            'name' => 'Cloud 10 Scoped',
            'token_hash' => hash('sha256', $this->cloud10Token),
            'token_prefix' => 'mdu_prov_c10',
            'scopes' => json_encode([
                'mdu:cloud:read', 'mdu:cloud:write',
                'mdu:realm:read', 'mdu:realm:write',
                'mdu:nas:read', 'mdu:nas:write',
                'mdu:dynamic-client:read', 'mdu:dynamic-client:write',
            ]),
            'cloud_id' => $this->cloud10Id,
            'realm_id' => null,
            'active' => 1,
        ]));

        $clients->saveOrFail($clients->newEntity([
            'client_id' => 'realm-pinned',
            'name' => 'Realm Pinned Client',
            'token_hash' => hash('sha256', $this->realmPinnedToken),
            'token_prefix' => 'mdu_prov_rlm',
            'scopes' => json_encode([
                'mdu:cloud:read', 'mdu:cloud:write',
                'mdu:realm:read', 'mdu:realm:write',
                'mdu:nas:read', 'mdu:nas:write',
                'mdu:dynamic-client:read', 'mdu:dynamic-client:write',
            ]),
            'cloud_id' => $this->cloud10Id,
            'realm_id' => 999,
            'active' => 1,
        ]));
    }

    public function tearDown(): void
    {
        Configure::delete('Mdu.nas.runtimeSyncInstance');
        Configure::write('Mdu.nas.disableRuntimeSync', false);
        Configure::delete('Mdu.revocation.owprovBaseUrl');
        parent::tearDown();
    }

    private function setAuthRequest(string $token, bool $directHttps = true, ?string $remoteAddr = null, ?string $forwardedProto = null, ?string $spoofedFor = null): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $token,
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
        ];
        if ($forwardedProto !== null) {
            $headers['X-Forwarded-Proto'] = $forwardedProto;
        }
        if ($spoofedFor !== null) {
            $headers['X-Forwarded-For'] = $spoofedFor;
            $headers['X-Real-IP'] = $spoofedFor;
        }
        $env = [];
        if ($directHttps) {
            $env['HTTPS'] = 'on';
        }
        if ($remoteAddr !== null) {
            $env['REMOTE_ADDR'] = $remoteAddr;
        }
        $this->configRequest([
            'environment' => $env,
            'headers' => $headers,
        ]);
    }

    public function testPpskWildcardTokenCannotProvisionInfrastructure(): void
    {
        $this->setAuthRequest($this->ppskWildcardToken);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-unauth-1',
            'name' => 'Blocked Cloud',
        ]));
        $this->assertResponseCode(403);
        $body = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('INSUFFICIENT_SCOPE', $body['errorCode']);

        $this->setAuthRequest($this->ppskWildcardToken);
        $this->post('/api/v1/mdu/nas/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'Prop-10',
            'publicIp' => '203.0.113.10',
            'sharedSecret' => 'SuperSecret123',
        ]));
        $this->assertResponseCode(403);
    }

    public function testCloudPinnedAndRealmPinnedTenantBoundaries(): void
    {
        // Cloud-pinned token cannot create arbitrary new Clouds
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-new-2',
            'name' => 'Other Cloud',
        ]));
        $this->assertResponseCode(403);
        $body = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('FORBIDDEN_CLOUD_SCOPE', $body['errorCode']);

        // Realm-pinned token cannot access cloud-level operations
        $this->setAuthRequest($this->realmPinnedToken);
        $this->get('/api/v1/mdu/clouds/' . $this->cloud10Id);
        $this->assertResponseCode(403);
        $body2 = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('FORBIDDEN_REALM_SCOPE', $body2['errorCode']);
    }

    public function testCloudEnsureIdempotencyUpdateAndDependencyProtection(): void
    {
        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-uuid-001',
            'name' => 'Property-A',
        ]));
        $this->assertResponseCode(201);
        $first = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($first['created']);
        $cloudId = (int)$first['cloudId'];

        // Replay with same externalEntityId even if name differs -> idempotent reuse
        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-uuid-001',
            'name' => 'Property-A-Renamed',
        ]));
        $this->assertResponseCode(200);
        $replay = json_decode((string)$this->_response->getBody(), true);
        $this->assertFalse($replay['created']);
        $this->assertSame($cloudId, (int)$replay['cloudId']);

        // Retrieve by external ID
        $this->setAuthRequest($this->adminProvToken);
        $this->get('/api/v1/mdu/clouds/by-external/entity-uuid-001');
        $this->assertResponseCode(200);

        // Update name via PATCH
        $this->setAuthRequest($this->adminProvToken);
        $this->patch('/api/v1/mdu/clouds/' . $cloudId, json_encode(['name' => 'Property-A-Updated']));
        $this->assertResponseCode(200);
        $upd = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('Property-A-Updated', $upd['name']);

        // Add dependent Realm -> DELETE Cloud must return 409
        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/realms/ensure', json_encode([
            'cloudId' => $cloudId,
            'name' => 'Residents',
            'externalReference' => 'ssid-cfg-001',
        ]));
        $this->assertResponseCode(201);
        $realmBody = json_decode((string)$this->_response->getBody(), true);

        // RD-09-06: Deleting Cloud owning plain Realm cascades cleanly to Realm & returns 200
        $this->setAuthRequest($this->adminProvToken);
        $this->delete('/api/v1/mdu/clouds/' . $cloudId);
        $this->assertResponseCode(200);
        $delCloudBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($delCloudBody['deleted']);
        $this->assertSame(1, $delCloudBody['deletedRealmsCount']);

        // Subsequent delete of same Cloud/Realm returns 404
        $this->setAuthRequest($this->adminProvToken);
        $this->delete('/api/v1/mdu/realms/' . $realmBody['realmId']);
        $this->assertResponseCode(404);

        $this->setAuthRequest($this->adminProvToken);
        $this->delete('/api/v1/mdu/clouds/' . $cloudId);
        $this->assertResponseCode(404);
    }

    public function testRealmIdempotencyPrerequisitesAndDynamicClientAtomicity(): void
    {
        // Automatic Realm creation with SSID, VLAN, and default Profile
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/realms/ensure', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'Residents',
            'externalReference' => 'ssid-config-uuid-001',
            'ssidName' => 'Mango-Residents',
            'vlans' => [['vlan' => 101, 'name' => 'Unit-101']],
        ]));
        $this->assertResponseCode(201);
        $r1 = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($r1['created']);
        $this->assertNotEmpty($r1['prerequisites']['ssidIds']);
        $this->assertNotEmpty($r1['prerequisites']['vlanIds']);
        $this->assertNotEmpty($r1['prerequisites']['profileId']);
        $realmId = (int)$r1['realmId'];

        // Retry same logical SSID reference -> returns existing Realm
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/realms/ensure', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'Residents',
            'externalReference' => 'ssid-config-uuid-001',
        ]));
        $this->assertResponseCode(200);
        $r2 = json_decode((string)$this->_response->getBody(), true);
        $this->assertFalse($r2['created']);
        $this->assertSame($realmId, (int)$r2['realmId']);

        // Invalid realmId in Dynamic Client registration must roll back atomically
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-Broken',
            'nasIdentifier' => 'ap-broken-01',
            'cloudId' => $this->cloud10Id,
            'realmIds' => [999999],
            'type' => 'private_psk',
        ]));
        $this->assertResponseCode(422);
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $this->assertFalse($dcTable->exists(['nasidentifier' => 'ap-broken-01']));

        // Valid Dynamic Client registration + retry
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-001-Residents',
            'nasIdentifier' => 'ap001-ssid01',
            'cloudId' => $this->cloud10Id,
            'realmIds' => [$realmId],
            'availableForAll' => false,
            'active' => true,
            'type' => 'private_psk',
        ]));
        $this->assertResponseCode(201);

        // Retry same Dynamic Client -> 200
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-001-Residents',
            'nasIdentifier' => 'ap001-ssid01',
            'cloudId' => $this->cloud10Id,
            'realmIds' => [$realmId],
            'availableForAll' => false,
            'active' => true,
            'type' => 'private_psk',
        ]));
        $this->assertResponseCode(200);

        // Conflicting NAS-Identifier in another Cloud -> 409
        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-uuid-002',
            'name' => 'Property-B',
        ]));
        $this->assertResponseCode(201);
        $cloud20 = json_decode((string)$this->_response->getBody(), true);

        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-Dup',
            'nasIdentifier' => 'ap001-ssid01',
            'cloudId' => (int)$cloud20['cloudId'],
            'realmIds' => [$realmId],
            'type' => 'private_psk',
        ]));
        $this->assertResponseCode(409);

        // RD-09-06: Deleting Realm referenced by DynamicClient succeeds AND fails closed (active=0)
        // when removing its final Realm binding
        $this->setAuthRequest($this->cloud10Token);
        $this->delete('/api/v1/mdu/realms/' . $realmId);
        $this->assertResponseCode(200);
        $delRealmBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($delRealmBody['deleted']);
        $dcAfterRealmDel = $dcTable->find()->where(['nasidentifier' => 'ap001-ssid01'])->firstOrFail();
        $this->assertSame(0, (int)$dcAfterRealmDel->active);
        $dcrTable = TableRegistry::getTableLocator()->get('DynamicClientRealms');
        $this->assertSame(0, $dcrTable->find()->where(['dynamic_client_id' => $dcAfterRealmDel->id])->count());
    }

    public function testNasRegistrationConflictSecretHidingAndOwprovRevocationEndpoint(): void
    {
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/nas/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'Property-A',
            'publicIp' => '203.0.113.10',
            'sharedSecret' => 'PropASecret123',
        ]));
        $this->assertResponseCode(201);
        $nas = json_decode((string)$this->_response->getBody(), true);
        $this->assertArrayNotHasKey('sharedSecret', $nas);
        $this->assertArrayNotHasKey('secret', $nas);
        $this->assertTrue($nas['hasSecret']);

        // Conflicting public IP on another Cloud -> 409
        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-uuid-conflict',
            'name' => 'Property-Conflict',
        ]));
        $cloud2 = json_decode((string)$this->_response->getBody(), true);

        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/nas/register', json_encode([
            'cloudId' => (int)$cloud2['cloudId'],
            'name' => 'Property-Conflict',
            'publicIp' => '203.0.113.10',
            'sharedSecret' => 'OtherSecret',
        ]));
        $this->assertResponseCode(409);

        // Verify RadiusDisconnectExecutor returns UNMAPPED when coa_delivery_mode is missing (never guesses OWPROV)
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dcTable->saveOrFail($dcTable->newEntity([
            'cloud_id' => $this->cloud10Id,
            'name' => 'AP-NAT-1',
            'nasidentifier' => 'ap-nat-01',
            'active' => 1,
            'type' => 'private_psk',
        ]));

        $executor = new RadiusDisconnectExecutor();
        $endpoint = $executor->resolveEndpoint([
            'occupancy_id' => 'occ-nat-unmapped',
            'nasidentifier' => 'ap-nat-01',
            'nasipaddress' => '203.0.113.10',
            'operator_name' => '',
        ]);
        $this->assertFalse($endpoint['reachable']);
        $this->assertSame('UNMAPPED', $endpoint['deliveryMethod']);
        $this->assertSame('missing_coa_delivery_mode', $endpoint['reason']);

        // Register Dynamic Client with explicit owgw_proxy routing (only coaDeliveryMode + apSerial) and verify GET/PATCH/idempotency
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'AP-OWGW-1',
            'nasIdentifier' => 'ap-owgw-01',
            'availableForAll' => true,
            'coaDeliveryMode' => 'owgw_proxy',
            'apSerial' => 'AABBCCDDEEFF',
        ]));
        $this->assertResponseCode(201);
        $regBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('owgw_proxy', $regBody['coaDeliveryMode']);
        $this->assertSame('aabbccddeeff', $regBody['apSerial']);
        $this->assertArrayNotHasKey('coaIp', $regBody);
        $this->assertArrayNotHasKey('coaPort', $regBody);
        $this->assertArrayNotHasKey('coaSecret', $regBody);

        // Idempotent replay with same config returns 200
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'AP-OWGW-1',
            'nasIdentifier' => 'ap-owgw-01',
            'availableForAll' => true,
            'coaDeliveryMode' => 'owgw_proxy',
            'apSerial' => 'aabbccddeeff',
        ]));
        $this->assertResponseCode(200);

        // GET by nasIdentifier returns coaDeliveryMode and apSerial
        $this->setAuthRequest($this->cloud10Token);
        $this->get('/api/v1/mdu/dynamic-clients/by-nas-identifier/ap-owgw-01');
        $this->assertResponseCode(200);
        $getBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('owgw_proxy', $getBody['coaDeliveryMode']);
        $this->assertSame('aabbccddeeff', $getBody['apSerial']);

        // Partial PATCH to direct mode preserves/updates routing cleanly
        $this->setAuthRequest($this->cloud10Token);
        $this->patch('/api/v1/mdu/dynamic-clients/' . (int)$regBody['dynamicClientId'], json_encode([
            'coaDeliveryMode' => 'direct',
        ]));
        $this->assertResponseCode(200);
        $patchBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('direct', $patchBody['coaDeliveryMode']);

        // Invalid routing: owgw_proxy without apSerial rejected 422; apSerial without coaDeliveryMode rejected 422
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'AP-OWGW-BAD',
            'nasIdentifier' => 'ap-owgw-bad',
            'availableForAll' => true,
            'coaDeliveryMode' => 'owgw_proxy',
        ]));
        $this->assertResponseCode(422);

        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'AP-OWGW-BAD-2',
            'nasIdentifier' => 'ap-owgw-bad-2',
            'availableForAll' => true,
            'apSerial' => 'aabbccddeeff',
        ]));
        $this->assertResponseCode(422);
    }

    public function testDynamicClientRollbackOnRealmOrSettingsFailureAndNoFalseSuccess(): void
    {
        // Setup Realm under Seed Cloud 10
        $realms = TableRegistry::getTableLocator()->get('Realms');
        $realm = $realms->newEntity(['cloud_id' => $this->cloud10Id, 'name' => 'RD02-Realm-A', 't_c_content' => '']);
        $realms->saveOrFail($realm);
        $realm2 = $realms->newEntity(['cloud_id' => $this->cloud10Id, 'name' => 'RD02-Realm-B', 't_c_content' => '']);
        $realms->saveOrFail($realm2);

        // 1. Successful initial registration
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-RD02-Init',
            'nasIdentifier' => 'ap-rd02-01',
            'cloudId' => $this->cloud10Id,
            'realmIds' => [(int)$realm->id],
            'active' => true,
            'type' => 'private_psk',
            'ppskDefaultVlan' => '101',
        ]));
        $this->assertResponseCode(201);

        // 2. Inject failure during syncRealms on PATCH update -> rolls back name/active/realms cleanly
        $dc = TableRegistry::getTableLocator()->get('DynamicClients')
            ->find()->where(['nasidentifier' => 'ap-rd02-01'])->firstOrFail();
        $dcrTable = TableRegistry::getTableLocator()->get('DynamicClientRealms');
        $realmFailListener = function () {
            throw new \RuntimeException('Simulated Realm sync failure');
        };
        $dcrTable->getEventManager()->on('Model.beforeSave', $realmFailListener);
        try {
            $this->setAuthRequest($this->cloud10Token);
            $this->patch('/api/v1/mdu/dynamic-clients/' . (int)$dc->id, json_encode([
                'name' => 'AP-RD02-ShouldRollback',
                'realmIds' => [(int)$realm2->id],
                'active' => false,
                'type' => 'private_psk',
            ]));
            $this->assertResponseCode(500);
            $errBody = json_decode((string)$this->_response->getBody(), true);
            $this->assertFalse($errBody['success']);
            $this->assertSame('DYNAMIC_CLIENT_UPDATE_FAILED', $errBody['errorCode']);

            // Also verify brand-new registration rolls back atomically on Realm failure
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
                'name' => 'AP-RD02-NewRealmFail',
                'nasIdentifier' => 'ap-rd02-realm-fail',
                'cloudId' => $this->cloud10Id,
                'realmIds' => [(int)$realm2->id],
                'type' => 'private_psk',
            ]));
            $this->assertResponseCode(500);
        } finally {
            $dcrTable->getEventManager()->off('Model.beforeSave', $realmFailListener);
        }

        // Verify previous configuration was untouched and failed new client was not persisted
        $dc = TableRegistry::getTableLocator()->get('DynamicClients')
            ->find()->where(['nasidentifier' => 'ap-rd02-01'])->firstOrFail();
        $this->assertSame('AP-RD02-Init', (string)$dc->name);
        $this->assertSame(1, (int)$dc->active);
        $savedRealms = $dcrTable->find()->where(['dynamic_client_id' => $dc->id])->all()->extract('realm_id')->toList();
        $this->assertSame([(int)$realm->id], array_map('intval', $savedRealms));
        $this->assertFalse(
            TableRegistry::getTableLocator()->get('DynamicClients')->exists(['nasidentifier' => 'ap-rd02-realm-fail'])
        );

        // 3. Inject failure during syncPpskSettings on PATCH existing and POST brand-new client -> full rollback & 500
        $dcsTable = TableRegistry::getTableLocator()->get('DynamicClientSettings');
        $settingsFailListener = function () {
            throw new \PDOException('Simulated PPSK settings failure');
        };
        $dcsTable->getEventManager()->on('Model.beforeSave', $settingsFailListener);
        try {
            $this->setAuthRequest($this->cloud10Token);
            $this->patch('/api/v1/mdu/dynamic-clients/' . (int)$dc->id, json_encode([
                'name' => 'AP-RD02-SettingsFailExisting',
                'ppskDefaultVlan' => '202',
            ]));
            $this->assertResponseCode(500);

            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
                'name' => 'AP-RD02-NewRollback',
                'nasIdentifier' => 'ap-rd02-new-fail',
                'cloudId' => $this->cloud10Id,
                'realmIds' => [(int)$realm->id],
                'ppskDefaultVlan' => '202',
            ]));
            $this->assertResponseCode(500);
        } finally {
            $dcsTable->getEventManager()->off('Model.beforeSave', $settingsFailListener);
        }

        // Neither partial update nor new client was persisted
        $dcAfter = TableRegistry::getTableLocator()->get('DynamicClients')
            ->find()->where(['nasidentifier' => 'ap-rd02-01'])->firstOrFail();
        $this->assertSame('AP-RD02-Init', (string)$dcAfter->name);
        $this->assertFalse(
            TableRegistry::getTableLocator()->get('DynamicClients')->exists(['nasidentifier' => 'ap-rd02-new-fail'])
        );
    }

    public function testDynamicClientConcurrentRaceAndCrossCloudRealmAssociation(): void
    {
        // Create Cloud 20 with a Realm to verify cross-Cloud Realm association remains supported
        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-rd02-cross',
            'name' => 'Cross-Cloud-20',
        ]));
        $this->assertResponseCode(201);
        $cloud20 = json_decode((string)$this->_response->getBody(), true);
        $cloud20Id = (int)$cloud20['cloudId'];

        $realms = TableRegistry::getTableLocator()->get('Realms');
        $crossRealm = $realms->newEntity(['cloud_id' => $cloud20Id, 'name' => 'Shared-Campus-Realm', 't_c_content' => '']);
        $realms->saveOrFail($crossRealm);
        $crossRealmId = (int)$crossRealm->id;

        // Valid cross-Cloud Realm association (Cloud 10 Dynamic Client associated with Cloud 20 Realm)
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-CrossCloud',
            'nasIdentifier' => 'ap-cross-01',
            'cloudId' => $this->cloud10Id,
            'realmIds' => [$crossRealmId],
            'active' => true,
            'type' => 'private_psk',
            'ppskDefaultVlan' => '150',
        ]));
        $this->assertResponseCode(201);

        // Simulate concurrent SQLSTATE[23000]/1062 duplicate race on uk_dynamic_clients_nasidentifier_unique
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dupListener = function () {
            $e = new \PDOException('SQLSTATE[23000]: Integrity constraint violation: 1062 Duplicate entry');
            $e->errorInfo = ['23000', 1062, "Duplicate entry 'ap-cross-01' for key 'uk_dynamic_clients_nasidentifier_unique'"];
            throw $e;
        };
        $dcTable->getEventManager()->on('Model.beforeSave', $dupListener);
        try {
            // Matching effective config -> idempotent 200
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
                'name' => 'AP-CrossCloud',
                'nasIdentifier' => 'ap-cross-01',
                'cloudId' => $this->cloud10Id,
                'realmIds' => [$crossRealmId],
                'active' => true,
                'type' => 'private_psk',
                'ppskDefaultVlan' => '150',
            ]));
            $this->assertResponseCode(200);

            // Conflicting concurrent payload (different realm or active/settings) -> 409 conflict (NOT 200)
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
                'name' => 'AP-CrossCloud-Changed',
                'nasIdentifier' => 'ap-cross-01',
                'cloudId' => $this->cloud10Id,
                'realmIds' => [$crossRealmId],
                'active' => true,
                'type' => 'private_psk',
            ]));
            $this->assertResponseCode(409);
            $conflictBody = json_decode((string)$this->_response->getBody(), true);
            $this->assertSame('DYNAMIC_CLIENT_CONFLICT', $conflictBody['errorCode']);
        } finally {
            $dcTable->getEventManager()->off('Model.beforeSave', $dupListener);
        }
    }

    public function testRadminWrapperAndRadminClientSyncExitPropagationAndAbsentHandling(): void
    {
        $tmpDir = sys_get_temp_dir() . '/radmin_test_' . uniqid();
        mkdir($tmpDir, 0777, true);
        $mockBin = $tmpDir . '/mock_radmin.sh';
        $wrapper = ROOT . '/setup/scripts/radmin_wrapper.pl';

        try {
            Configure::write('Mdu.nas.disableRuntimeSync', false);
            Configure::write('Mdu.nas.useSudo', false);
            Configure::write('Mdu.nas.radminWrapperPath', $wrapper);
            $sync = new RadminClientSync();

            // 1. Successful eviction (exit 0)
            file_put_contents($mockBin, "#!/bin/sh\nexit 0\n");
            chmod($mockBin, 0755);
            putenv("RADMIN_BIN=$mockBin");
            $okRes = $sync->evictClient('203.0.113.50');
            $this->assertTrue($okRes['ok']);
            $this->assertSame('evicted', $okRes['status']);
            $this->assertSame(0, $okRes['exitCode']);

            // 2. Already absent cache entry (exit 1 + 'ERROR: No such client') -> idempotent success
            file_put_contents($mockBin, "#!/bin/sh\necho 'ERROR: No such client'\nexit 1\n");
            chmod($mockBin, 0755);
            $absRes = $sync->evictClient('203.0.113.51');
            $this->assertTrue($absRes['ok']);
            $this->assertSame('already_absent', $absRes['status']);
            $this->assertTrue($absRes['alreadyAbsent']);

            // 3. Socket/execution failure (exit 2 + 'Failed connecting') -> propagated as failure
            file_put_contents($mockBin, "#!/bin/sh\necho 'radmin: Failed connecting to /run/freeradius.sock: No such file or directory' >&2\nexit 2\n");
            chmod($mockBin, 0755);
            $failRes = $sync->evictClient('203.0.113.52');
            $this->assertFalse($failRes['ok']);
            $this->assertSame('failed', $failRes['status']);
            $this->assertSame(2, $failRes['exitCode']);
            $this->assertStringContainsString('Failed connecting', $failRes['output']);

            // 4. Disabled configuration returns non-success 'disabled' result and never fakes ok=true
            Configure::write('Mdu.nas.disableRuntimeSync', true);
            $disRes = $sync->evictClient('203.0.113.53');
            $this->assertFalse($disRes['ok']);
            $this->assertSame('disabled', $disRes['status']);
            $this->assertTrue($disRes['disabled']);
        } finally {
            putenv('RADMIN_BIN');
            Configure::write('Mdu.nas.disableRuntimeSync', false);
            @unlink($mockBin);
            @rmdir($tmpDir);
        }
    }

    public function testNasRuntimeSyncFailuresRetriesIpUpdatesAndDeletions(): void
    {
        $fakeSync = new class implements RadiusRuntimeSyncInterface {
            public array $calls = [];
            public array $failIps = [];
            public function evictClient(string $ipAddress): array
            {
                $this->calls[] = $ipAddress;
                if (!empty($this->failIps[$ipAddress])) {
                    return [
                        'ok' => false,
                        'status' => 'failed',
                        'alreadyAbsent' => false,
                        'exitCode' => 1,
                        'output' => 'Simulated radmin socket error for ' . $ipAddress,
                    ];
                }
                return [
                    'ok' => true,
                    'status' => 'evicted',
                    'alreadyAbsent' => false,
                    'exitCode' => 0,
                    'output' => '',
                ];
            }
        };

        Configure::write('Mdu.nas.disableRuntimeSync', false);
        Configure::write('Mdu.nas.runtimeSyncInstance', $fakeSync);

        try {
            // 1. Repeated idempotent NAS registration succeeds cleanly
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Prop-Sync-Test',
                'publicIp' => '198.51.100.10',
                'sharedSecret' => 'InitSecret1',
            ]));
            $this->assertResponseCode(201);
            $nas = json_decode((string)$this->_response->getBody(), true);
            $this->assertTrue($nas['operational']);
            $this->assertTrue($nas['runtimeSynced']);
            $nasId = (int)$nas['nasId'];

            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Prop-Sync-Test',
                'publicIp' => '198.51.100.10',
                'sharedSecret' => 'InitSecret1',
            ]));
            $this->assertResponseCode(200);
            $replay = json_decode((string)$this->_response->getBody(), true);
            $this->assertTrue($replay['operational']);

            // 2. Shared-secret rotation fails runtime sync -> 503 RUNTIME_SYNC_FAILED, GET reports non-operational
            $fakeSync->failIps['198.51.100.10'] = true;
            $this->setAuthRequest($this->cloud10Token);
            $this->patch('/api/v1/mdu/nas/' . $nasId, json_encode(['sharedSecret' => 'RotatedSecret2']));
            $this->assertResponseCode(503);
            $rotFail = json_decode((string)$this->_response->getBody(), true);
            $this->assertFalse($rotFail['success']);
            $this->assertTrue($rotFail['dbPersisted']);
            $this->assertFalse($rotFail['runtimeSynced']);
            $this->assertFalse($rotFail['operational']);
            $this->assertSame(['198.51.100.10'], $rotFail['pendingSyncIps']);

            $this->setAuthRequest($this->cloud10Token);
            $this->get('/api/v1/mdu/nas/' . $nasId);
            $this->assertResponseCode(200);
            $getDegraded = json_decode((string)$this->_response->getBody(), true);
            $this->assertFalse($getDegraded['operational']);
            $this->assertSame(['198.51.100.10'], $getDegraded['pendingSyncIps']);

            // 3. Unchanged POST /nas/register recovers previously failed eviction
            $fakeSync->failIps = [];
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Prop-Sync-Test',
                'publicIp' => '198.51.100.10',
                'sharedSecret' => 'RotatedSecret2',
            ]));
            $this->assertResponseCode(200);
            $recovered = json_decode((string)$this->_response->getBody(), true);
            $this->assertTrue($recovered['runtimeSynced']);
            $this->assertTrue($recovered['operational']);
            $this->assertSame([], $recovered['pendingSyncIps']);

            // 4. Public-IP change requires eviction of BOTH old and new IPs; fail old IP, recover via /nas/sync/retry
            $fakeSync->failIps = ['198.51.100.10' => true];
            $fakeSync->calls = [];
            $this->setAuthRequest($this->cloud10Token);
            $this->patch('/api/v1/mdu/nas/' . $nasId, json_encode(['publicIp' => '198.51.100.20']));
            $this->assertResponseCode(503);
            $ipChange = json_decode((string)$this->_response->getBody(), true);
            $this->assertTrue(in_array('198.51.100.10', $fakeSync->calls, true));
            $this->assertTrue(in_array('198.51.100.20', $fakeSync->calls, true));
            $this->assertSame(['198.51.100.10'], $ipChange['pendingSyncIps']);

            $fakeSync->failIps = [];
            $fakeSync->calls = [];
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['cloudId' => $this->cloud10Id, 'nasId' => $nasId]));
            $this->assertResponseCode(200);
            $retriedIp = json_decode((string)$this->_response->getBody(), true);
            $this->assertSame(['198.51.100.10'], $fakeSync->calls);
            $this->assertTrue($retriedIp['runtimeSynced']);

            // 5. NAS deletion with failed sync preserves IP for retry, then recovers via consolidated retry endpoint
            $fakeSync->failIps = ['198.51.100.20' => true];
            $this->setAuthRequest($this->cloud10Token);
            $this->delete('/api/v1/mdu/nas/' . $nasId);
            $this->assertResponseCode(503);
            $delFail = json_decode((string)$this->_response->getBody(), true);
            $this->assertTrue($delFail['deleted']);
            $this->assertTrue($delFail['dbPersisted']);
            $this->assertFalse($delFail['runtimeSynced']);
            $this->assertSame(['198.51.100.20'], $delFail['pendingSyncIps']);

            $fakeSync->failIps = [];
            $fakeSync->calls = [];
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['cloudId' => $this->cloud10Id]));
            $this->assertResponseCode(200);
            $delRecovered = json_decode((string)$this->_response->getBody(), true);
            $this->assertSame(['198.51.100.20'], $fakeSync->calls);
            $this->assertTrue($delRecovered['runtimeSynced']);
        } finally {
            Configure::delete('Mdu.nas.runtimeSyncInstance');
            Configure::write('Mdu.nas.disableRuntimeSync', true);
        }
    }

    public function testDynamicClientDefaultKeyRemovalAndPreservation(): void
    {
        $realms = TableRegistry::getTableLocator()->get('Realms');
        $realm = $realms->newEntity(['cloud_id' => $this->cloud10Id, 'name' => 'RD04-Realm', 't_c_content' => '']);
        $realms->saveOrFail($realm);

        // 1. Registration without defaultKey or ppskDefaultKey leaves both unconfigured (never '12345678')
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-NoDefaultKey',
            'nasIdentifier' => 'ap-no-def-01',
            'cloudId' => $this->cloud10Id,
            'realmIds' => [(int)$realm->id],
            'type' => 'private_psk',
        ]));
        $this->assertResponseCode(201);

        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dcsTable = TableRegistry::getTableLocator()->get('DynamicClientSettings');
        $dc1 = $dcTable->find()->where(['nasidentifier' => 'ap-no-def-01'])->firstOrFail();
        $this->assertSame('', (string)$dc1->default_key);
        $this->assertFalse($dcsTable->exists(['dynamic_client_id' => $dc1->id, 'name' => 'ppsk_default_key']));

        // 2. Registration WITH explicit defaultKey & ppskDefaultKey persists both
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-ExplicitDefaultKey',
            'nasIdentifier' => 'ap-exp-def-02',
            'cloudId' => $this->cloud10Id,
            'realmIds' => [(int)$realm->id],
            'type' => 'private_psk',
            'defaultKey' => 'ExplicitLobbyKey#1',
            'ppskDefaultKey' => 'ExplicitPpskFallback#1',
            'ppskDefaultVlan' => '999',
        ]));
        $this->assertResponseCode(201);

        $dc2 = $dcTable->find()->where(['nasidentifier' => 'ap-exp-def-02'])->firstOrFail();
        $this->assertSame('ExplicitLobbyKey#1', (string)$dc2->default_key);
        $ppskKeyRow = $dcsTable->find()->where(['dynamic_client_id' => $dc2->id, 'name' => 'ppsk_default_key'])->firstOrFail();
        $this->assertSame('ExplicitPpskFallback#1', (string)$ppskKeyRow->value);

        // 3. Strictly idempotent retry with matching keys returns 200; omitting keys on POST returns 409;
        //    updating via PATCH omitting defaultKey / ppskDefaultKey preserves existing keys.
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-ExplicitDefaultKey',
            'nasIdentifier' => 'ap-exp-def-02',
            'cloudId' => $this->cloud10Id,
            'realmIds' => [(int)$realm->id],
            'type' => 'private_psk',
            'defaultKey' => 'ExplicitLobbyKey#1',
            'ppskDefaultKey' => 'ExplicitPpskFallback#1',
            'ppskDefaultVlan' => '999',
        ]));
        $this->assertResponseCode(200);

        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-ExplicitDefaultKey',
            'nasIdentifier' => 'ap-exp-def-02',
            'cloudId' => $this->cloud10Id,
            'realmIds' => [(int)$realm->id],
            'type' => 'private_psk',
        ]));
        $this->assertResponseCode(409);
        $this->assertSame('DYNAMIC_CLIENT_CONFLICT', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        $this->setAuthRequest($this->cloud10Token);
        $this->patch('/api/v1/mdu/dynamic-clients/' . (int)$dc2->id, json_encode([
            'name' => 'AP-ExplicitDefaultKey-Patched',
        ]));
        $this->assertResponseCode(200);

        $dc2After = $dcTable->find()->where(['nasidentifier' => 'ap-exp-def-02'])->firstOrFail();
        $this->assertSame('AP-ExplicitDefaultKey-Patched', (string)$dc2After->name);
        $this->assertSame('ExplicitLobbyKey#1', (string)$dc2After->default_key);
        $ppskKeyAfter = $dcsTable->find()->where(['dynamic_client_id' => $dc2After->id, 'name' => 'ppsk_default_key'])->firstOrFail();
        $this->assertSame('ExplicitPpskFallback#1', (string)$ppskKeyAfter->value);
    }

    public function testProxyHeaderTrustDefaultsAndTrustedProxyEnforcement(): void
    {
        // 1. Verify shipped config/Mdu.php defaults disable forwarded proto trust & require HTTPS
        $freshConfig = require CONFIG . 'Mdu.php';
        $this->assertTrue($freshConfig['Mdu']['requireHttps']);
        $this->assertFalse($freshConfig['Mdu']['trustForwardedProto']);
        $this->assertSame([], $freshConfig['Mdu']['trustedProxies']);

        $url = '/api/v1/mdu/clouds/' . $this->cloud10Id;

        // 2. Direct HTTPS succeeds with default proxy trust = false
        $this->setAuthRequest($this->adminProvToken, true);
        $this->get($url);
        $this->assertResponseCode(200);

        // 3. Direct HTTP fails when requireHttps = true
        $this->setAuthRequest($this->adminProvToken, false, '203.0.113.5');
        $this->get($url);
        $this->assertResponseCode(426);
        $this->assertSame('INSECURE_TRANSPORT', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // 4. Spoofed X-Forwarded-Proto: https + spoofed X-Forwarded-For rejected when trustForwardedProto = false
        $this->setAuthRequest($this->adminProvToken, false, '127.0.0.1', 'https', '127.0.0.1');
        $this->get($url);
        $this->assertResponseCode(426);

        // 5. trustForwardedProto = true WITHOUT trustedProxies still fails closed
        Configure::write('Mdu.trustForwardedProto', true);
        Configure::write('Mdu.trustedProxies', []);
        $this->setAuthRequest($this->adminProvToken, false, '10.20.1.5', 'https');
        $this->get($url);
        $this->assertResponseCode(426);

        // 6. Trusted proxy CIDR/IP matches REMOTE_ADDR -> accepted; untrusted REMOTE_ADDR with spoofed forwarding headers -> rejected
        Configure::write('Mdu.trustedProxies', ['10.20.0.0/16', '192.0.2.10']);

        $this->setAuthRequest($this->adminProvToken, false, '10.20.1.5', 'https');
        $this->get($url);
        $this->assertResponseCode(200);

        $this->setAuthRequest($this->adminProvToken, false, '192.0.2.10', 'https');
        $this->get($url);
        $this->assertResponseCode(200);

        // Trusted proxy sending X-Forwarded-Proto: http -> rejected
        $this->setAuthRequest($this->adminProvToken, false, '192.0.2.10', 'http');
        $this->get($url);
        $this->assertResponseCode(426);

        // Untrusted source IP spoofing X-Forwarded-For: 10.20.1.5 -> rejected
        $this->setAuthRequest($this->adminProvToken, false, '198.51.100.99', 'https', '10.20.1.5');
        $this->get($url);
        $this->assertResponseCode(426);

        // 7. Development HTTP mode (requireHttps = false) accepts direct HTTP and still enforces Bearer/scope checks
        Configure::write('Mdu.requireHttps', false);
        Configure::write('Mdu.trustForwardedProto', false);
        $this->setAuthRequest($this->adminProvToken, false, '203.0.113.5');
        $this->get($url);
        $this->assertResponseCode(200);

        $this->setAuthRequest($this->ppskWildcardToken, false, '203.0.113.5');
        $this->get($url);
        $this->assertResponseCode(403);
    }

    public function testNasRuntimeSyncGenerationFencingPreventsStaleOverwrites(): void
    {
        $syncTable = TableRegistry::getTableLocator()->get('MduNasRuntimeSyncs');
        $noOpSync = new class implements RadiusRuntimeSyncInterface {
            public array $outcomes = [];
            public function evictClient(string $ipAddress): array
            {
                if (isset($this->outcomes[$ipAddress])) {
                    return $this->outcomes[$ipAddress];
                }
                return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
            }
        };

        Configure::write('Mdu.nas.disableRuntimeSync', false);
        Configure::write('Mdu.nas.runtimeSyncInstance', $noOpSync);

        try {
            // 1. Register NAS -> creates task with sync_generation = 1, SYNCED
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Prop-Fence-1',
                'publicIp' => '198.51.100.30',
                'sharedSecret' => 'FenceSecret1',
            ]));
            $this->assertResponseCode(201);
            $nasId = (int)json_decode((string)$this->_response->getBody(), true)['nasId'];

            $task1 = $syncTable->find()->where(['ip_address' => '198.51.100.30'])->firstOrFail();
            $this->assertSame(1, (int)$task1->sync_generation);
            $this->assertSame('SYNCED', (string)$task1->status);

            // Build an independent PDO connection to verify no DB transaction/row locks are held during evictClient()
            $dbCfg = ConnectionManager::getConfig('test') ?? ConnectionManager::getConfig('default');
            $extPdo = new \PDO(
                sprintf('mysql:host=%s;dbname=%s;charset=utf8', $dbCfg['host'], $dbCfg['database']),
                $dbCfg['username'],
                $dbCfg['password'],
                [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]
            );

            // 2. Request A rotates secret (gen = 2). While evictClient() runs, Request B updates secret concurrently (gen = 3, PENDING).
            // Request A's eviction returns ok=true, but MUST NOT overwrite gen=3 PENDING back to SYNCED.
            $hookedSync = new class($extPdo, $nasId) implements RadiusRuntimeSyncInterface {
                public string $mode = 'supersede_with_pending';
                public bool $inTxDuringEvict = true;
                private \PDO $pdo;
                private int $nasId;
                public function __construct(\PDO $pdo, int $nasId)
                {
                    $this->pdo = $pdo;
                    $this->nasId = $nasId;
                }
                public function evictClient(string $ipAddress): array
                {
                    $this->inTxDuringEvict = ConnectionManager::get('default')->inTransaction();
                    if ($this->mode === 'supersede_with_pending') {
                        // Independent session modifies both nas & mdu_nas_runtime_syncs row while Request A awaits radmin
                        $this->pdo->prepare("UPDATE nas SET secret = 'FenceSecret3' WHERE id = ?")->execute([$this->nasId]);
                        $this->pdo->prepare(
                            "UPDATE mdu_nas_runtime_syncs SET operation = 'ROTATE_SECRET', status = 'PENDING', sync_generation = sync_generation + 1, last_error = NULL WHERE ip_address = ?"
                        )->execute([$ipAddress]);
                        return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
                    }
                    if ($this->mode === 'fail_after_newer_synced') {
                        $this->pdo->prepare(
                            "UPDATE mdu_nas_runtime_syncs SET status = 'SYNCED', sync_generation = sync_generation + 1, last_error = NULL, synced_at = UTC_TIMESTAMP(6) WHERE ip_address = ?"
                        )->execute([$ipAddress]);
                        return ['ok' => false, 'status' => 'failed', 'alreadyAbsent' => false, 'exitCode' => 2, 'output' => 'stale failure'];
                    }
                    if ($this->mode === 'fail_after_same_gen_retry_succeeded') {
                        $this->pdo->prepare(
                            "UPDATE mdu_nas_runtime_syncs SET status = 'SYNCED', last_error = NULL, synced_at = UTC_TIMESTAMP(6) WHERE ip_address = ?"
                        )->execute([$ipAddress]);
                        return ['ok' => false, 'status' => 'failed', 'alreadyAbsent' => false, 'exitCode' => 2, 'output' => 'late retry failure'];
                    }
                    return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
                }
            };

            Configure::write('Mdu.nas.runtimeSyncInstance', $hookedSync);
            $this->setAuthRequest($this->cloud10Token);
            $this->patch('/api/v1/mdu/nas/' . $nasId, json_encode(['sharedSecret' => 'FenceSecret2']));
            $this->assertFalse($hookedSync->inTxDuringEvict);
            $this->assertResponseCode(503);
            $resA = json_decode((string)$this->_response->getBody(), true);
            $this->assertFalse($resA['runtimeSynced']);
            $this->assertFalse($resA['operational']);
            $this->assertTrue($resA['runtimeSync']['198.51.100.30']['superseded']);
            $this->assertSame(['198.51.100.30'], $resA['pendingSyncIps']);

            $taskAfterA = $syncTable->find()->where(['ip_address' => '198.51.100.30'])->firstOrFail();
            $this->assertSame(3, (int)$taskAfterA->sync_generation);
            $this->assertSame('PENDING', (string)$taskAfterA->status);

            // 3. Stale failure on retry (gen 3 -> external gen 4 SYNCED) cannot clobber newer SYNCED or write last_error
            $hookedSync->mode = 'fail_after_newer_synced';
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['nasId' => $nasId]));
            $this->assertResponseCode(200);
            $retryBody = json_decode((string)$this->_response->getBody(), true);
            $this->assertTrue($retryBody['runtimeSync']['198.51.100.30']['superseded']);
            $taskAfterFail = $syncTable->find()->where(['ip_address' => '198.51.100.30'])->firstOrFail();
            $this->assertSame(4, (int)$taskAfterFail->sync_generation);
            $this->assertSame('SYNCED', (string)$taskAfterFail->status);
            $this->assertNull($taskAfterFail->last_error);

            // 4. Same-generation concurrent retry failure cannot revert already-SYNCED row back to FAILED
            $noOpSync->outcomes['198.51.100.30'] = ['ok' => false, 'status' => 'failed', 'alreadyAbsent' => false, 'exitCode' => 1, 'output' => 'initial fail'];
            Configure::write('Mdu.nas.runtimeSyncInstance', $noOpSync);
            $this->setAuthRequest($this->cloud10Token);
            $this->patch('/api/v1/mdu/nas/' . $nasId, json_encode(['active' => false]));
            $this->assertResponseCode(503);
            $taskFailedGen5 = $syncTable->find()->where(['ip_address' => '198.51.100.30'])->firstOrFail();
            $this->assertSame(5, (int)$taskFailedGen5->sync_generation);
            $this->assertSame('FAILED', (string)$taskFailedGen5->status);

            $hookedSync->mode = 'fail_after_same_gen_retry_succeeded';
            Configure::write('Mdu.nas.runtimeSyncInstance', $hookedSync);
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['nasId' => $nasId]));
            $taskAfterSameGenRace = $syncTable->find()->where(['ip_address' => '198.51.100.30'])->firstOrFail();
            $this->assertSame(5, (int)$taskAfterSameGenRace->sync_generation);
            $this->assertSame('SYNCED', (string)$taskAfterSameGenRace->status);
            $this->assertNull($taskAfterSameGenRace->last_error);

            // 5. Generation increments on activate, IP update, and delete; stale DELETE eviction cannot overwrite newer re-register
            Configure::write('Mdu.nas.runtimeSyncInstance', $noOpSync);
            unset($noOpSync->outcomes['198.51.100.30']);
            $this->setAuthRequest($this->cloud10Token);
            $this->patch('/api/v1/mdu/nas/' . $nasId, json_encode(['active' => true]));
            $this->assertResponseCode(200);
            $this->assertSame(6, (int)$syncTable->find()->where(['ip_address' => '198.51.100.30'])->firstOrFail()->sync_generation);

            $this->setAuthRequest($this->cloud10Token);
            $this->patch('/api/v1/mdu/nas/' . $nasId, json_encode(['publicIp' => '198.51.100.31']));
            $this->assertResponseCode(200);
            $this->assertSame(7, (int)$syncTable->find()->where(['ip_address' => '198.51.100.30'])->firstOrFail()->sync_generation);
            $this->assertSame(1, (int)$syncTable->find()->where(['ip_address' => '198.51.100.31'])->firstOrFail()->sync_generation);

            $hookedSync->mode = 'supersede_with_pending';
            Configure::write('Mdu.nas.runtimeSyncInstance', $hookedSync);
            $this->setAuthRequest($this->cloud10Token);
            $this->delete('/api/v1/mdu/nas/' . $nasId);
            $this->assertResponseCode(503);
            $delBody = json_decode((string)$this->_response->getBody(), true);
            $this->assertFalse($delBody['runtimeSynced']);
            $this->assertTrue($delBody['runtimeSync']['198.51.100.31']['superseded']);
            $taskAfterDel = $syncTable->find()->where(['ip_address' => '198.51.100.31'])->firstOrFail();
            $this->assertSame(3, (int)$taskAfterDel->sync_generation);
            $this->assertSame('PENDING', (string)$taskAfterDel->status);
        } finally {
            Configure::delete('Mdu.nas.runtimeSyncInstance');
            Configure::write('Mdu.nas.disableRuntimeSync', true);
        }
    }

    public function testNasRuntimeSyncRetryEndpointConsolidationAndFilterValidation(): void
    {
        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $cloud20 = $clouds->newEntity([
            'name' => 'Retry Test Cloud 20',
            'external_entity_id' => 'retry-entity-20',
            'description' => 'Secondary Cloud',
        ]);
        $clouds->saveOrFail($cloud20);
        $cloud20Id = (int)$cloud20->id;

        $fakeSync = new class implements RadiusRuntimeSyncInterface {
            public array $calls = [];
            public array $failIps = [];
            public function evictClient(string $ipAddress): array
            {
                $this->calls[] = $ipAddress;
                if (!empty($this->failIps[$ipAddress])) {
                    return ['ok' => false, 'status' => 'failed', 'alreadyAbsent' => false, 'exitCode' => 1, 'output' => 'fail ' . $ipAddress];
                }
                return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
            }
        };

        Configure::write('Mdu.nas.disableRuntimeSync', false);
        Configure::write('Mdu.nas.runtimeSyncInstance', $fakeSync);

        try {
            // Seed failing sync tasks in Cloud 10 and Cloud 20
            $fakeSync->failIps = [
                '198.51.100.41' => true,
                '198.51.100.42' => true,
                '198.51.100.43' => true,
            ];

            $this->setAuthRequest($this->adminProvToken);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Retry-10-A',
                'publicIp' => '198.51.100.41',
                'sharedSecret' => 'Secret41',
            ]));
            $this->assertResponseCode(503);
            $nas10AId = (int)json_decode((string)$this->_response->getBody(), true)['nasId'];

            $this->setAuthRequest($this->adminProvToken);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Retry-10-B',
                'publicIp' => '198.51.100.42',
                'sharedSecret' => 'Secret42',
            ]));
            $this->assertResponseCode(503);
            $nas10BId = (int)json_decode((string)$this->_response->getBody(), true)['nasId'];

            $this->setAuthRequest($this->adminProvToken);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $cloud20Id,
                'name' => 'Retry-20-A',
                'publicIp' => '198.51.100.43',
                'sharedSecret' => 'Secret43',
            ]));
            $this->assertResponseCode(503);
            $nas20Id = (int)json_decode((string)$this->_response->getBody(), true)['nasId'];

            // 1. Removed redundant routes return 404
            $this->setAuthRequest($this->adminProvToken);
            $this->post('/api/v1/mdu/clouds/' . $this->cloud10Id . '/nas/sync/retry', json_encode([]));
            $this->assertResponseCode(404);

            $this->setAuthRequest($this->adminProvToken);
            $this->post('/api/v1/mdu/nas/' . $nas10AId . '/sync', json_encode([]));
            $this->assertResponseCode(404);

            // 2. Invalid filter payloads return 422
            foreach ([
                ['cloudId' => 0],
                ['cloudId' => -3],
                ['nasId' => 'not-an-int'],
                ['ipAddress' => 'invalid-ip'],
                ['ipAddress' => '   '],
                ['cloudId' => $cloud20Id, 'nasId' => $nas10AId],
                ['nasId' => $nas10AId, 'ipAddress' => '198.51.100.42'],
                ['cloudId' => $cloud20Id, 'ipAddress' => '198.51.100.41'],
            ] as $badPayload) {
                $this->setAuthRequest($this->adminProvToken);
                $this->post('/api/v1/mdu/nas/sync/retry', json_encode($badPayload));
                $this->assertResponseCode(422);
            }

            // 3. Cross-cloud scope checks block Cloud-10 token targeting Cloud-20 by cloudId, nasId, or ipAddress
            foreach ([
                ['cloudId' => $cloud20Id],
                ['nasId' => $nas20Id],
                ['ipAddress' => '198.51.100.43'],
            ] as $crossCloudFilter) {
                $this->setAuthRequest($this->cloud10Token);
                $this->post('/api/v1/mdu/nas/sync/retry', json_encode($crossCloudFilter));
                $this->assertResponseCode(403);
            }

            // 4. Retry by ipAddress recovers only that IP
            $fakeSync->failIps = [];
            $fakeSync->calls = [];
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['ipAddress' => '198.51.100.41']));
            $this->assertResponseCode(200);
            $this->assertSame(['198.51.100.41'], $fakeSync->calls);

            // 5. Empty payload with Cloud-10 token recovers ONLY remaining Cloud-10 task, NOT Cloud-20
            $fakeSync->calls = [];
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/sync/retry', json_encode([]));
            $this->assertResponseCode(200);
            $this->assertSame(['198.51.100.42'], $fakeSync->calls);

            // 6. Retry by nasId after deletion recovers Cloud-20 deleted NAS task
            $fakeSync->failIps = ['198.51.100.43' => true];
            $this->setAuthRequest($this->adminProvToken);
            $this->delete('/api/v1/mdu/nas/' . $nas20Id);
            $this->assertResponseCode(503);

            $fakeSync->failIps = [];
            $fakeSync->calls = [];
            $this->setAuthRequest($this->adminProvToken);
            $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['nasId' => $nas20Id]));
            $this->assertResponseCode(200);
            $this->assertSame(['198.51.100.43'], $fakeSync->calls);
        } finally {
            Configure::delete('Mdu.nas.runtimeSyncInstance');
            Configure::write('Mdu.nas.disableRuntimeSync', false);
        }
    }

    public function testDisabledRuntimeSynchronizationNeverReportsOperationalSuccess(): void
    {
        $syncTable = TableRegistry::getTableLocator()->get('MduNasRuntimeSyncs');

        Configure::delete('Mdu.nas.runtimeSyncInstance');
        Configure::write('Mdu.nas.disableRuntimeSync', true);

        // 1. Register NAS while disableRuntimeSync=true -> DB persisted, but 503 + runtimeSynced=false + operational=false
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/nas/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'Prop-Disabled-Sync',
            'publicIp' => '198.51.100.60',
            'sharedSecret' => 'DisSecret1',
        ]));
        $this->assertResponseCode(503);
        $reg = json_decode((string)$this->_response->getBody(), true);
        $this->assertFalse($reg['success']);
        $this->assertSame('RUNTIME_SYNC_DISABLED', $reg['errorCode']);
        $this->assertTrue($reg['dbPersisted']);
        $this->assertFalse($reg['runtimeSynced']);
        $this->assertFalse($reg['operational']);
        $this->assertTrue($reg['runtimeSyncDisabled']);
        $this->assertSame('DEGRADED_SYNC_PENDING', $reg['operationalStatus']);
        $this->assertSame(['198.51.100.60'], $reg['pendingSyncIps']);
        $nasId = (int)$reg['nasId'];

        $task = $syncTable->find()->where(['ip_address' => '198.51.100.60'])->firstOrFail();
        $this->assertSame('PENDING', (string)$task->status);
        $this->assertNull($task->synced_at);

        // 2. GET view & Cloud list report operational=false while pending
        $this->setAuthRequest($this->cloud10Token);
        $this->get('/api/v1/mdu/nas/' . $nasId);
        $this->assertResponseCode(200);
        $view = json_decode((string)$this->_response->getBody(), true);
        $this->assertFalse($view['runtimeSynced']);
        $this->assertFalse($view['operational']);

        // 3. PATCH & retry while disabled keep task PENDING and non-operational
        $this->setAuthRequest($this->cloud10Token);
        $this->patch('/api/v1/mdu/nas/' . $nasId, json_encode(['sharedSecret' => 'DisSecret2']));
        $this->assertResponseCode(503);
        $upd = json_decode((string)$this->_response->getBody(), true);
        $this->assertFalse($upd['runtimeSynced']);
        $this->assertFalse($upd['operational']);

        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['nasId' => $nasId]));
        $this->assertResponseCode(503);
        $retryDisabled = json_decode((string)$this->_response->getBody(), true);
        $this->assertFalse($retryDisabled['runtimeSynced']);
        $this->assertFalse($retryDisabled['operational']);
        $this->assertTrue($retryDisabled['runtimeSyncDisabled']);
        $this->assertSame('PENDING', (string)$syncTable->find()->where(['ip_address' => '198.51.100.60'])->firstOrFail()->status);

        // 4. Even an implementation claiming ok=true with status='disabled' cannot mark SYNCED
        Configure::write('Mdu.nas.disableRuntimeSync', false);
        Configure::write('Mdu.nas.runtimeSyncInstance', new class implements RadiusRuntimeSyncInterface {
            public function evictClient(string $ipAddress): array
            {
                return ['ok' => true, 'status' => 'disabled', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => 'disabled'];
            }
        });
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['nasId' => $nasId]));
        $this->assertResponseCode(503);
        $this->assertSame('PENDING', (string)$syncTable->find()->where(['ip_address' => '198.51.100.60'])->firstOrFail()->status);

        // 5. Once enabled and runtime confirms already_absent/evicted, retry transitions PENDING -> SYNCED & operational=true
        Configure::write('Mdu.nas.runtimeSyncInstance', new class implements RadiusRuntimeSyncInterface {
            public function evictClient(string $ipAddress): array
            {
                return ['ok' => true, 'status' => 'already_absent', 'alreadyAbsent' => true, 'exitCode' => 1, 'output' => 'ERROR: No such client'];
            }
        });
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['nasId' => $nasId]));
        $this->assertResponseCode(200);
        $retryOk = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($retryOk['runtimeSynced']);
        $this->assertTrue($retryOk['operational']);
        $this->assertSame('OPERATIONAL', $retryOk['operationalStatus']);
        $this->assertSame('SYNCED', (string)$syncTable->find()->where(['ip_address' => '198.51.100.60'])->firstOrFail()->status);

        // 6. DELETE while disabled also reports 503 runtimeSynced=false, operational=false
        Configure::delete('Mdu.nas.runtimeSyncInstance');
        Configure::write('Mdu.nas.disableRuntimeSync', true);
        $this->setAuthRequest($this->cloud10Token);
        $this->delete('/api/v1/mdu/nas/' . $nasId);
        $this->assertResponseCode(503);
        $delDisabled = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($delDisabled['deleted']);
        $this->assertTrue($delDisabled['dbPersisted']);
        $this->assertFalse($delDisabled['runtimeSynced']);
        $this->assertFalse($delDisabled['operational']);
        $this->assertTrue($delDisabled['runtimeSyncDisabled']);
    }

    public function testConcurrentNasMutationsSerializeSafelyWithRowLocks(): void
    {
        $tmpDir = sys_get_temp_dir() . '/mdu_nas_conc_' . uniqid('', true);
        mkdir($tmpDir, 0777, true);
        $workerScript = $tmpDir . '/worker.php';
        $evictLog = $tmpDir . '/evicts.log';

        $workerBootstrap = file_exists(ROOT . '/tests/bootstrap_mdu.php')
            ? "require " . var_export(ROOT . '/tests/bootstrap_mdu.php', true) . ";\n"
            : "require " . var_export(ROOT . '/vendor/autoload.php', true) . ";\nrequire " . var_export(ROOT . '/config/bootstrap.php', true) . ";\n";
        file_put_contents($workerScript, "<?php\ndeclare(strict_types=1);\n" . $workerBootstrap . <<<'PHP'
use App\Service\Mdu\MduNasService;
use App\Service\Mdu\RadiusRuntimeSyncInterface;
use Cake\Core\Configure;
use Cake\Datasource\ConnectionManager;

$action = $argv[1];
$argId = (int)$argv[2];
$payload = json_decode($argv[3], true);
$client = json_decode($argv[4], true);
$logFile = $argv[5];

$sync = new class($logFile) implements RadiusRuntimeSyncInterface {
    private string $logFile;
    public function __construct(string $logFile)
    {
        $this->logFile = $logFile;
    }
    public function evictClient(string $ipAddress): array
    {
        $inTx = ConnectionManager::get('default')->inTransaction();
        file_put_contents(
            $this->logFile,
            json_encode(['ip' => $ipAddress, 'inTx' => $inTx, 'ts' => microtime(true)]) . "\n",
            FILE_APPEND | LOCK_EX
        );
        return [
            'ok' => true,
            'status' => 'evicted',
            'alreadyAbsent' => false,
            'disabled' => false,
            'exitCode' => 0,
            'output' => '',
        ];
    }
};

Configure::write('Mdu.nas.disableRuntimeSync', false);
$svc = new MduNasService(null, $sync);
if ($action === 'register') {
    $res = $svc->registerNas($payload, $client);
} elseif ($action === 'update') {
    $res = $svc->updateNas($argId, $payload, $client);
} elseif ($action === 'delete') {
    $res = $svc->deleteNas($argId, $client);
} else {
    throw new \InvalidArgumentException('Unknown action: ' . $action);
}
echo json_encode($res);
PHP
        );

        $syncTable = TableRegistry::getTableLocator()->get('MduNasRuntimeSyncs');
        $nasTable = TableRegistry::getTableLocator()->get('Nas');
        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $cloud20 = $clouds->newEntity([
            'name' => 'Concurrency Cloud 20',
            'external_entity_id' => 'conc-entity-20',
            'description' => 'Concurrency Cloud 20',
        ]);
        $clouds->saveOrFail($cloud20);
        $cloud20Id = (int)$cloud20->id;

        $dbCfg = ConnectionManager::getConfig('test') ?? ConnectionManager::getConfig('default');
        $newPdo = static function () use ($dbCfg): \PDO {
            return new \PDO(
                sprintf('mysql:host=%s;dbname=%s;charset=utf8', $dbCfg['host'], $dbCfg['database']),
                $dbCfg['username'],
                $dbCfg['password'],
                [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]
            );
        };

        $spawnWorker = static function (string $action, int $id, array $payload, array $client) use ($workerScript, $evictLog) {
            $cmd = [
                'php',
                $workerScript,
                $action,
                (string)$id,
                json_encode($payload),
                json_encode($client),
                $evictLog,
            ];
            $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            fclose($pipes[0]);
            return ['proc' => $proc, 'stdout' => $pipes[1], 'stderr' => $pipes[2]];
        };

        $collectWorker = function (array $handle): array {
            $out = stream_get_contents($handle['stdout']);
            $err = stream_get_contents($handle['stderr']);
            fclose($handle['stdout']);
            fclose($handle['stderr']);
            $code = proc_close($handle['proc']);
            $this->assertSame(0, $code, 'Worker failed: ' . $err . ' / ' . $out);
            $decoded = json_decode((string)$out, true);
            $this->assertIsArray($decoded, 'Invalid worker JSON: ' . $out);
            return $decoded;
        };

        $adminClient = ['id' => 'prov-admin', 'scopes' => ['*'], 'cloudId' => null, 'realmId' => null];
        $cloud10Client = ['id' => 'cloud10-client', 'scopes' => ['*'], 'cloudId' => $this->cloud10Id, 'realmId' => null];
        $cloud20Client = ['id' => 'cloud20-client', 'scopes' => ['*'], 'cloudId' => $cloud20Id, 'realmId' => null];

        try {
            // 1. Concurrent initial registrations (same Cloud) produce exactly 1 NAS row and zero deadlocks
            $w1 = $spawnWorker('register', 0, [
                'cloudId' => $this->cloud10Id,
                'name' => 'Conc-Init-Same',
                'publicIp' => '198.51.100.120',
                'sharedSecret' => 'InitConc1',
            ], $cloud10Client);
            $w2 = $spawnWorker('register', 0, [
                'cloudId' => $this->cloud10Id,
                'name' => 'Conc-Init-Same',
                'publicIp' => '198.51.100.120',
                'sharedSecret' => 'InitConc1',
            ], $cloud10Client);
            $r1 = $collectWorker($w1);
            $r2 = $collectWorker($w2);
            $statuses = [$r1['status'], $r2['status']];
            sort($statuses);
            $this->assertSame([200, 201], $statuses);
            $this->assertTrue($r1['body']['operational']);
            $this->assertTrue($r2['body']['operational']);
            $this->assertSame(1, $nasTable->find()->where(['nasname' => '198.51.100.120'])->count());

            // Concurrent initial registrations (different Clouds) -> 1 created (201), 1 conflict (409)
            $c1 = $spawnWorker('register', 0, [
                'cloudId' => $this->cloud10Id,
                'name' => 'Conc-Init-C10',
                'publicIp' => '198.51.100.121',
                'sharedSecret' => 'DiffCloud1',
            ], $adminClient);
            $c2 = $spawnWorker('register', 0, [
                'cloudId' => $cloud20Id,
                'name' => 'Conc-Init-C20',
                'publicIp' => '198.51.100.121',
                'sharedSecret' => 'DiffCloud2',
            ], $adminClient);
            $cr1 = $collectWorker($c1);
            $cr2 = $collectWorker($c2);
            $cStatuses = [$cr1['status'], $cr2['status']];
            sort($cStatuses);
            $this->assertSame([201, 409], $cStatuses);
            $this->assertSame(1, $nasTable->find()->where(['nasname' => '198.51.100.121'])->count());

            // 2. Concurrent public-IP updates: IP-A -> IP-B and IP-A -> IP-C must evict IP-A, IP-B, AND IP-C
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Conc-IP-ABC',
                'publicIp' => '198.51.100.101',
                'sharedSecret' => 'AbcSecret1',
            ]));
            $this->assertResponseCode(201);
            $nasAbcId = (int)json_decode((string)$this->_response->getBody(), true)['nasId'];

            @unlink($evictLog);
            $pdo = $newPdo();
            $pdo->beginTransaction();
            $pdo->prepare('SELECT id, nasname FROM nas WHERE id = ? FOR UPDATE')->execute([$nasAbcId]);

            // Launch worker requesting update to IP-C while DB still holds IP-A under exclusive lock
            $wIpC = $spawnWorker('update', $nasAbcId, ['publicIp' => '198.51.100.103'], $cloud10Client);
            usleep(180000);

            // Commit IP-A -> IP-B with pending sync tasks for IP-A and IP-B
            $pdo->prepare("UPDATE nas SET nasname = '198.51.100.102' WHERE id = ?")->execute([$nasAbcId]);
            $pdo->prepare(
                "INSERT INTO mdu_nas_runtime_syncs (nas_id, cloud_id, ip_address, operation, status, sync_generation, attempts, created, modified)
                 VALUES (?, ?, '198.51.100.101', 'UPDATE_IP_OLD', 'PENDING', 1, 0, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
                 ON DUPLICATE KEY UPDATE nas_id=VALUES(nas_id), operation='UPDATE_IP_OLD', status='PENDING', sync_generation=sync_generation+1"
            )->execute([$nasAbcId, $this->cloud10Id]);
            $pdo->prepare(
                "INSERT INTO mdu_nas_runtime_syncs (nas_id, cloud_id, ip_address, operation, status, sync_generation, attempts, created, modified)
                 VALUES (?, ?, '198.51.100.102', 'UPDATE_IP_NEW', 'PENDING', 1, 0, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
                 ON DUPLICATE KEY UPDATE nas_id=VALUES(nas_id), operation='UPDATE_IP_NEW', status='PENDING', sync_generation=sync_generation+1"
            )->execute([$nasAbcId, $this->cloud10Id]);
            $pdo->commit();

            $resIpC = $collectWorker($wIpC);
            $this->assertSame(200, $resIpC['status']);
            $this->assertTrue($resIpC['body']['operational']);
            $this->assertSame('198.51.100.103', $resIpC['body']['publicIp']);

            $evictLines = array_map(
                static fn(string $line): array => json_decode($line, true),
                file($evictLog, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []
            );
            $evictedIps = array_column($evictLines, 'ip');
            $this->assertContains('198.51.100.101', $evictedIps);
            $this->assertContains('198.51.100.102', $evictedIps);
            $this->assertContains('198.51.100.103', $evictedIps);
            foreach ($evictLines as $entry) {
                $this->assertFalse($entry['inTx'], 'External cache eviction ran inside DB transaction');
            }
            $this->assertSame('SYNCED', (string)$syncTable->find()->where(['ip_address' => '198.51.100.101'])->firstOrFail()->status);
            $this->assertSame('SYNCED', (string)$syncTable->find()->where(['ip_address' => '198.51.100.102'])->firstOrFail()->status);
            $this->assertSame('SYNCED', (string)$syncTable->find()->where(['ip_address' => '198.51.100.103'])->firstOrFail()->status);

            // 3. Concurrent public-IP update (IP-D -> IP-E) and shared-secret rotation must target IP-E (locked latest IP)
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Conc-Secret-IP',
                'publicIp' => '198.51.100.104',
                'sharedSecret' => 'SecOrig1',
            ]));
            $this->assertResponseCode(201);
            $nasSecId = (int)json_decode((string)$this->_response->getBody(), true)['nasId'];

            @unlink($evictLog);
            $pdo->beginTransaction();
            $pdo->prepare('SELECT id FROM nas WHERE id = ? FOR UPDATE')->execute([$nasSecId]);
            $wSecret = $spawnWorker('update', $nasSecId, ['sharedSecret' => 'SecRotated99'], $cloud10Client);
            usleep(180000);

            $pdo->prepare("UPDATE nas SET nasname = '198.51.100.105' WHERE id = ?")->execute([$nasSecId]);
            $pdo->prepare(
                "INSERT INTO mdu_nas_runtime_syncs (nas_id, cloud_id, ip_address, operation, status, sync_generation, attempts, created, modified)
                 VALUES (?, ?, '198.51.100.104', 'UPDATE_IP_OLD', 'PENDING', 1, 0, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
                 ON DUPLICATE KEY UPDATE nas_id=VALUES(nas_id), operation='UPDATE_IP_OLD', status='PENDING', sync_generation=sync_generation+1"
            )->execute([$nasSecId, $this->cloud10Id]);
            $pdo->commit();

            $resSecret = $collectWorker($wSecret);
            $this->assertSame(200, $resSecret['status']);
            $this->assertSame('198.51.100.105', $resSecret['body']['publicIp']);
            $evictedSecretIps = array_column(
                array_map(static fn(string $l): array => json_decode($l, true), file($evictLog, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []),
                'ip'
            );
            $this->assertContains('198.51.100.104', $evictedSecretIps);
            $this->assertContains('198.51.100.105', $evictedSecretIps);
            $this->assertSame('ROTATE_SECRET', (string)$syncTable->find()->where(['ip_address' => '198.51.100.105'])->firstOrFail()->operation);
            $this->assertSame('SYNCED', (string)$syncTable->find()->where(['ip_address' => '198.51.100.105'])->firstOrFail()->status);

            // 4. Concurrent public-IP update (IP-F -> IP-G) and NAS deletion must evict locked latest IP-G
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Conc-Delete-IP',
                'publicIp' => '198.51.100.106',
                'sharedSecret' => 'DelOrig1',
            ]));
            $this->assertResponseCode(201);
            $nasDelId = (int)json_decode((string)$this->_response->getBody(), true)['nasId'];

            @unlink($evictLog);
            $pdo->beginTransaction();
            $pdo->prepare('SELECT id FROM nas WHERE id = ? FOR UPDATE')->execute([$nasDelId]);
            $wDelete = $spawnWorker('delete', $nasDelId, [], $cloud10Client);
            usleep(180000);

            $pdo->prepare("UPDATE nas SET nasname = '198.51.100.107' WHERE id = ?")->execute([$nasDelId]);
            $pdo->prepare(
                "INSERT INTO mdu_nas_runtime_syncs (nas_id, cloud_id, ip_address, operation, status, sync_generation, attempts, created, modified)
                 VALUES (?, ?, '198.51.100.106', 'UPDATE_IP_OLD', 'PENDING', 1, 0, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
                 ON DUPLICATE KEY UPDATE nas_id=VALUES(nas_id), operation='UPDATE_IP_OLD', status='PENDING', sync_generation=sync_generation+1"
            )->execute([$nasDelId, $this->cloud10Id]);
            $pdo->commit();

            $resDelete = $collectWorker($wDelete);
            $this->assertSame(200, $resDelete['status']);
            $this->assertTrue($resDelete['body']['deleted']);
            $this->assertSame('198.51.100.107', $resDelete['body']['publicIp']);
            $evictedDelIps = array_column(
                array_map(static fn(string $l): array => json_decode($l, true), file($evictLog, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []),
                'ip'
            );
            $this->assertContains('198.51.100.106', $evictedDelIps);
            $this->assertContains('198.51.100.107', $evictedDelIps);
            $this->assertSame('DELETE', (string)$syncTable->find()->where(['ip_address' => '198.51.100.107'])->firstOrFail()->operation);

            // 5. Concurrent deactivation and re-registration serialize on locked active flag & queue ACTIVATE eviction
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Conc-Reg-Deact',
                'publicIp' => '198.51.100.108',
                'sharedSecret' => 'RegDeact1',
            ]));
            $this->assertResponseCode(201);
            $nasActId = (int)json_decode((string)$this->_response->getBody(), true)['nasId'];

            @unlink($evictLog);
            $pdo->beginTransaction();
            $pdo->prepare('SELECT id FROM nas WHERE id = ? FOR UPDATE')->execute([$nasActId]);
            $wRereg = $spawnWorker('register', 0, [
                'cloudId' => $this->cloud10Id,
                'name' => 'Conc-Reg-Deact',
                'publicIp' => '198.51.100.108',
                'sharedSecret' => 'RegDeact1',
            ], $cloud10Client);
            usleep(180000);

            $pdo->prepare('UPDATE nas SET active = 0 WHERE id = ?')->execute([$nasActId]);
            $pdo->commit();

            $resRereg = $collectWorker($wRereg);
            $this->assertSame(200, $resRereg['status']);
            $this->assertTrue($resRereg['body']['active']);
            $this->assertTrue($resRereg['body']['operational']);
            $this->assertSame('ACTIVATE', (string)$syncTable->find()->where(['ip_address' => '198.51.100.108'])->firstOrFail()->operation);

            // 6. Superseded mutation NEVER reports operational=true even if newer concurrent update already reached SYNCED
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'Conc-Supersede',
                'publicIp' => '198.51.100.109',
                'sharedSecret' => 'SupSec1',
            ]));
            $this->assertResponseCode(201);
            $nasSupId = (int)json_decode((string)$this->_response->getBody(), true)['nasId'];

            $supersedeHook = new class($pdo, $nasSupId, $this->cloud10Id) implements RadiusRuntimeSyncInterface {
                public bool $inTxDuringEvict = true;
                private bool $triggered = false;
                private \PDO $pdo;
                private int $nasId;
                private int $cloudId;
                public function __construct(\PDO $pdo, int $nasId, int $cloudId)
                {
                    $this->pdo = $pdo;
                    $this->nasId = $nasId;
                    $this->cloudId = $cloudId;
                }
                public function evictClient(string $ipAddress): array
                {
                    $this->inTxDuringEvict = ConnectionManager::get('default')->inTransaction();
                    if (!$this->triggered) {
                        $this->triggered = true;
                        // Simulate Request B winning afterwards AND completing its own eviction (SYNCED!) before Request A finishes
                        $this->pdo->prepare("UPDATE nas SET nasname = '198.51.100.111' WHERE id = ?")->execute([$this->nasId]);
                        $this->pdo->prepare(
                            "UPDATE mdu_nas_runtime_syncs SET operation = 'UPDATE_IP_OLD', status = 'SYNCED', sync_generation = sync_generation + 1, synced_at = UTC_TIMESTAMP(6) WHERE ip_address = '198.51.100.110'"
                        )->execute();
                        $this->pdo->prepare(
                            "INSERT INTO mdu_nas_runtime_syncs (nas_id, cloud_id, ip_address, operation, status, sync_generation, attempts, synced_at, created, modified)
                             VALUES (?, ?, '198.51.100.111', 'UPDATE_IP_NEW', 'SYNCED', 1, 1, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
                             ON DUPLICATE KEY UPDATE status='SYNCED', sync_generation=sync_generation+1, synced_at=UTC_TIMESTAMP(6)"
                        )->execute([$this->nasId, $this->cloudId]);
                    }
                    return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
                }
            };

            Configure::write('Mdu.nas.runtimeSyncInstance', $supersedeHook);
            $this->setAuthRequest($this->cloud10Token);
            $this->patch('/api/v1/mdu/nas/' . $nasSupId, json_encode(['publicIp' => '198.51.100.110']));
            $this->assertResponseCode(503);
            $this->assertFalse($supersedeHook->inTxDuringEvict);
            $supBody = json_decode((string)$this->_response->getBody(), true);
            $this->assertFalse($supBody['success']);
            $this->assertFalse($supBody['runtimeSynced']);
            $this->assertFalse($supBody['operational']);
            $this->assertTrue($supBody['superseded']);
            $this->assertSame('CONFIGURATION_SUPERSEDED', $supBody['errorCode']);
        } finally {
            Configure::delete('Mdu.nas.runtimeSyncInstance');
            Configure::write('Mdu.nas.disableRuntimeSync', false);
            @unlink($workerScript);
            @unlink($evictLog);
            @rmdir($tmpDir);
        }
    }

    public function testNasRuntimeSyncPreEvictionGenerationCheck(): void
    {
        $syncTable = TableRegistry::getTableLocator()->get('MduNasRuntimeSyncs');
        $dbCfg = ConnectionManager::getConfig('test') ?? ConnectionManager::getConfig('default');
        $extPdo = new \PDO(
            sprintf('mysql:host=%s;dbname=%s;charset=utf8', $dbCfg['host'], $dbCfg['database']),
            $dbCfg['username'],
            $dbCfg['password'],
            [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]
        );

        $countingSync = new class implements RadiusRuntimeSyncInterface {
            public array $calls = [];
            public bool $failNext = false;
            public function evictClient(string $ipAddress): array
            {
                $this->calls[] = $ipAddress;
                if ($this->failNext) {
                    return ['ok' => false, 'status' => 'failed', 'alreadyAbsent' => false, 'exitCode' => 2, 'output' => 'simulated error'];
                }
                return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
            }
        };

        Configure::write('Mdu.nas.disableRuntimeSync', false);
        Configure::write('Mdu.nas.runtimeSyncInstance', $countingSync);

        try {
            // Seed failing task so retrySync picks up taskRef (id, gen=1)
            $countingSync->failNext = true;
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'PreCheck-NAS',
                'publicIp' => '198.51.100.130',
                'sharedSecret' => 'PreCheck1',
            ]));
            $this->assertResponseCode(503);
            $nasId = (int)json_decode((string)$this->_response->getBody(), true)['nasId'];
            $countingSync->failNext = false;

            // Create a multi-task retry scenario by adding a second failing IP
            $countingSync->failNext = true;
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/register', json_encode([
                'cloudId' => $this->cloud10Id,
                'name' => 'PreCheck-NAS-2',
                'publicIp' => '198.51.100.131',
                'sharedSecret' => 'PreCheck2',
            ]));
            $this->assertResponseCode(503);
            $countingSync->failNext = false;

            // Hook triggered while evicting 198.51.100.130 modifies 198.51.100.131 BEFORE executeSyncTasks reaches it:
            // First mutate 198.51.100.131's sync_generation -> 2 PENDING (superseded before eviction -> MUST skip eviction!)
            $hookSupersededBefore = new class($extPdo) implements RadiusRuntimeSyncInterface {
                public array $calls = [];
                private \PDO $pdo;
                public function __construct(\PDO $pdo)
                {
                    $this->pdo = $pdo;
                }
                public function evictClient(string $ipAddress): array
                {
                    $this->calls[] = $ipAddress;
                    if ($ipAddress === '198.51.100.130') {
                        $this->pdo->prepare(
                            "UPDATE mdu_nas_runtime_syncs SET status = 'PENDING', sync_generation = sync_generation + 1 WHERE ip_address = '198.51.100.131'"
                        )->execute();
                    }
                    return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
                }
            };
            Configure::write('Mdu.nas.runtimeSyncInstance', $hookSupersededBefore);
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['cloudId' => $this->cloud10Id]));
            $this->assertResponseCode(503);
            $retryBody1 = json_decode((string)$this->_response->getBody(), true);
            $this->assertSame(['198.51.100.130'], $hookSupersededBefore->calls);
            $this->assertTrue($retryBody1['runtimeSync']['198.51.100.131']['superseded']);
            $this->assertTrue($retryBody1['runtimeSync']['198.51.100.131']['skipped']);
            $this->assertSame('PENDING', (string)$syncTable->find()->where(['ip_address' => '198.51.100.131'])->firstOrFail()->status);
            $this->assertSame(1, (int)$syncTable->find()->where(['ip_address' => '198.51.100.131'])->firstOrFail()->attempts);

            // Second: re-fail .130 and .131, then while evicting .130 have concurrent worker mark .131 SYNCED at same generation
            // -> executeSyncTasks MUST skip redundant eviction on .131!
            $extPdo->exec("UPDATE mdu_nas_runtime_syncs SET status = 'FAILED' WHERE ip_address IN ('198.51.100.130', '198.51.100.131')");
            $hookAlreadySynced = new class($extPdo) implements RadiusRuntimeSyncInterface {
                public array $calls = [];
                private \PDO $pdo;
                public function __construct(\PDO $pdo)
                {
                    $this->pdo = $pdo;
                }
                public function evictClient(string $ipAddress): array
                {
                    $this->calls[] = $ipAddress;
                    if ($ipAddress === '198.51.100.130') {
                        $this->pdo->prepare(
                            "UPDATE mdu_nas_runtime_syncs SET status = 'SYNCED', last_error = NULL, synced_at = UTC_TIMESTAMP(6) WHERE ip_address = '198.51.100.131'"
                        )->execute();
                    }
                    return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
                }
            };
            Configure::write('Mdu.nas.runtimeSyncInstance', $hookAlreadySynced);
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['cloudId' => $this->cloud10Id]));
            $this->assertResponseCode(200);
            $retryBody2 = json_decode((string)$this->_response->getBody(), true);
            $this->assertSame(['198.51.100.130'], $hookAlreadySynced->calls);
            $this->assertTrue($retryBody2['runtimeSync']['198.51.100.131']['alreadySynced']);
            $this->assertTrue($retryBody2['runtimeSync']['198.51.100.131']['skipped']);
            $this->assertSame('already_synced', $retryBody2['runtimeSync']['198.51.100.131']['status']);

            // Third: normal pending generation invokes evictClient(), and generation bumped during eviction still fenced
            $countingSync->calls = [];
            Configure::write('Mdu.nas.runtimeSyncInstance', $countingSync);
            $this->setAuthRequest($this->cloud10Token);
            $this->patch('/api/v1/mdu/nas/' . $nasId, json_encode(['sharedSecret' => 'PreCheck1New']));
            $this->assertResponseCode(200);
            $this->assertSame(['198.51.100.130'], $countingSync->calls);
        } finally {
            Configure::delete('Mdu.nas.runtimeSyncInstance');
            Configure::write('Mdu.nas.disableRuntimeSync', false);
        }
    }

    public function testDynamicClientStrictIdempotencyAndConcurrentRegistration(): void
    {
        $realms = TableRegistry::getTableLocator()->get('Realms');
        $realmA = $realms->newEntity(['cloud_id' => $this->cloud10Id, 'name' => 'RD0905-Realm-A', 't_c_content' => '']);
        $realmB = $realms->newEntity(['cloud_id' => $this->cloud10Id, 'name' => 'RD0905-Realm-B', 't_c_content' => '']);
        $realms->saveOrFail($realmA);
        $realms->saveOrFail($realmB);
        $realmAId = (int)$realmA->id;
        $realmBId = (int)$realmB->id;

        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $cloud20 = $clouds->newEntity(['name' => 'RD0905-Cloud-20', 'external_entity_id' => 'rd0905-c20', 'description' => 'C20']);
        $clouds->saveOrFail($cloud20);
        $cloud20Id = (int)$cloud20->id;
        $crossRealm = $realms->newEntity(['cloud_id' => $cloud20Id, 'name' => 'RD0905-CrossRealm', 't_c_content' => '']);
        $realms->saveOrFail($crossRealm);
        $crossRealmId = (int)$crossRealm->id;

        $basePayload = [
            'cloudId' => $this->cloud10Id,
            'name' => 'AP-Strict-Idemp',
            'nasIdentifier' => 'ap-strict-01',
            'active' => true,
            'type' => 'private_psk',
            'realmIds' => [$realmBId, $crossRealmId, $realmAId],
            'availableForAll' => false,
            'calledStationId' => 'AA-BB-CC-DD-EE-01',
            'timezone' => 'Asia/Kolkata',
            'defaultVlan' => 110,
            'defaultKey' => 'LobbyFallback#1',
            'ppskDefaultVlan' => '210',
            'ppskDefaultKey' => 'PpskFallback#1',
            'ppskRecordMac' => true,
        ];

        // 1. Initial registration -> 201 Created (cross-Cloud Realm included)
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode($basePayload));
        $this->assertResponseCode(201);
        $created = json_decode((string)$this->_response->getBody(), true);
        $dcId = (int)$created['dynamicClientId'];
        $this->assertTrue($created['created']);

        // 2. Identical retry with reordered realmIds -> 200 OK without DB mutations
        $reordered = $basePayload;
        $reordered['realmIds'] = [$crossRealmId, $realmAId, $realmBId, $realmAId];
        $reordered['ppskRecordMac'] = '1';
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode($reordered));
        $this->assertResponseCode(200);
        $replay = json_decode((string)$this->_response->getBody(), true);
        $this->assertFalse($replay['created']);
        $this->assertSame($dcId, (int)$replay['dynamicClientId']);

        // 3. Conflicting registration payloads across every field -> 409 DYNAMIC_CLIENT_CONFLICT with zero DB mutation
        $conflictMutations = [
            ['name' => 'AP-Strict-Renamed'],
            ['active' => false],
            ['type' => 'hotspot'],
            ['realmIds' => [$realmAId]],
            ['availableForAll' => true, 'realmIds' => []],
            ['calledStationId' => 'AA-BB-CC-DD-EE-99'],
            ['timezone' => 'UTC'],
            ['defaultVlan' => 120],
            ['defaultKey' => 'OtherFallback#2'],
            ['ppskDefaultVlan' => '220'],
            ['ppskDefaultKey' => 'OtherPpsk#2'],
            ['ppskRecordMac' => false],
        ];
        foreach ($conflictMutations as $diff) {
            $bad = array_merge($basePayload, $diff);
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/dynamic-clients/register', json_encode($bad));
            $this->assertResponseCode(409);
            $this->assertSame('DYNAMIC_CLIENT_CONFLICT', json_decode((string)$this->_response->getBody(), true)['errorCode']);
        }
        // Omitted optional key compared against configured values -> 409 DYNAMIC_CLIENT_CONFLICT
        $omittedDefaultKey = $basePayload;
        unset($omittedDefaultKey['defaultKey']);
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode($omittedDefaultKey));
        $this->assertResponseCode(409);

        // Cross-Cloud nasIdentifier conflict -> 409 NAS_IDENTIFIER_CONFLICT
        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode(array_merge($basePayload, ['cloudId' => $cloud20Id])));
        $this->assertResponseCode(409);
        $this->assertSame('NAS_IDENTIFIER_CONFLICT', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // 4. PATCH & PUT modify Dynamic Client cleanly; subsequent stale POST retry returns 409 and never overwrites
        $this->setAuthRequest($this->cloud10Token);
        $this->patch('/api/v1/mdu/dynamic-clients/' . $dcId, json_encode([
            'name' => 'AP-Strict-Patched',
            'ppskDefaultVlan' => '310',
        ]));
        $this->assertResponseCode(200);

        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode($basePayload));
        $this->assertResponseCode(409);

        $this->setAuthRequest($this->cloud10Token);
        $this->put('/api/v1/mdu/dynamic-clients/' . $dcId, json_encode([
            'ppskDefaultKey' => 'UpdatedViaPut#9',
        ]));
        $this->assertResponseCode(200);

        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dcsTable = TableRegistry::getTableLocator()->get('DynamicClientSettings');
        $dcCheck = $dcTable->find()->where(['id' => $dcId])->firstOrFail();
        $this->assertSame('AP-Strict-Patched', (string)$dcCheck->name);
        $this->assertSame('UpdatedViaPut#9', (string)$dcsTable->find()->where(['dynamic_client_id' => $dcId, 'name' => 'ppsk_default_key'])->firstOrFail()->value);

        // 5. Real concurrent registrations across independent DB connections (proc_open)
        $tmpDir = sys_get_temp_dir() . '/mdu_dc_conc_' . uniqid('', true);
        mkdir($tmpDir, 0777, true);
        $workerScript = $tmpDir . '/dc_worker.php';
        $workerBootstrap = file_exists(ROOT . '/tests/bootstrap_mdu.php')
            ? "require " . var_export(ROOT . '/tests/bootstrap_mdu.php', true) . ";\n"
            : "require " . var_export(ROOT . '/vendor/autoload.php', true) . ";\nrequire " . var_export(ROOT . '/config/bootstrap.php', true) . ";\n";
        file_put_contents($workerScript, "<?php\ndeclare(strict_types=1);\n" . $workerBootstrap . <<<'PHP'
use App\Service\Mdu\MduDynamicClientService;
$payload = json_decode($argv[1], true);
$client = json_decode($argv[2], true);
$svc = new MduDynamicClientService();
echo json_encode($svc->registerDynamicClient($payload, $client));
PHP
        );
        $spawnDc = static function (array $payload, array $client) use ($workerScript) {
            $proc = proc_open(
                ['php', $workerScript, json_encode($payload), json_encode($client)],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes
            );
            fclose($pipes[0]);
            return ['proc' => $proc, 'stdout' => $pipes[1], 'stderr' => $pipes[2]];
        };
        $collectDc = function (array $h): array {
            $out = stream_get_contents($h['stdout']);
            $err = stream_get_contents($h['stderr']);
            fclose($h['stdout']);
            fclose($h['stderr']);
            $code = proc_close($h['proc']);
            $this->assertSame(0, $code, $err . ' / ' . $out);
            return json_decode((string)$out, true);
        };
        $cloud10Client = ['id' => 'c10', 'scopes' => ['*'], 'cloudId' => $this->cloud10Id, 'realmId' => null];
        $adminClient = ['id' => 'adm', 'scopes' => ['*'], 'cloudId' => null, 'realmId' => null];

        try {
            // Two concurrent equivalent registrations -> 1 row, [200, 201]
            $samePayload = [
                'cloudId' => $this->cloud10Id,
                'name' => 'AP-Conc-Eq',
                'nasIdentifier' => 'ap-conc-eq-01',
                'realmIds' => [$realmAId, $realmBId],
                'type' => 'private_psk',
            ];
            $p1 = $spawnDc($samePayload, $cloud10Client);
            $p2 = $spawnDc(array_merge($samePayload, ['realmIds' => [$realmBId, $realmAId]]), $cloud10Client);
            $r1 = $collectDc($p1);
            $r2 = $collectDc($p2);
            $st = [$r1['status'], $r2['status']];
            sort($st);
            $this->assertSame([200, 201], $st);
            $this->assertSame(1, $dcTable->find()->where(['nasidentifier' => 'ap-conc-eq-01'])->count());

            // Two concurrent conflicting registrations (same Cloud) -> 1 created (201), 1 conflict (409)
            $conf1 = $spawnDc([
                'cloudId' => $this->cloud10Id,
                'name' => 'AP-Conc-Diff-A',
                'nasIdentifier' => 'ap-conc-diff-01',
                'realmIds' => [$realmAId],
                'ppskDefaultVlan' => '111',
            ], $cloud10Client);
            $conf2 = $spawnDc([
                'cloudId' => $this->cloud10Id,
                'name' => 'AP-Conc-Diff-B',
                'nasIdentifier' => 'ap-conc-diff-01',
                'realmIds' => [$realmBId],
                'ppskDefaultVlan' => '222',
            ], $cloud10Client);
            $cr1 = $collectDc($conf1);
            $cr2 = $collectDc($conf2);
            $cst = [$cr1['status'], $cr2['status']];
            sort($cst);
            $this->assertSame([201, 409], $cst);
            $this->assertSame(1, $dcTable->find()->where(['nasidentifier' => 'ap-conc-diff-01'])->count());

            // Two concurrent conflicting registrations (different Clouds) -> 1 created (201), 1 conflict (409)
            $x1 = $spawnDc([
                'cloudId' => $this->cloud10Id,
                'name' => 'AP-Conc-X10',
                'nasIdentifier' => 'ap-conc-xcloud-01',
                'realmIds' => [$realmAId],
            ], $adminClient);
            $x2 = $spawnDc([
                'cloudId' => $cloud20Id,
                'name' => 'AP-Conc-X20',
                'nasIdentifier' => 'ap-conc-xcloud-01',
                'realmIds' => [$crossRealmId],
            ], $adminClient);
            $xr1 = $collectDc($x1);
            $xr2 = $collectDc($x2);
            $xst = [$xr1['status'], $xr2['status']];
            sort($xst);
            $this->assertSame([201, 409], $xst);
            $this->assertSame(1, $dcTable->find()->where(['nasidentifier' => 'ap-conc-xcloud-01'])->count());
        } finally {
            @unlink($workerScript);
            @rmdir($tmpDir);
        }
    }

    public function testCloudAndRealmDeletionConcurrencyAndDependencyProtection(): void
    {
        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $realms = TableRegistry::getTableLocator()->get('Realms');
        $nasTable = TableRegistry::getTableLocator()->get('Nas');
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dcrTable = TableRegistry::getTableLocator()->get('DynamicClientRealms');
        $puTable = TableRegistry::getTableLocator()->get('PermanentUsers');
        $fencesTable = TableRegistry::getTableLocator()->get('MduOccupancyFences');
        $credsTable = TableRegistry::getTableLocator()->get('MduCredentials');

        $dbCfg = ConnectionManager::getConfig('test') ?? ConnectionManager::getConfig('default');
        $pdo = new \PDO(
            sprintf('mysql:host=%s;dbname=%s;charset=utf8', $dbCfg['host'], $dbCfg['database']),
            $dbCfg['username'],
            $dbCfg['password'],
            [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]
        );

        $this->testCloudAndRealmCascadingDeletionSetupHelper();
    }

    public function testDynamicClientNormalizationAndValidationConsistency(): void
    {
        $realms = TableRegistry::getTableLocator()->get('Realms');
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dcsTable = TableRegistry::getTableLocator()->get('DynamicClientSettings');
        $realm = $realms->saveOrFail($realms->newEntity(['cloud_id' => $this->cloud10Id, 'name' => 'RD0905A-Realm', 't_c_content' => '']));
        $realmId = (int)$realm->id;

        // 1. Exact reproduction of RD-09-05-A bug: empty strings for optional VLAN/boolean must be rejected 422 before DB mutation
        $invalidPayloads = [
            ['ppskDefaultVlan' => '', 'ppskRecordMac' => ''],
            ['ppskDefaultVlan' => ''],
            ['ppskRecordMac' => ''],
            ['defaultVlan' => ''],
            ['defaultVlan' => -1],
            ['defaultVlan' => 4095],
            ['defaultVlan' => true],
            ['ppskDefaultVlan' => 4095],
            ['ppskDefaultVlan' => -1],
            ['ppskDefaultVlan' => 'abc'],
            ['ppskDefaultVlan' => false],
            ['ppskRecordMac' => 'yes'],
            ['ppskRecordMac' => 2],
            ['active' => ''],
            ['active' => 'maybe'],
            ['availableForAll' => ''],
            ['availableForAll' => 'yes'],
            ['realmIds' => [0]],
            ['realmIds' => [-5]],
            ['realmIds' => ['not-an-id']],
            ['availableForAll' => true, 'realmIds' => [$realmId]],
        ];
        foreach ($invalidPayloads as $idx => $badDiff) {
            $nasId = 'rd0905a-invalid-' . $idx;
            $base = [
                'cloudId' => $this->cloud10Id,
                'name' => 'InvalidDC-' . $idx,
                'nasIdentifier' => $nasId,
                'realmIds' => [$realmId],
            ];
            // Strip realmIds when explicitly testing availableForAll+realmIds or invalid realmIds overwrite
            $payload = array_merge($base, $badDiff);
            $this->setAuthRequest($this->cloud10Token);
            $this->post('/api/v1/mdu/dynamic-clients/register', json_encode($payload));
            $this->assertResponseCode(422, 'Expected 422 for case #' . $idx . ': ' . json_encode($badDiff));
            $this->assertFalse($dcTable->exists(['nasidentifier' => $nasId]), 'DB mutated on invalid case #' . $idx);
        }

        // 2. Numeric 0 & boolean false persist consistently as "0" and retry idempotently across int/bool/string representations
        $zeroPayload = [
            'cloudId' => $this->cloud10Id,
            'name' => 'ZeroBoolDC',
            'nasIdentifier' => 'rd0905a-zero-01',
            'realmIds' => [$realmId],
            'active' => false,
            'defaultVlan' => 0,
            'ppskDefaultVlan' => 0,
            'ppskRecordMac' => false,
            'defaultKey' => '',
            'ppskDefaultKey' => '',
            'calledStationId' => '',
            'timezone' => '',
        ];
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode($zeroPayload));
        $this->assertResponseCode(201);
        $dcZero = $dcTable->find()->where(['nasidentifier' => 'rd0905a-zero-01'])->firstOrFail();
        $this->assertSame(0, (int)$dcZero->active);
        $this->assertSame(0, (int)$dcZero->default_vlan);
        $this->assertSame('', (string)$dcZero->default_key);
        $this->assertSame('UTC', (string)$dcZero->timezone);
        $this->assertSame('0', (string)$dcsTable->find()->where(['dynamic_client_id' => $dcZero->id, 'name' => 'ppsk_default_vlan'])->firstOrFail()->value);
        $this->assertSame('0', (string)$dcsTable->find()->where(['dynamic_client_id' => $dcZero->id, 'name' => 'ppsk_record_mac'])->firstOrFail()->value);
        // Empty ppskDefaultKey creates no setting row so omitting it matches consistently
        $this->assertFalse($dcsTable->exists(['dynamic_client_id' => $dcZero->id, 'name' => 'ppsk_default_key']));

        // Equivalent string/int representations return 200 OK
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'ZeroBoolDC',
            'nasIdentifier' => 'rd0905a-zero-01',
            'realmIds' => [(string)$realmId],
            'active' => 'false',
            'defaultVlan' => '0',
            'ppskDefaultVlan' => '0',
            'ppskRecordMac' => '0',
        ]));
        $this->assertResponseCode(200);
        $this->assertFalse(json_decode((string)$this->_response->getBody(), true)['created']);

        // Omitting ppskDefaultVlan when "0" is configured -> 409 conflict (never conflated with unconfigured)
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'ZeroBoolDC',
            'nasIdentifier' => 'rd0905a-zero-01',
            'realmIds' => [$realmId],
            'active' => false,
            'defaultVlan' => 0,
            'ppskRecordMac' => false,
        ]));
        $this->assertResponseCode(409);

        // 3. Explicit null on create omits optional PPSK rows; retry omitting those keys returns 200 OK
        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'NullOptDC',
            'nasIdentifier' => 'rd0905a-null-01',
            'realmIds' => [$realmId],
            'defaultVlan' => null,
            'defaultKey' => null,
            'ppskDefaultVlan' => null,
            'ppskDefaultKey' => null,
            'ppskRecordMac' => null,
            'calledStationId' => null,
            'timezone' => null,
        ]));
        $this->assertResponseCode(201);
        $dcNull = $dcTable->find()->where(['nasidentifier' => 'rd0905a-null-01'])->firstOrFail();
        $this->assertSame(100, (int)$dcNull->default_vlan);
        $this->assertSame(0, $dcsTable->find()->where(['dynamic_client_id' => $dcNull->id])->count());

        $this->setAuthRequest($this->cloud10Token);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'cloudId' => $this->cloud10Id,
            'name' => 'NullOptDC',
            'nasIdentifier' => 'rd0905a-null-01',
            'realmIds' => [$realmId],
        ]));
        $this->assertResponseCode(200);

        // 4. PATCH/PUT preserves omitted settings, deletes setting on null, and rejects invalid values 422 without partial write
        $this->setAuthRequest($this->cloud10Token);
        $this->patch('/api/v1/mdu/dynamic-clients/' . (int)$dcZero->id, json_encode([
            'ppskDefaultVlan' => '',
            'name' => 'ShouldNotBeWritten',
        ]));
        $this->assertResponseCode(422);
        $dcZeroCheck = $dcTable->find()->where(['id' => $dcZero->id])->firstOrFail();
        $this->assertSame('ZeroBoolDC', (string)$dcZeroCheck->name);

        $this->setAuthRequest($this->cloud10Token);
        $this->patch('/api/v1/mdu/dynamic-clients/' . (int)$dcZero->id, json_encode([
            'ppskDefaultVlan' => null,
            'ppskRecordMac' => 'true',
        ]));
        $this->assertResponseCode(200);
        $this->assertFalse($dcsTable->exists(['dynamic_client_id' => $dcZero->id, 'name' => 'ppsk_default_vlan']));
        $this->assertSame('1', (string)$dcsTable->find()->where(['dynamic_client_id' => $dcZero->id, 'name' => 'ppsk_record_mac'])->firstOrFail()->value);
    }

    public function testCloudAndRealmCascadingDeletionLifecycleAndRuntimeSync(): void
    {
        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $realms = TableRegistry::getTableLocator()->get('Realms');
        $nasTable = TableRegistry::getTableLocator()->get('Nas');
        $naRealmsTable = TableRegistry::getTableLocator()->get('NaRealms');
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dcrTable = TableRegistry::getTableLocator()->get('DynamicClientRealms');
        $dcsTable = TableRegistry::getTableLocator()->get('DynamicClientSettings');
        $puTable = TableRegistry::getTableLocator()->get('PermanentUsers');
        $radcheckTable = TableRegistry::getTableLocator()->get('Radchecks');
        $radreplyTable = TableRegistry::getTableLocator()->get('Radreplies');
        $credsTable = TableRegistry::getTableLocator()->get('MduCredentials');
        $fencesTable = TableRegistry::getTableLocator()->get('MduOccupancyFences');
        $ppskOpsTable = TableRegistry::getTableLocator()->get('MduPpskOperations');
        $revOpsTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $syncTable = TableRegistry::getTableLocator()->get('MduNasRuntimeSyncs');
        $conn = $clouds->getConnection();

        // --- A. Cascading Cloud deletion + cross-Cloud DC fail-closed + NAS radmin eviction outside TX ---
        $otherCloud = $clouds->saveOrFail($clouds->newEntity(['name' => 'Surviving-Cloud', 'external_entity_id' => 'surv-c-1', 'description' => 'Surv']));
        $otherRealm = $realms->saveOrFail($realms->newEntity(['cloud_id' => (int)$otherCloud->id, 'name' => 'Surviving-Realm', 't_c_content' => '']));
        $otherNas = $nasTable->saveOrFail($nasTable->newEntity(['cloud_id' => (int)$otherCloud->id, 'nasname' => '198.51.100.240', 'shortname' => 'SurvNas', 'secret' => 'SurvSec', 'active' => 1]));

        $cCascade = $clouds->saveOrFail($clouds->newEntity(['name' => 'Cascade-Cloud', 'external_entity_id' => 'casc-c-1', 'description' => 'Casc']));
        $cId = (int)$cCascade->id;
        $r1 = $realms->saveOrFail($realms->newEntity(['cloud_id' => $cId, 'name' => 'Casc-R1-' . $cId, 't_c_content' => '']));
        $r2 = $realms->saveOrFail($realms->newEntity(['cloud_id' => $cId, 'name' => 'Casc-R2-' . $cId, 't_c_content' => '']));

        // Bind surviving NAS to r1 via na_realms (must remove na_realms row without deleting surviving NAS)
        $naRealmsTable->saveOrFail($naRealmsTable->newEntity(['na_id' => (int)$otherNas->id, 'realm_id' => (int)$r1->id]));

        // Non-MDU PermanentUser inside r1 with radcheck/radreply
        $profilesTable = TableRegistry::getTableLocator()->get('Profiles');
        $cascProf = $profilesTable->saveOrFail($profilesTable->newEntity(['cloud_id' => $cId, 'name' => 'Casc-Prof-' . $cId]));
        $plainPu = $puTable->saveOrFail($puTable->newEntity([
            'cloud_id' => $cId,
            'realm_id' => (int)$r1->id,
            'realm' => (string)$r1->name,
            'profile_id' => (int)$cascProf->id,
            'profile' => (string)$cascProf->name,
            'username' => 'plain_casc_user_' . $cId,
            'password' => 'PlainPass1!',
            'token' => '',
            'name' => 'Plain',
            'surname' => 'Cascade',
            'address' => '',
            'phone' => '',
            'email' => '',
            'auth_type' => 'sql',
            'active' => 1,
            'admin_state' => 'active',
            'ppsk' => 'PlainPpsk1!',
            'track_auth' => 0,
            'track_acct' => 1,
        ]));
        $this->assertTrue($radcheckTable->exists(['username' => $plainPu->username]));

        // Owned Dynamic Client + owned NAS + cross-Cloud DCs:
        //  - xcFinalDc bound ONLY to r1 -> preserved in Surviving-Cloud, fail-closed active=0
        //  - xcMultiDc bound to r1 + otherRealm -> preserved in Surviving-Cloud, remains active=1
        //  - availAllDc in Surviving-Cloud -> untouched active=1
        $ownedDc = $dcTable->saveOrFail($dcTable->newEntity(['cloud_id' => $cId, 'name' => 'Owned-DC-' . $cId, 'nasidentifier' => 'owned-dc-' . $cId, 'active' => 1, 'type' => 'private_psk']));
        $dcrTable->saveOrFail($dcrTable->newEntity(['dynamic_client_id' => (int)$ownedDc->id, 'realm_id' => (int)$r1->id]));
        $dcsTable->saveOrFail($dcsTable->newEntity(['dynamic_client_id' => (int)$ownedDc->id, 'name' => 'ppsk_default_vlan', 'value' => '155']));

        $xcFinalDc = $dcTable->saveOrFail($dcTable->newEntity(['cloud_id' => (int)$otherCloud->id, 'name' => 'XC-Final-' . $cId, 'nasidentifier' => 'xc-final-' . $cId, 'active' => 1, 'type' => 'private_psk']));
        $dcrTable->saveOrFail($dcrTable->newEntity(['dynamic_client_id' => (int)$xcFinalDc->id, 'realm_id' => (int)$r1->id]));

        $xcMultiDc = $dcTable->saveOrFail($dcTable->newEntity(['cloud_id' => (int)$otherCloud->id, 'name' => 'XC-Multi-' . $cId, 'nasidentifier' => 'xc-multi-' . $cId, 'active' => 1, 'type' => 'private_psk']));
        $dcrTable->saveOrFail($dcrTable->newEntity(['dynamic_client_id' => (int)$xcMultiDc->id, 'realm_id' => (int)$r1->id]));
        $dcrTable->saveOrFail($dcrTable->newEntity(['dynamic_client_id' => (int)$xcMultiDc->id, 'realm_id' => (int)$otherRealm->id]));

        $availAllDc = $dcTable->saveOrFail($dcTable->newEntity(['cloud_id' => (int)$otherCloud->id, 'name' => 'XC-AvailAll-' . $cId, 'nasidentifier' => 'xc-all-' . $cId, 'active' => 1, 'type' => 'private_psk']));

        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/nas/register', json_encode([
            'cloudId' => $cId,
            'name' => 'Casc-NAS',
            'publicIp' => '198.51.100.241',
            'sharedSecret' => 'CascSecret241',
        ]));
        $this->assertResponseCode(201);

        // Install a mock sync that verifies DB commit ALREADY happened before evictClient runs!
        $evictedWithCommittedDb = [];
        $verifySync = new class($evictedWithCommittedDb, $clouds, $nasTable, $cId) implements RadiusRuntimeSyncInterface {
            private array $log;
            private $clouds;
            private $nas;
            private int $cid;

            public function __construct(array &$log, $clouds, $nas, int $cid)
            {
                $this->log = &$log;
                $this->clouds = $clouds;
                $this->nas = $nas;
                $this->cid = $cid;
            }

            public function evictClient(string $ipAddress): array
            {
                // Independent connection must already observe deleted Cloud & NAS (locks released)
                $dbCfg = ConnectionManager::getConfig('test') ?? ConnectionManager::getConfig('default');
                $freshPdo = new \PDO(
                    sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $dbCfg['host'], (int)($dbCfg['port'] ?? 3306), $dbCfg['database']),
                    $dbCfg['username'],
                    $dbCfg['password'],
                    [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]
                );
                $cloudCnt = (int)$freshPdo->query('SELECT COUNT(*) FROM clouds WHERE id = ' . $this->cid)->fetchColumn();
                $nasCnt = (int)$freshPdo->query("SELECT COUNT(*) FROM nas WHERE nasname = '198.51.100.241'")->fetchColumn();
                $this->log[] = ['ip' => $ipAddress, 'cloudCntDuringEvict' => $cloudCnt, 'nasCntDuringEvict' => $nasCnt];

                return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
            }
        };
        Configure::write('Mdu.nas.runtimeSyncInstance', $verifySync);

        $this->setAuthRequest($this->adminProvToken);
        $this->delete('/api/v1/mdu/clouds/' . $cId);
        $this->assertResponseCode(200);
        $cascBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($cascBody['deleted']);
        $this->assertTrue($cascBody['runtimeSynced']);
        $this->assertTrue($cascBody['operational']);
        $this->assertSame(2, $cascBody['deletedRealmsCount']);
        $this->assertSame(1, $cascBody['deletedNasCount']);
        $this->assertSame(1, $cascBody['deletedDynamicClientsCount']);
        $this->assertContains((int)$xcFinalDc->id, $cascBody['disabledCrossCloudDynamicClientIds']);

        // Verify radmin eviction ran outside DB transaction
        $this->assertCount(1, $evictedWithCommittedDb);
        $this->assertSame('198.51.100.241', $evictedWithCommittedDb[0]['ip']);
        $this->assertSame(0, $evictedWithCommittedDb[0]['cloudCntDuringEvict']);
        $this->assertSame(0, $evictedWithCommittedDb[0]['nasCntDuringEvict']);

        // Verify full cascade & surviving resources
        $this->assertFalse($clouds->exists(['id' => $cId]));
        $this->assertFalse($realms->exists(['cloud_id' => $cId]));
        $this->assertFalse($nasTable->exists(['cloud_id' => $cId]));
        $this->assertFalse($dcTable->exists(['id' => $ownedDc->id]));
        $this->assertFalse($dcsTable->exists(['dynamic_client_id' => $ownedDc->id]));
        $this->assertFalse($puTable->exists(['id' => $plainPu->id]));
        $this->assertFalse($radcheckTable->exists(['username' => $plainPu->username]));
        $this->assertFalse($radreplyTable->exists(['username' => $plainPu->username]));
        $this->assertFalse($naRealmsTable->exists(['na_id' => $otherNas->id, 'realm_id' => $r1->id]));

        // Cross-Cloud DCs & Surviving NAS preserved safely
        $this->assertTrue($nasTable->exists(['id' => $otherNas->id]));
        $this->assertSame(0, (int)$dcTable->get($xcFinalDc->id)->active, 'Cross-Cloud DC losing final Realm must fail closed active=0');
        $this->assertSame(1, (int)$dcTable->get($xcMultiDc->id)->active, 'Cross-Cloud DC with remaining Realm stays active=1');
        $this->assertSame(1, (int)$dcTable->get($availAllDc->id)->active, 'availableForAll DC untouched');
        $this->assertSame(1, $dcrTable->find()->where(['dynamic_client_id' => $xcMultiDc->id])->count());

        // --- B. Cloud deletion when radmin eviction FAILS preserves 503 + durable retry task -> retry recovers 200 ---
        $cFailSync = $clouds->saveOrFail($clouds->newEntity(['name' => 'FailSync-Cloud', 'external_entity_id' => 'failsync-c-1', 'description' => 'FailSync']));
        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/nas/register', json_encode([
            'cloudId' => (int)$cFailSync->id,
            'name' => 'FailSync-NAS',
            'publicIp' => '198.51.100.242',
            'sharedSecret' => 'FailSec242',
        ]));
        $this->assertResponseCode(201);

        Configure::write('Mdu.nas.runtimeSyncInstance', new class implements RadiusRuntimeSyncInterface {
            public function evictClient(string $ipAddress): array
            {
                return ['ok' => false, 'status' => 'failed', 'alreadyAbsent' => false, 'exitCode' => 1, 'output' => 'radmin timeout'];
            }
        });
        $this->setAuthRequest($this->adminProvToken);
        $this->delete('/api/v1/mdu/clouds/' . (int)$cFailSync->id);
        $this->assertResponseCode(503);
        $failDel = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($failDel['deleted']);
        $this->assertTrue($failDel['dbPersisted']);
        $this->assertFalse($failDel['runtimeSynced']);
        $this->assertTrue($failDel['retryable']);
        $this->assertSame(['198.51.100.242'], $failDel['pendingSyncIps']);
        $this->assertFalse($clouds->exists(['id' => $cFailSync->id]));
        $syncRow = $syncTable->find()->where(['ip_address' => '198.51.100.242'])->firstOrFail();
        $this->assertSame('DELETE', (string)$syncRow->operation);
        $this->assertSame('FAILED', (string)$syncRow->status);

        // Retry recovers runtime sync
        Configure::write('Mdu.nas.runtimeSyncInstance', new class implements RadiusRuntimeSyncInterface {
            public function evictClient(string $ipAddress): array
            {
                return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
            }
        });
        $this->setAuthRequest($this->adminProvToken);
        $this->post('/api/v1/mdu/nas/sync/retry', json_encode(['cloudId' => (int)$cFailSync->id]));
        $this->assertResponseCode(200);
        $retryOk = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($retryOk['runtimeSynced']);
        $this->assertSame([], $retryOk['pendingSyncIps']);

        // --- C. MDU Lifecycle Guards (ACTIVE cred / UNRESOLVED revocation / PENDING_UNKNOWN) vs post-revocation cascade + evidence retention ---
        $mduCloud = $clouds->saveOrFail($clouds->newEntity(['name' => 'MDU-Guard-Cloud', 'external_entity_id' => 'mdu-guard-c1', 'description' => 'MDU']));
        $mduRealm = $realms->saveOrFail($realms->newEntity(['cloud_id' => (int)$mduCloud->id, 'name' => 'MDU-Guard-Realm', 't_c_content' => '']));
        $mduRealmId = (int)$mduRealm->id;
        $mduCloudId = (int)$mduCloud->id;

        $rvTable = TableRegistry::getTableLocator()->get('RealmVlans');
        $rv = $rvTable->saveOrFail($rvTable->newEntity(['realm_id' => $mduRealmId, 'vlan' => 255, 'name' => 'Unit-255', 'comment' => '']));
        $profTable = TableRegistry::getTableLocator()->get('Profiles');
        $prof = $profTable->saveOrFail($profTable->newEntity(['cloud_id' => $mduCloudId, 'name' => 'MDU-Guard-Prof']));

        // Provision a real MDU credential using PpskService
        $ppskToken = 'mdu_svc_guard_test_' . bin2hex(random_bytes(8));
        $svcClients = TableRegistry::getTableLocator()->get('MduServiceClients');
        $svcClients->saveOrFail($svcClients->newEntity([
            'client_id' => 'mdu-guard-client',
            'name' => 'Guard Test Client',
            'token_hash' => hash('sha256', $ppskToken),
            'token_prefix' => substr($ppskToken, 0, 12),
            'scopes' => json_encode(['*']),
            'active' => 1,
        ]));

        $this->setAuthRequest($ppskToken);
        $this->post('/api/v1/ppsk/ensure-active', json_encode([
            'operationId' => 'op-guard-prov-1',
            'occupancyId' => 'occ-guard-1',
            'accessGeneration' => 1,
            'username' => 'unit255_guard_u1',
            'ppsk' => 'GuardSecretPass#99',
            'realmId' => $mduRealmId,
            'realmVlanId' => (int)$rv->id,
            'vlan' => 255,
            'profileId' => (int)$prof->id,
            'billingResourceVersion' => 1,
            'accessValidUntil' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600),
            'gatewayPolicyEvidence' => [
                'applied' => true,
                'policyRef' => 'gw-guard-1',
                'appliedAt' => gmdate('Y-m-d\TH:i:s\Z'),
                'isolationVerified' => true,
            ],
        ]));
        $this->assertResponseCode(201);
        $provBody = json_decode((string)$this->_response->getBody(), true);
        $credRef = $provBody['credentialRef'];

        // 1) Active credential blocks BOTH Realm and Cloud delete (409 MDU_ACTIVE_CREDENTIALS_EXIST)
        $this->setAuthRequest($this->adminProvToken);
        $this->delete('/api/v1/mdu/realms/' . $mduRealmId);
        $this->assertResponseCode(409);
        $this->assertSame('MDU_ACTIVE_CREDENTIALS_EXIST', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        $this->setAuthRequest($this->adminProvToken);
        $this->delete('/api/v1/mdu/clouds/' . $mduCloudId);
        $this->assertResponseCode(409);
        $this->assertSame('MDU_ACTIVE_CREDENTIALS_EXIST', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Direct PermanentUser deletion still blocked while MDU credential exists without cascade override
        $puMdu = $puTable->find()->where(['username' => 'unit255_guard_u1'])->firstOrFail();
        $this->assertFalse($puTable->delete($puMdu));

        // 2) Initiate async revocation -> returns 202 PENDING; while PENDING, deletion is blocked with 409 MDU_REVOCATION_UNRESOLVED
        $this->setAuthRequest($ppskToken);
        $this->post('/api/v1/ppsk/revoke', json_encode([
            'operationId' => 'op-guard-rev-1',
            'occupancyId' => 'occ-guard-1',
            'accessGeneration' => 1,
            'reason' => 'Move-out before property teardown',
        ]));
        $this->assertResponseCode(202);
        $revBody = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('PENDING', $revBody['aggregateStatus']);

        // 3) Attempting Realm/Cloud deletion while revocation is still PENDING/unresolved -> 409 MDU_REVOCATION_UNRESOLVED
        $this->setAuthRequest($this->adminProvToken);
        $this->delete('/api/v1/mdu/realms/' . $mduRealmId);
        $this->assertResponseCode(409);
        $this->assertSame('MDU_REVOCATION_UNRESOLVED', json_decode((string)$this->_response->getBody(), true)['errorCode']);

        // Drive the async revocation worker state machine to COMPLETED
        $revSvc = new \App\Service\Mdu\MduRevocationService();
        $revSvc->processOperation('op-guard-rev-1', 'test-worker-1');
        $revCompletedRow = $revOpsTable->find()->where(['operation_id' => 'op-guard-rev-1'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$revCompletedRow->aggregate_status);

        // 4) Simulate in-flight PENDING_UNKNOWN provisioning op -> blocks with MDU_PROVISIONING_IN_FLIGHT
        $ppskOpsTable->saveOrFail($ppskOpsTable->newEntity([
            'operation_id' => 'op-guard-pending-1',
            'operation_type' => 'ENSURE_ACTIVE',
            'occupancy_id' => 'occ-guard-2',
            'access_generation' => 1,
            'realm_id' => $mduRealmId,
            'realm_vlan_id' => (int)$rv->id,
            'vlan' => 255,
            'billing_resource_version' => 1,
            'access_valid_until' => gmdate('Y-m-d H:i:s'),
            'gateway_policy_ref' => 'gw-pending',
            'gateway_evidence_hash' => hash('sha256', 'pending'),
            'request_intent_hash' => hash('sha256', 'pending'),
            'logical_result' => 'PENDING_UNKNOWN',
            'http_status' => 202,
        ]));
        $this->setAuthRequest($this->adminProvToken);
        $this->delete('/api/v1/mdu/clouds/' . $mduCloudId);
        $this->assertResponseCode(409);
        $this->assertSame('MDU_PROVISIONING_IN_FLIGHT', json_decode((string)$this->_response->getBody(), true)['errorCode']);
        $ppskOpsTable->deleteAll(['operation_id' => 'op-guard-pending-1']);

        // 5) Once REVOKED + COMPLETED, Cloud/Realm delete SUCCEEDS 200, cleans PermanentUser & RADIUS tables, AND preserves MDU evidence + service clients!
        $this->setAuthRequest($this->adminProvToken);
        $this->delete('/api/v1/mdu/clouds/' . $mduCloudId);
        $this->assertResponseCode(200);
        $this->assertFalse($clouds->exists(['id' => $mduCloudId]));
        $this->assertFalse($realms->exists(['id' => $mduRealmId]));
        $this->assertFalse($puTable->exists(['id' => $puMdu->id]));
        $this->assertFalse($radcheckTable->exists(['username' => 'unit255_guard_u1']));
        $this->assertSame('REVOKED', (string)$credsTable->find()->where(['credential_ref' => $credRef])->firstOrFail()->status);
        $this->assertSame('REVOKED', (string)$fencesTable->find()->where(['occupancy_id' => 'occ-guard-1'])->firstOrFail()->authorization_state);
        $this->assertTrue($ppskOpsTable->exists(['operation_id' => 'op-guard-prov-1']));
        $this->assertTrue($revOpsTable->exists(['operation_id' => 'op-guard-rev-1']));
        $this->assertTrue($svcClients->exists(['client_id' => 'mdu-guard-client']));

        // --- D. Legacy ExtJS UI delete compatibility (/clouds/delete.json and /realms/delete.json) ---
        $usersTable = TableRegistry::getTableLocator()->get('Users');
        $rootUser = $usersTable->find()->where(['username' => 'root'])->first();
        if ($rootUser) {
            $rootToken = '00000000-0000-4000-8000-' . bin2hex(random_bytes(6));
            $usersTable->updateAll(['token' => $rootToken], ['id' => (int)$rootUser->id]);

            // Blocked UI delete when active MDU credential exists -> success: false
            $uiBlockedCloud = $clouds->saveOrFail($clouds->newEntity(['name' => 'UI-Blocked-Cloud', 'external_entity_id' => 'ui-blk-1', 'description' => 'UI']));
            $uiBlockedRealm = $realms->saveOrFail($realms->newEntity(['cloud_id' => (int)$uiBlockedCloud->id, 'name' => 'UI-Blocked-Realm', 't_c_content' => '']));
            $credsTable->saveOrFail($credsTable->newEntity([
                'credential_ref' => 'ui_cred_' . $uiBlockedRealm->id,
                'occupancy_id' => 'ui_occ_' . $uiBlockedRealm->id,
                'access_generation' => 1,
                'username' => 'ui_u_' . $uiBlockedRealm->id,
                'permanent_user_id' => 99991,
                'realm_id' => (int)$uiBlockedRealm->id,
                'realm_vlan_id' => 1,
                'vlan' => 100,
                'ppsk_ciphertext' => 'ct',
                'ppsk_iv' => 'iv',
                'ppsk_tag' => 'tag',
                'ppsk_hmac' => 'ui_hmac_' . $uiBlockedRealm->id,
                'key_version' => 1,
                'status' => 'ACTIVE',
                'created_operation_id' => 'op_ui_' . $uiBlockedRealm->id,
            ]));

            $this->setAuthRequest($rootToken);
            $this->post('/realms/delete.json', json_encode(['id' => (int)$uiBlockedRealm->id, 'cloud_id' => (int)$uiBlockedCloud->id, 'token' => $rootToken]));
            $this->assertResponseCode(200);
            $uiErrR = json_decode((string)$this->_response->getBody(), true);
            $this->assertFalse($uiErrR['success']);
            $this->assertSame('MDU_ACTIVE_CREDENTIALS_EXIST', $uiErrR['errorCode']);
            $this->assertTrue($realms->exists(['id' => $uiBlockedRealm->id]));

            $this->setAuthRequest($rootToken);
            $this->post('/clouds/delete.json', json_encode(['id' => 'Clouds_' . (int)$uiBlockedCloud->id, 'cloud_id' => (int)$uiBlockedCloud->id, 'token' => $rootToken]));
            $this->assertResponseCode(200);
            $uiErrC = json_decode((string)$this->_response->getBody(), true);
            $this->assertFalse($uiErrC['success']);
            $this->assertSame('MDU_ACTIVE_CREDENTIALS_EXIST', $uiErrC['errorCode']);
            $this->assertTrue($clouds->exists(['id' => $uiBlockedCloud->id]));

            // Safe UI Cloud deletion cascades owned NAS & evicts runtime cache
            $uiCleanCloud = $clouds->saveOrFail($clouds->newEntity(['name' => 'UI-Clean-Cloud', 'external_entity_id' => 'ui-cln-1', 'description' => 'UIC']));
            $uiCleanRealm = $realms->saveOrFail($realms->newEntity(['cloud_id' => (int)$uiCleanCloud->id, 'name' => 'UI-Clean-Realm', 't_c_content' => '']));
            $nasTable->saveOrFail($nasTable->newEntity(['cloud_id' => (int)$uiCleanCloud->id, 'nasname' => '198.51.100.249', 'shortname' => 'UINas', 'secret' => 'UISec', 'active' => 1]));

            $uiEvicted = [];
            Configure::write('Mdu.nas.runtimeSyncInstance', new class($uiEvicted) implements RadiusRuntimeSyncInterface {
                private array $evicted;
                public function __construct(array &$evicted) { $this->evicted = &$evicted; }
                public function evictClient(string $ipAddress): array
                {
                    $this->evicted[] = $ipAddress;
                    return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
                }
            });
            $this->setAuthRequest($rootToken);
            $this->post('/clouds/delete.json', json_encode(['id' => 'Clouds_' . (int)$uiCleanCloud->id, 'cloud_id' => (int)$uiCleanCloud->id, 'token' => $rootToken]));
            $this->assertResponseCode(200);
            $this->assertTrue(json_decode((string)$this->_response->getBody(), true)['success']);
            $this->assertFalse($clouds->exists(['id' => $uiCleanCloud->id]));
            $this->assertFalse($realms->exists(['id' => $uiCleanRealm->id]));
            $this->assertFalse($nasTable->exists(['cloud_id' => $uiCleanCloud->id]));
            $this->assertSame(['198.51.100.249'], $uiEvicted);
        }
    }

    private function testCloudAndRealmCascadingDeletionSetupHelper(): void
    {
        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $realms = TableRegistry::getTableLocator()->get('Realms');
        $nasTable = TableRegistry::getTableLocator()->get('Nas');
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dcrTable = TableRegistry::getTableLocator()->get('DynamicClientRealms');
        $puTable = TableRegistry::getTableLocator()->get('PermanentUsers');
        $credsTable = TableRegistry::getTableLocator()->get('MduCredentials');
        $fencesTable = TableRegistry::getTableLocator()->get('MduOccupancyFences');
        $dbCfg = ConnectionManager::getConfig('test') ?? ConnectionManager::getConfig('default');
        $pdo = new \PDO(
            sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $dbCfg['host'], (int)($dbCfg['port'] ?? 3306), $dbCfg['database']),
            $dbCfg['username'],
            $dbCfg['password'],
            [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]
        );

        // Real concurrent parent-deletion vs dependent-creation tests using independent DB connections (proc_open + PDO lock barriers)
        $tmpDir = sys_get_temp_dir() . '/mdu_del_conc_' . uniqid('', true);
        mkdir($tmpDir, 0777, true);
        $workerScript = $tmpDir . '/del_worker.php';
        $workerBootstrap = file_exists(ROOT . '/tests/bootstrap_mdu.php')
            ? "require " . var_export(ROOT . '/tests/bootstrap_mdu.php', true) . ";\n"
            : "require " . var_export(ROOT . '/vendor/autoload.php', true) . ";\nrequire " . var_export(ROOT . '/config/bootstrap.php', true) . ";\n";
        file_put_contents($workerScript, "<?php\ndeclare(strict_types=1);\n" . $workerBootstrap . <<<'PHP'
use App\Service\Mdu\MduCloudService;
use App\Service\Mdu\MduDynamicClientService;
use App\Service\Mdu\MduNasService;
use App\Service\Mdu\MduPpskService;
use App\Service\Mdu\MduRealmService;
use App\Service\Mdu\RadiusRuntimeSyncInterface;
use Cake\Core\Configure;

$op = $argv[1];
$id = (int)$argv[2];
$payload = json_decode($argv[3], true);
$client = json_decode($argv[4], true);

Configure::write('Mdu.nas.disableRuntimeSync', false);
$mockSync = new class implements RadiusRuntimeSyncInterface {
    public function evictClient(string $ipAddress): array
    {
        return ['ok' => true, 'status' => 'evicted', 'alreadyAbsent' => false, 'exitCode' => 0, 'output' => ''];
    }
};
Configure::write('Mdu.nas.runtimeSyncInstance', $mockSync);

if ($op === 'delete_cloud') {
    $res = (new MduCloudService(null, new MduNasService(null, $mockSync)))->deleteCloud($id, $client);
} elseif ($op === 'delete_realm') {
    $res = (new MduRealmService())->deleteRealm($id, $client);
} elseif ($op === 'ensure_realm') {
    $res = (new MduRealmService())->ensureRealm($payload, $client);
} elseif ($op === 'register_nas') {
    $res = (new MduNasService(null, $mockSync))->registerNas($payload, $client);
} elseif ($op === 'register_dc') {
    $res = (new MduDynamicClientService())->registerDynamicClient($payload, $client);
} elseif ($op === 'ensure_ppsk') {
    $res = (new MduPpskService())->ensureActive($payload, $client);
} else {
    throw new \InvalidArgumentException('Unknown op: ' . $op);
}
echo json_encode($res);
PHP
        );

        $spawn = static function (string $op, int $id, array $payload, array $client) use ($workerScript) {
            $proc = proc_open(
                ['php', $workerScript, $op, (string)$id, json_encode($payload), json_encode($client)],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes
            );
            fclose($pipes[0]);
            return ['proc' => $proc, 'stdout' => $pipes[1], 'stderr' => $pipes[2]];
        };
        $collect = function (array $h): array {
            $out = stream_get_contents($h['stdout']);
            $err = stream_get_contents($h['stderr']);
            fclose($h['stdout']);
            fclose($h['stderr']);
            $code = proc_close($h['proc']);
            $this->assertSame(0, $code, $err . ' / ' . $out);
            return json_decode((string)$out, true);
        };
        $adminClient = ['id' => 'adm', 'scopes' => ['*'], 'cloudId' => null, 'realmId' => null];

        try {
            // (a) Concurrent deleteCloud vs ensureRealm when Cloud owns an ACTIVE MDU credential created before delete locks:
            //     deleteCloud MUST observe the newly-committed Realm+credential and return 409 MDU_ACTIVE_CREDENTIALS_EXIST;
            //     whereas plain Realm created first is cleanly cascaded by deleteCloud -> 200.
            $cRealmRace = $clouds->saveOrFail($clouds->newEntity(['name' => 'Conc-C-PlainCascade', 'external_entity_id' => 'conc-c-r1', 'description' => 'R']));
            $cRealmRaceId = (int)$cRealmRace->id;
            $pdo->beginTransaction();
            $pdo->prepare('SELECT id FROM clouds WHERE id = ? FOR UPDATE')->execute([$cRealmRaceId]);
            $wDelCloud = $spawn('delete_cloud', $cRealmRaceId, [], $adminClient);
            usleep(160000);
            $pdo->prepare("INSERT INTO realms (cloud_id, name, t_c_content, created, modified) VALUES (?, ?, '', NOW(), NOW())")
                ->execute([$cRealmRaceId, 'Conc-R-First-' . $cRealmRaceId]);
            $pdo->commit();
            $delCloudRes = $collect($wDelCloud);
            $this->assertSame(200, $delCloudRes['status']);
            $this->assertSame(1, $delCloudRes['body']['deletedRealmsCount']);
            $this->assertFalse($realms->exists(['cloud_id' => $cRealmRaceId]));

            // Reverse order: deleteCloud commits first -> ensureRealm MUST see 404 CLOUD_NOT_FOUND
            $cRealmDelFirst = $clouds->saveOrFail($clouds->newEntity(['name' => 'Conc-C-DelFirst', 'external_entity_id' => 'conc-c-r2', 'description' => 'R2']));
            $cRealmDelFirstId = (int)$cRealmDelFirst->id;
            $pdo->beginTransaction();
            $pdo->prepare('SELECT id FROM clouds WHERE id = ? FOR UPDATE')->execute([$cRealmDelFirstId]);
            $wEnsureRealm = $spawn('ensure_realm', 0, ['cloudId' => $cRealmDelFirstId, 'name' => 'Should-Fail-After-Del'], $adminClient);
            usleep(160000);
            $pdo->prepare('DELETE FROM clouds WHERE id = ?')->execute([$cRealmDelFirstId]);
            $pdo->commit();
            $ensureRealmRes = $collect($wEnsureRealm);
            $this->assertSame(404, $ensureRealmRes['status']);
            $this->assertSame('CLOUD_NOT_FOUND', $ensureRealmRes['body']['errorCode']);
            $this->assertSame(0, $realms->find()->where(['cloud_id' => $cRealmDelFirstId])->count());

            // (b) Concurrent deleteCloud vs registerNas & registerDynamicClient:
            //     deleteCloud commits first -> NAS / DC registration fails 404 with zero orphans!
            $cInfraDel = $clouds->saveOrFail($clouds->newEntity(['name' => 'Conc-C-Infra', 'external_entity_id' => 'conc-c-inf', 'description' => 'Inf']));
            $cInfraId = (int)$cInfraDel->id;
            $pdo->beginTransaction();
            $pdo->prepare('SELECT id FROM clouds WHERE id = ? FOR UPDATE')->execute([$cInfraId]);
            $wNasReg = $spawn('register_nas', 0, ['cloudId' => $cInfraId, 'name' => 'OrphanNas', 'publicIp' => '198.51.100.220', 'sharedSecret' => 'Sec220'], $adminClient);
            $wDcReg = $spawn('register_dc', 0, ['cloudId' => $cInfraId, 'name' => 'OrphanDC', 'nasIdentifier' => 'orphan-dc-220', 'availableForAll' => true], $adminClient);
            usleep(180000);
            $pdo->prepare('DELETE FROM clouds WHERE id = ?')->execute([$cInfraId]);
            $pdo->commit();
            $nasRegRes = $collect($wNasReg);
            $dcRegRes = $collect($wDcReg);
            $this->assertSame(404, $nasRegRes['status']);
            $this->assertSame(404, $dcRegRes['status']);
            $this->assertSame(0, $nasTable->find()->where(['cloud_id' => $cInfraId])->count());
            $this->assertSame(0, $dcTable->find()->where(['cloud_id' => $cInfraId])->count());

            // (c) Concurrent deleteRealm vs MduPpskService::ensureActive (real unassisted multi-worker race with valid gatewayPolicyEvidence):
            //     Strictly mutually exclusive invariant: either ensure_ppsk wins (201) & delete_realm blocks (409),
            //     OR delete_realm wins (200) & ensure_ppsk fails (422 REALM_NOT_FOUND) with ZERO orphaned credentials!
            $realmPpsk = $realms->saveOrFail($realms->newEntity(['cloud_id' => $this->cloud10Id, 'name' => 'Conc-R-PPSK', 't_c_content' => '']));
            $realmPpskId = (int)$realmPpsk->id;
            $rvTable = TableRegistry::getTableLocator()->get('RealmVlans');
            $rv = $rvTable->saveOrFail($rvTable->newEntity(['realm_id' => $realmPpskId, 'vlan' => 150, 'name' => 'VLAN-150', 'comment' => '']));
            $profilesTable = TableRegistry::getTableLocator()->get('Profiles');
            $prof = $profilesTable->saveOrFail($profilesTable->newEntity(['cloud_id' => $this->cloud10Id, 'name' => 'Conc-PPSK-Prof']));

            $ppskRacePayload = [
                'operationId' => 'op_conc_del_realm_1',
                'occupancyId' => 'occ_conc_del_realm_1',
                'accessGeneration' => 1,
                'billingResourceVersion' => 1,
                'accessValidUntil' => gmdate('Y-m-d\TH:i:s\Z', time() + 86400),
                'gatewayPolicyEvidence' => [
                    'applied' => true,
                    'policyRef' => 'gw-conc-1',
                    'appliedAt' => gmdate('Y-m-d\TH:i:s\Z'),
                    'isolationVerified' => true,
                ],
                'realmId' => $realmPpskId,
                'realmVlanId' => (int)$rv->id,
                'vlan' => 150,
                'profileId' => (int)$prof->id,
                'username' => 'conc_ppsk_user_1',
                'ppsk' => 'SuppliedPpsk!123',
            ];
            $wPpskRace = $spawn('ensure_ppsk', 0, $ppskRacePayload, $adminClient);
            $wDelRealmRace = $spawn('delete_realm', $realmPpskId, [], $adminClient);
            $resPpsk = $collect($wPpskRace);
            $resDelR = $collect($wDelRealmRace);
            $rExists = $realms->exists(['Realms.id' => $realmPpskId]);
            $credCount = $credsTable->find()->where(['realm_id' => $realmPpskId])->count();
            if ($resPpsk['status'] === 201 && $resDelR['status'] === 409) {
                $this->assertTrue($rExists);
                $this->assertSame(1, $credCount);
                $this->assertSame('MDU_ACTIVE_CREDENTIALS_EXIST', $resDelR['body']['errorCode']);
            } elseif ($resDelR['status'] === 200 && $resPpsk['status'] === 422) {
                $this->assertFalse($rExists);
                $this->assertSame(0, $credCount);
                $this->assertSame('REALM_NOT_FOUND', $resPpsk['body']['errorCode']);
                $this->assertSame(0, $fencesTable->find()->where(['realm_id' => $realmPpskId])->count());
                $this->assertSame(0, $puTable->find()->where(['realm_id' => $realmPpskId])->count());
            } else {
                $this->fail(sprintf('Unexpected PPSK/deleteRealm race outcome: ppsk=%d del=%d', $resPpsk['status'], $resDelR['status']));
            }

            // (d) Concurrent deleteRealm vs Dynamic Client cross-Cloud Realm association:
            //     deleteRealm wins -> registerDynamicClient returns 422 REALM_NOT_FOUND, zero orphans!
            $cCross = $clouds->saveOrFail($clouds->newEntity(['name' => 'Conc-Cross-C20', 'external_entity_id' => 'conc-xc-20', 'description' => 'XC']));
            $rCross = $realms->saveOrFail($realms->newEntity(['cloud_id' => (int)$cCross->id, 'name' => 'Conc-Cross-Realm', 't_c_content' => '']));
            $rCrossId = (int)$rCross->id;
            $pdo->beginTransaction();
            $pdo->prepare('SELECT id FROM realms WHERE id = ? FOR UPDATE')->execute([$rCrossId]);
            $wDcCross = $spawn('register_dc', 0, [
                'cloudId' => $this->cloud10Id,
                'name' => 'Orphan-Cross-DC',
                'nasIdentifier' => 'orphan-xc-01',
                'realmIds' => [$rCrossId],
            ], $adminClient);
            usleep(180000);
            $pdo->prepare('DELETE FROM realms WHERE id = ?')->execute([$rCrossId]);
            $pdo->commit();
            $dcCrossRes = $collect($wDcCross);
            $this->assertSame(422, $dcCrossRes['status']);
            $this->assertSame('REALM_NOT_FOUND', $dcCrossRes['body']['errorCode']);
            $this->assertSame(0, $dcrTable->find()->where(['realm_id' => $rCrossId])->count());
            $this->assertSame(0, $dcTable->find()->where(['nasidentifier' => 'orphan-xc-01'])->count());

            // (e) Real multi-worker race where neither holds a test barrier: ensure_realm vs delete_cloud
            $cRaceAuto = $clouds->saveOrFail($clouds->newEntity(['name' => 'Conc-Auto-Race', 'external_entity_id' => 'conc-auto-1', 'description' => 'Auto']));
            $cRaceAutoId = (int)$cRaceAuto->id;
            $wa = $spawn('ensure_realm', 0, ['cloudId' => $cRaceAutoId, 'name' => 'AutoRace-Realm'], $adminClient);
            $wb = $spawn('delete_cloud', $cRaceAutoId, [], $adminClient);
            $ra = $collect($wa);
            $rb = $collect($wb);
            $cloudStillExists = $clouds->exists(['Clouds.id' => $cRaceAutoId]);
            $realmCreated = $realms->exists(['Realms.cloud_id' => $cRaceAutoId]);
            $this->assertFalse(!$cloudStillExists && $realmCreated, 'Orphaned Realm created for deleted Cloud!');
            if ($ra['status'] === 201 && $rb['status'] === 200) {
                // ensure_realm won first, then delete_cloud cleanly cascaded BOTH Cloud & Realm
                $this->assertFalse($cloudStillExists);
                $this->assertFalse($realmCreated);
                $this->assertSame(1, $rb['body']['deletedRealmsCount']);
            } elseif ($rb['status'] === 200 && $ra['status'] === 404) {
                $this->assertFalse($cloudStillExists);
                $this->assertFalse($realmCreated);
            } else {
                $this->fail(sprintf('Unexpected outcome ensure=%d delete=%d', $ra['status'], $rb['status']));
            }

            // (f) Concurrent double delete_cloud on same Cloud: exactly one 200, one 404, zero crashes
            $cDoubleDel = $clouds->saveOrFail($clouds->newEntity(['name' => 'Conc-Double-Del', 'external_entity_id' => 'conc-dd-1', 'description' => 'DD']));
            $cDoubleDelId = (int)$cDoubleDel->id;
            $wd1 = $spawn('delete_cloud', $cDoubleDelId, [], $adminClient);
            $wd2 = $spawn('delete_cloud', $cDoubleDelId, [], $adminClient);
            $rd1 = $collect($wd1);
            $rd2 = $collect($wd2);
            $statuses = [$rd1['status'], $rd2['status']];
            sort($statuses);
            $this->assertSame([200, 404], $statuses);
            $this->assertFalse($clouds->exists(['id' => $cDoubleDelId]));

            // (g) Concurrent deletion of the final two Realm associations must
            // serialize on the Dynamic Client and leave it fail-closed.
            $rFinalA = $realms->saveOrFail($realms->newEntity([
                'cloud_id' => $this->cloud10Id,
                'name' => 'Conc-Final-A-' . uniqid(),
                't_c_content' => '',
            ]));
            $rFinalB = $realms->saveOrFail($realms->newEntity([
                'cloud_id' => $this->cloud10Id,
                'name' => 'Conc-Final-B-' . uniqid(),
                't_c_content' => '',
            ]));
            $dcFinal = $dcTable->saveOrFail($dcTable->newEntity([
                'cloud_id' => $this->cloud10Id,
                'name' => 'Conc-Final-DC-' . uniqid(),
                'nasidentifier' => 'conc-final-' . bin2hex(random_bytes(6)),
                'active' => 1,
                'type' => 'private_psk',
            ]));
            $dcrTable->saveOrFail($dcrTable->newEntity([
                'dynamic_client_id' => (int)$dcFinal->id,
                'realm_id' => (int)$rFinalA->id,
            ]));
            $dcrTable->saveOrFail($dcrTable->newEntity([
                'dynamic_client_id' => (int)$dcFinal->id,
                'realm_id' => (int)$rFinalB->id,
            ]));

            $wFinalA = $spawn('delete_realm', (int)$rFinalA->id, [], $adminClient);
            $wFinalB = $spawn('delete_realm', (int)$rFinalB->id, [], $adminClient);
            $resFinalA = $collect($wFinalA);
            $resFinalB = $collect($wFinalB);
            $this->assertSame(200, $resFinalA['status']);
            $this->assertSame(200, $resFinalB['status']);
            $this->assertSame(0, $dcrTable->find()->where(['dynamic_client_id' => (int)$dcFinal->id])->count());
            $this->assertSame(0, (int)$dcTable->get((int)$dcFinal->id)->active);
        } finally {
            @unlink($workerScript);
            @rmdir($tmpDir);
        }
    }
}
