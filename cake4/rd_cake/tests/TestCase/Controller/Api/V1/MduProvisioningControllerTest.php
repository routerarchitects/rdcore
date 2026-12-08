<?php
declare(strict_types=1);

namespace App\Test\TestCase\Controller\Api\V1;

use App\Service\Mdu\RadiusDisconnectExecutor;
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
        Configure::write('Mdu.trustForwardedProto', true);
        Configure::write('Mdu.nas.disableRuntimeSync', true);

        $conn = ConnectionManager::get('default');
        foreach ([
            'mdu_revocation_targets',
            'mdu_revocation_operations',
            'mdu_ppsk_operations',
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

    private function authHeaders(string $token): array
    {
        return [
            'Authorization' => 'Bearer ' . $token,
            'X-Forwarded-Proto' => 'https',
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
        ];
    }

    public function testPpskWildcardTokenCannotProvisionInfrastructure(): void
    {
        $this->configRequest(['headers' => $this->authHeaders($this->ppskWildcardToken)]);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-unauth-1',
            'name' => 'Blocked Cloud',
        ]));
        $this->assertResponseCode(403);
        $body = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('INSUFFICIENT_SCOPE', $body['errorCode']);

        $this->configRequest(['headers' => $this->authHeaders($this->ppskWildcardToken)]);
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
        $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-new-2',
            'name' => 'Other Cloud',
        ]));
        $this->assertResponseCode(403);
        $body = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('FORBIDDEN_CLOUD_SCOPE', $body['errorCode']);

        // Realm-pinned token cannot access cloud-level operations
        $this->configRequest(['headers' => $this->authHeaders($this->realmPinnedToken)]);
        $this->get('/api/v1/mdu/clouds/' . $this->cloud10Id);
        $this->assertResponseCode(403);
        $body2 = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('FORBIDDEN_REALM_SCOPE', $body2['errorCode']);
    }

    public function testCloudEnsureIdempotencyUpdateAndDependencyProtection(): void
    {
        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-uuid-001',
            'name' => 'Property-A',
        ]));
        $this->assertResponseCode(201);
        $first = json_decode((string)$this->_response->getBody(), true);
        $this->assertTrue($first['created']);
        $cloudId = (int)$first['cloudId'];

        // Replay with same externalEntityId even if name differs -> idempotent reuse
        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-uuid-001',
            'name' => 'Property-A-Renamed',
        ]));
        $this->assertResponseCode(200);
        $replay = json_decode((string)$this->_response->getBody(), true);
        $this->assertFalse($replay['created']);
        $this->assertSame($cloudId, (int)$replay['cloudId']);

        // Retrieve by external ID
        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->get('/api/v1/mdu/clouds/by-external/entity-uuid-001');
        $this->assertResponseCode(200);

        // Update name via PATCH
        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->patch('/api/v1/mdu/clouds/' . $cloudId, json_encode(['name' => 'Property-A-Updated']));
        $this->assertResponseCode(200);
        $upd = json_decode((string)$this->_response->getBody(), true);
        $this->assertSame('Property-A-Updated', $upd['name']);

        // Add dependent Realm -> DELETE Cloud must return 409
        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->post('/api/v1/mdu/realms/ensure', json_encode([
            'cloudId' => $cloudId,
            'name' => 'Residents',
            'externalReference' => 'ssid-cfg-001',
        ]));
        $this->assertResponseCode(201);
        $realmBody = json_decode((string)$this->_response->getBody(), true);

        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->delete('/api/v1/mdu/clouds/' . $cloudId);
        $this->assertResponseCode(409);

        // Delete Realm then Cloud succeeds
        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->delete('/api/v1/mdu/realms/' . $realmBody['realmId']);
        $this->assertResponseCode(200);

        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->delete('/api/v1/mdu/clouds/' . $cloudId);
        $this->assertResponseCode(200);
    }

    public function testRealmIdempotencyPrerequisitesAndDynamicClientAtomicity(): void
    {
        // Automatic Realm creation with SSID, VLAN, and default Profile
        $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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
        $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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
        $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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
        $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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
        $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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
        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-uuid-002',
            'name' => 'Property-B',
        ]));
        $this->assertResponseCode(201);
        $cloud20 = json_decode((string)$this->_response->getBody(), true);

        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
            'name' => 'AP-Dup',
            'nasIdentifier' => 'ap001-ssid01',
            'cloudId' => (int)$cloud20['cloudId'],
            'realmIds' => [$realmId],
            'type' => 'private_psk',
        ]));
        $this->assertResponseCode(409);

        // Realm still referenced by DynamicClient cannot be deleted -> 409
        $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
        $this->delete('/api/v1/mdu/realms/' . $realmId);
        $this->assertResponseCode(409);
    }

    public function testNasRegistrationConflictSecretHidingAndOwprovRevocationEndpoint(): void
    {
        $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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
        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->post('/api/v1/mdu/clouds/ensure', json_encode([
            'externalEntityId' => 'entity-uuid-conflict',
            'name' => 'Property-Conflict',
        ]));
        $cloud2 = json_decode((string)$this->_response->getBody(), true);

        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
        $this->post('/api/v1/mdu/nas/register', json_encode([
            'cloudId' => (int)$cloud2['cloudId'],
            'name' => 'Property-Conflict',
            'publicIp' => '203.0.113.10',
            'sharedSecret' => 'OtherSecret',
        ]));
        $this->assertResponseCode(409);

        // Verify RadiusDisconnectExecutor prefers OWPROV_DISCONNECT for private_psk behind shared NAT IP
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dcTable->saveOrFail($dcTable->newEntity([
            'cloud_id' => $this->cloud10Id,
            'name' => 'AP-NAT-1',
            'nasidentifier' => 'ap-nat-01',
            'active' => 1,
            'type' => 'private_psk',
        ]));

        Configure::write('Mdu.revocation.owprovBaseUrl', 'https://owprov.example.test');
        $executor = new RadiusDisconnectExecutor();
        $endpoint = $executor->resolveEndpoint([
            'nasidentifier' => 'ap-nat-01',
            'nasipaddress' => '203.0.113.10',
            'operator_name' => '',
        ]);
        $this->assertTrue($endpoint['reachable']);
        $this->assertSame('OWPROV_DISCONNECT', $endpoint['deliveryMethod']);
        $this->assertSame('ap-nat-01', $endpoint['details']['nasidentifier']);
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
        $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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

        // 2. Inject failure during syncRealms -> MUST NOT return 200 false success and MUST roll back name/type change
        $dcrTable = TableRegistry::getTableLocator()->get('DynamicClientRealms');
        $realmFailListener = function () {
            throw new \RuntimeException('Simulated Realm sync failure');
        };
        $dcrTable->getEventManager()->on('Model.beforeSave', $realmFailListener);
        try {
            $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
            $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
                'name' => 'AP-RD02-ShouldRollback',
                'nasIdentifier' => 'ap-rd02-01',
                'cloudId' => $this->cloud10Id,
                'realmIds' => [(int)$realm2->id],
                'active' => false,
                'type' => 'private_psk',
            ]));
            $this->assertResponseCode(500);
            $errBody = json_decode((string)$this->_response->getBody(), true);
            $this->assertFalse($errBody['success']);
            $this->assertSame('DYNAMIC_CLIENT_REGISTER_FAILED', $errBody['errorCode']);
        } finally {
            $dcrTable->getEventManager()->off('Model.beforeSave', $realmFailListener);
        }

        // Verify previous configuration was untouched (transaction rolled back cleanly)
        $dc = TableRegistry::getTableLocator()->get('DynamicClients')
            ->find()->where(['nasidentifier' => 'ap-rd02-01'])->firstOrFail();
        $this->assertSame('AP-RD02-Init', (string)$dc->name);
        $this->assertSame(1, (int)$dc->active);
        $savedRealms = $dcrTable->find()->where(['dynamic_client_id' => $dc->id])->all()->extract('realm_id')->toList();
        $this->assertSame([(int)$realm->id], array_map('intval', $savedRealms));

        // 3. Inject failure during syncPpskSettings on BOTH existing and brand-new clients -> full rollback & 500
        $dcsTable = TableRegistry::getTableLocator()->get('DynamicClientSettings');
        $settingsFailListener = function () {
            throw new \PDOException('Simulated PPSK settings failure');
        };
        $dcsTable->getEventManager()->on('Model.beforeSave', $settingsFailListener);
        try {
            $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
            $this->post('/api/v1/mdu/dynamic-clients/register', json_encode([
                'name' => 'AP-RD02-SettingsFailExisting',
                'nasIdentifier' => 'ap-rd02-01',
                'cloudId' => $this->cloud10Id,
                'realmIds' => [(int)$realm->id],
                'ppskDefaultVlan' => '202',
            ]));
            $this->assertResponseCode(500);

            $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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
        $this->configRequest(['headers' => $this->authHeaders($this->adminProvToken)]);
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
        $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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
            $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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
            $this->configRequest(['headers' => $this->authHeaders($this->cloud10Token)]);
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
}
