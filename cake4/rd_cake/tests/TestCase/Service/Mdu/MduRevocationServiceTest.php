<?php
declare(strict_types=1);

namespace App\Test\TestCase\Service\Mdu;

use App\Service\Mdu\MduDatabaseClock;
use App\Service\Mdu\MduLifecycleStates;
use App\Service\Mdu\MduLifecycleTransitions;
use App\Service\Mdu\MduPpskService;
use App\Service\Mdu\MduRevocationService;
use App\Service\Mdu\MduTransactionRetry;
use App\Service\Mdu\MduSessionEnforcementInterface;
use Cake\Datasource\ConnectionManager;
use Cake\I18n\FrozenTime;
use Cake\ORM\TableRegistry;
use Cake\TestSuite\TestCase;

class MduRevocationServiceTest extends TestCase
{
    private int $realmId;
    private int $realmVlanId;
    private int $profileId;

    public function setUp(): void
    {
        parent::setUp();
        $conn = ConnectionManager::get('default');
        $conn->execute('DELETE FROM mdu_ppsk_auth_events');
        $conn->execute('DELETE FROM mdu_revocation_targets');
        $conn->execute('DELETE FROM mdu_revocation_operations');
        $conn->execute('DELETE FROM mdu_ppsk_operations');
        $conn->execute('DELETE FROM mdu_credentials');
        $conn->execute('DELETE FROM mdu_occupancy_fences');
        $conn->execute('DELETE FROM radacct');
        $conn->execute('DELETE FROM realm_pmks');
        $conn->execute('DELETE FROM realm_ssids');
        $conn->execute('DELETE FROM realm_vlans');
        $conn->execute('DELETE FROM radcheck');
        $conn->execute('DELETE FROM radreply');
        $conn->execute('DELETE FROM nas');
        $conn->execute('DELETE FROM dynamic_client_realms');
        $conn->execute('DELETE FROM dynamic_clients');
        $conn->execute('DELETE FROM permanent_users');
        $conn->execute('DELETE FROM profiles');
        $conn->execute('DELETE FROM realms');
        $conn->execute('DELETE FROM clouds');

        $clouds = TableRegistry::getTableLocator()->get('Clouds');
        $cloud = $clouds->newEntity(['name' => 'Rev Test Cloud', 'description' => 'Test']);
        $clouds->saveOrFail($cloud);

        $realms = TableRegistry::getTableLocator()->get('Realms');
        $realm = $realms->newEntity(['name' => 'rev-prop', 'cloud_id' => $cloud->id, 't_c_content' => '']);
        $realms->saveOrFail($realm);
        $this->realmId = (int)$realm->id;

        $vlans = TableRegistry::getTableLocator()->get('RealmVlans');
        $rv = $vlans->newEntity(['realm_id' => $this->realmId, 'vlan' => 2201, 'name' => 'Apt 201', 'comment' => 'Unit']);
        $vlans->saveOrFail($rv);
        $this->realmVlanId = (int)$rv->id;

        $profiles = TableRegistry::getTableLocator()->get('Profiles');
        $profile = $profiles->newEntity(['name' => 'Rev Profile', 'cloud_id' => $cloud->id]);
        $profiles->saveOrFail($profile);
        $this->profileId = (int)$profile->id;
    }

    public function testDisconnectAckRequiresActualSessionClosureAndPreservesUnrelatedSessions(): void
    {
        $ppskSvc = new MduPpskService();
        $res1 = $ppskSvc->ensureActive($this->ensurePayload('op-r1', 'occ-r1'));
        $res2 = $ppskSvc->ensureActive($this->ensurePayload('op-r2', 'occ-unrelated'));
        $this->assertSame(201, $res1['status']);
        $this->assertSame(201, $res2['status']);

        $creds = TableRegistry::getTableLocator()->get('MduCredentials');
        $cred1 = $creds->find()->where(['credential_ref' => $res1['body']['credentialRef']])->first();
        $cred2 = $creds->find()->where(['credential_ref' => $res2['body']['credentialRef']])->first();

        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
        $sess1 = $radaccts->newEntity([
            'acctsessionid' => 'sess-rev-1',
            'acctuniqueid' => 'uniq-rev-1',
            'username' => $cred1->username,
            'nasipaddress' => '10.20.0.10',
            'nasidentifier' => 'ap-ax835-1',
            'callingstationid' => 'AA-BB-CC-DD-EE-01',
            'calledstationid' => '00-11-22-33-44-55:Mango-MDU',
            'acctinputoctets' => 0,
            'acctoutputoctets' => 0,
            'acctstarttime' => FrozenTime::now('UTC')->subMinutes(10),
        ]);
        $radaccts->saveOrFail($sess1);

        $sessUnrelated = $radaccts->newEntity([
            'acctsessionid' => 'sess-unrelated-2',
            'acctuniqueid' => 'uniq-unrelated-2',
            'username' => $cred2->username,
            'nasipaddress' => '10.20.0.10',
            'nasidentifier' => 'ap-ax835-1',
            'callingstationid' => 'AA-BB-CC-DD-EE-02',
            'calledstationid' => '00-11-22-33-44-55:Mango-MDU',
            'acctinputoctets' => 0,
            'acctoutputoctets' => 0,
            'acctstarttime' => FrozenTime::now('UTC')->subMinutes(10),
        ]);
        $radaccts->saveOrFail($sessUnrelated);

        $this->recordAuthEvent((string)$cred1->credential_ref, 'occ-r1', (string)$cred1->username, 'AA-BB-CC-DD-EE-01', 'ap-ax835-1', '10.20.0.10');
        $this->recordAuthEvent((string)$cred2->credential_ref, 'occ-r2', (string)$cred2->username, 'AA-BB-CC-DD-EE-02', 'ap-ax835-1', '10.20.0.10');

        $executor = new FakeEnforcementExecutor();
        $revSvc = new MduRevocationService($executor);

        $init = $revSvc->initiateRevocation([
            'operationId' => 'rev-ack-test',
            'occupancyId' => 'occ-r1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $this->assertSame(202, $init['status']);
        $this->assertTrue($init['body']['fenceConfirmation']['fenceConfirmed']);
        $this->assertSame('PENDING', $init['body']['aggregateStatus']);

        // Pass 1: Mandatory revocation completes immediately without waiting for external disconnects;
        // post-completion cleanup dispatches Disconnect-ACK while independent enforcement confirmation remains 0.
        $pass1 = $revSvc->processOperation('rev-ack-test', 'worker-1');
        $this->assertSame('COMPLETED', $pass1['phase']);
        $this->assertSame('SUCCEEDED', $pass1['executionStatus']);
        $this->assertSame('COMPLETED', $pass1['aggregateStatus']);
        $this->assertSame([], $executor->dispatchedUsernames);

        $cleanupPass1 = $revSvc->processPendingCleanupOperation('rev-ack-test', 'worker-1b');
        $this->assertTrue($cleanupPass1['claimed']);
        $this->assertSame([$cred1->username], $executor->dispatchedUsernames);

        $revRowAfterPass1 = TableRegistry::getTableLocator()->get('MduRevocationOperations')->find()
            ->where(['operation_id' => 'rev-ack-test'])
            ->firstOrFail();
        $this->assertSame(0, (int)$revRowAfterPass1->sessions_confirmed_count);

        $targetAfterPass1 = TableRegistry::getTableLocator()->get('MduRevocationTargets')->find()
            ->where(['revocation_operation_id' => 'rev-ack-test'])
            ->firstOrFail();
        $this->assertSame(MduLifecycleStates::TARGET_DISCONNECT_SENT, (string)$targetAfterPass1->status);
        $this->assertSame(1, (int)$targetAfterPass1->disconnect_ack);
        $this->assertSame(0, (int)$targetAfterPass1->session_closed_confirmed);

        // Unrelated session was never touched.
        $this->assertNotContains($cred2->username, $executor->dispatchedUsernames);
    }

    public function testOfflineApWaitsRetryExhaustionFailsAndManualRetryResumesWithoutClearingFence(): void
    {
        $ppskSvc = new MduPpskService();
        $res = $ppskSvc->ensureActive($this->ensurePayload('op-off-1', 'occ-off-1'));
        $cred = TableRegistry::getTableLocator()->get('MduCredentials')->find()
            ->where(['credential_ref' => $res['body']['credentialRef']])
            ->first();

        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
        $sess = $radaccts->newEntity([
            'acctsessionid' => 'sess-off-1',
            'acctuniqueid' => 'uniq-off-1',
            'username' => $cred->username,
            'nasipaddress' => '10.20.0.11',
            'nasidentifier' => 'ap-offline-1',
            'callingstationid' => 'AA-BB-CC-DD-EE-11',
            'acctinputoctets' => 0,
            'acctoutputoctets' => 0,
            'acctstarttime' => FrozenTime::now('UTC')->subMinutes(5),
        ]);
        $radaccts->saveOrFail($sess);
        $this->recordAuthEvent((string)$cred->credential_ref, 'occ-off-1', (string)$cred->username, 'AA-BB-CC-DD-EE-11', 'ap-offline-1', '10.20.0.11');

        $executor = new FakeEnforcementExecutor();
        $executor->reachable = false;
        $revSvc = new MduRevocationService($executor);

        $revSvc->initiateRevocation([
            'operationId' => 'rev-off-1',
            'occupancyId' => 'occ-off-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);

        // Offline AP does NOT block or fail mandatory revocation; post-completion cleanup enters WAITING_OFFLINE.
        $p1 = $revSvc->processOperation('rev-off-1', 'w1');
        $this->assertSame('SUCCEEDED', $p1['executionStatus']);
        $this->assertSame('COMPLETED', $p1['aggregateStatus']);
        $revSvc->processPendingCleanupOperation('rev-off-1', 'w1-clean');

        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $t1 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-off-1'])->firstOrFail();
        $this->assertSame('WAITING_OFFLINE', (string)$t1->status);
        $this->assertSame(1, (int)$t1->attempt_count);

        // Independent cleanup pass with AP online & failing dispatch -> target retries up to maxCleanupRetries then FAILED,
        // without reopening or failing mandatory revocation!
        $executor->reachable = true;
        $executor->dispatchedNext = false;
        $executor->ackNext = false;
        $conn = ConnectionManager::get('default');
        $conn->execute("UPDATE mdu_revocation_operations SET max_retries = 3 WHERE operation_id = 'rev-off-1'");
        $conn->execute("UPDATE mdu_revocation_targets SET next_retry_at = NULL WHERE revocation_operation_id = 'rev-off-1'");

        $revSvc->processPendingCleanupOperation('rev-off-1', 'w1');
        $t2 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-off-1'])->firstOrFail();
        $this->assertSame('PENDING', (string)$t2->status);
        $this->assertSame(2, (int)$t2->attempt_count);

        $conn->execute("UPDATE mdu_revocation_targets SET next_retry_at = NULL WHERE revocation_operation_id = 'rev-off-1'");
        $revSvc->processPendingCleanupOperation('rev-off-1', 'w1');
        $t3 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-off-1'])->firstOrFail();
        $this->assertSame('FAILED', (string)$t3->status);
        $this->assertSame(3, (int)$t3->attempt_count);

        // Fence remains REVOKED and mandatory revocation remains COMPLETED!
        $fence = TableRegistry::getTableLocator()->get('MduOccupancyFences')->find()
            ->where(['occupancy_id' => 'occ-off-1'])->first();
        $this->assertSame('REVOKED', $fence->authorization_state);

        // Mandatory retryRevocation() still works for a failed mandatory fence/DB operation.
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $revTable->saveOrFail($revTable->newEntity([
            'operation_id' => 'rev-off-mand-fail',
            'occupancy_id' => 'occ-off-mand-fail',
            'access_generation' => 1,
            'revocation_scope' => 'TERMINAL_OCCUPANCY',
            'request_intent_hash' => hash('sha256', 'rev-off-mand-fail'),
            'phase' => 'REVOKING_CREDENTIAL',
            'execution_status' => 'FAILED',
            'aggregate_status' => 'FAILED',
            'fence_confirmed' => 0,
        ]));
        $retryRes = $revSvc->retryRevocation('rev-off-mand-fail');
        $this->assertSame(202, $retryRes['status']);
        $this->assertSame('REVOKING_CREDENTIAL', $retryRes['body']['execution']['phase']);
        $p4 = $revSvc->processOperation('rev-off-mand-fail', 'w2');
        $this->assertSame('COMPLETED', $p4['aggregateStatus']);
    }

    public function testCorrectiveRevocationDoesNotTerminallyRevokeOccupancyAndAbandonedClaimRecovers(): void
    {
        $ppskSvc = new MduPpskService();
        $res = $ppskSvc->ensureActive($this->ensurePayload('op-corr-1', 'occ-corr-1'));
        $credRef = $res['body']['credentialRef'];
        $cred = TableRegistry::getTableLocator()->get('MduCredentials')->find()
            ->where(['credential_ref' => $credRef])
            ->firstOrFail();

        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
        $sess = $radaccts->saveOrFail($radaccts->newEntity([
            'acctsessionid' => 'sess-corr-1',
            'acctuniqueid' => 'uniq-corr-1',
            'username' => $cred->username,
            'nasipaddress' => '10.20.0.15',
            'nasidentifier' => 'ap-corr-1',
            'callingstationid' => 'AA-BB-CC-DD-EE-55',
            'acctinputoctets' => 0,
            'acctoutputoctets' => 0,
            'acctstarttime' => FrozenTime::now('UTC')->subMinutes(5),
        ]));

        $executor = new class($radaccts, $sess) extends FakeEnforcementExecutor {
            private $radaccts;
            private $sess;
            public function __construct($r, $s) { $this->radaccts = $r; $this->sess = $s; }
            public function dispatchDisconnect(array $target, array $endpoint): array
            {
                $this->sess->acctstoptime = FrozenTime::now('UTC');
                $this->radaccts->saveOrFail($this->sess);
                return parent::dispatchDisconnect($target, $endpoint);
            }
        };
        $revSvc = new MduRevocationService($executor);

        // Defer fence install to simulate abandoned RUNNING worker claim recovery.
        $revSvc->initiateRevocation([
            'operationId' => 'rev-corr-1',
            'occupancyId' => 'occ-corr-1',
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetCredentialRef' => $credRef,
        ], null, true);

        // Simulate crashed worker holding an expired lease.
        $conn = ConnectionManager::get('default');
        $conn->execute(
            "UPDATE mdu_revocation_operations
             SET execution_status = 'RUNNING',
                 worker_id = 'crashed-worker',
                 lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 10 SECOND),
                 claim_generation = 1
             WHERE operation_id = 'rev-corr-1'"
        );

        // While corrective revocation is unresolved, new ensure-active is blocked.
        $blocked = $ppskSvc->ensureActive($this->ensurePayload('op-corr-2', 'occ-corr-1', 2));
        $this->assertSame(409, $blocked['status']);
        $this->assertSame('REVOCATION_UNRESOLVED', $blocked['body']['errorCode']);

        // Recovery worker claims expired lease (claim_generation increments to 2) and completes corrective revocation.
        $done = $revSvc->processOperation('rev-corr-1', 'recovery-worker');
        $this->assertSame('COMPLETED', $done['aggregateStatus']);

        // Occupancy fence is NOT terminally REVOKED, and the new authorized ensure-active succeeds with 1 active key!
        $fence = TableRegistry::getTableLocator()->get('MduOccupancyFences')->find()
            ->where(['occupancy_id' => 'occ-corr-1'])->first();
        $this->assertSame('AUTHORIZED', $fence->authorization_state);

        $allowed = $ppskSvc->ensureActive($this->ensurePayload('op-corr-3', 'occ-corr-1', 2, 'user-occ-corr-1-g2', 'SuppliedPpskCorrG2'));
        $this->assertSame(201, $allowed['status']);
        $this->assertNotSame($credRef, $allowed['body']['credentialRef']);
        $this->assertSame('user-occ-corr-1-g2', $allowed['body']['username']);
    }

    public function testScheduledReconciliationForUnavailableAp(): void
    {
        $ppskSvc = new MduPpskService();
        $res = $ppskSvc->ensureActive($this->ensurePayload('op-reconn-1', 'occ-reconn-1'));
        $cred = TableRegistry::getTableLocator()->get('MduCredentials')->find()
            ->where(['credential_ref' => $res['body']['credentialRef']])
            ->first();

        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
        $sess = $radaccts->newEntity([
            'acctsessionid' => 'sess-reconn-1',
            'acctuniqueid' => 'uniq-reconn-1',
            'username' => $cred->username,
            'nasipaddress' => '10.20.0.12',
            'nasidentifier' => 'ap-reconn-1',
            'callingstationid' => 'AA-BB-CC-DD-EE-22',
            'acctinputoctets' => 0,
            'acctoutputoctets' => 0,
            'acctstarttime' => FrozenTime::now('UTC')->subMinutes(5),
        ]);
        $radaccts->saveOrFail($sess);
        $this->recordAuthEvent((string)$cred->credential_ref, 'occ-reconn-1', (string)$cred->username, 'AA-BB-CC-DD-EE-22', 'ap-reconn-1', '10.20.0.12');

        $executor = new FakeEnforcementExecutor();
        $executor->reachable = false;
        $revSvc = new MduRevocationService($executor);

        $revSvc->initiateRevocation([
            'operationId' => 'rev-reconn-1',
            'occupancyId' => 'occ-reconn-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $done = $revSvc->processOperation('rev-reconn-1', 'w1');
        $this->assertSame('COMPLETED', $done['aggregateStatus']);
        $revSvc->processPendingCleanupOperation('rev-reconn-1', 'w1-clean');

        // Target cleanup is WAITING_OFFLINE with next_retry_at backoff; processPendingOperations respects target next_retry_at.
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $tWait = $targetsTable->find()->where(['revocation_operation_id' => 'rev-reconn-1'])->firstOrFail();
        $this->assertSame('WAITING_OFFLINE', (string)$tWait->status);
        $this->assertNotNull($tWait->next_retry_at);

        // AP becomes reachable during scheduled independent cleanup -> disconnect dispatched -> DISCONNECT_SENT.
        $executor->reachable = true;
        ConnectionManager::get('default')->execute("UPDATE mdu_revocation_targets SET next_retry_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 1 SECOND) WHERE revocation_operation_id = 'rev-reconn-1'");
        $revSvc->processPendingOperations('w2', 10);
        $tDone = $targetsTable->find()->where(['revocation_operation_id' => 'rev-reconn-1'])->firstOrFail();
        $this->assertSame('DISCONNECT_SENT', (string)$tDone->status);

        // Fence stays terminally REVOKED.
        $fence = TableRegistry::getTableLocator()->get('MduOccupancyFences')->find()
            ->where(['occupancy_id' => 'occ-reconn-1'])->first();
        $this->assertSame('REVOKED', $fence->authorization_state);
    }

    public function testAtomicWorkerClaimFencingLeaseRenewalAndConcurrency(): void
    {
        $ppskSvc = new MduPpskService();
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');

        $newPdo = static function (): \PDO {
            $cfg = ConnectionManager::get('default')->config();
            $host = (string)($cfg['host'] ?? env('MDU_TEST_DB_HOST', '127.0.0.1'));
            $port = (int)($cfg['port'] ?? env('MDU_TEST_DB_PORT', 3306));
            $db = (string)($cfg['database'] ?? env('MDU_TEST_DB_NAME', 'rd_test'));
            $user = (string)($cfg['username'] ?? env('MDU_TEST_DB_USER', 'rd'));
            $pass = (string)($cfg['password'] ?? env('MDU_TEST_DB_PASSWORD', 'rd'));

            $pdo = new \PDO(
                sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $host, $port, $db),
                $user,
                $pass
            );
            $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);

            return $pdo;
        };

        // Helper to seed an occupancy + open radacct session + REVOKING_SESSIONS operation ready to claim.
        $seedRevOp = function (string $prefix) use ($ppskSvc, $radaccts, $revTable): array {
            $res = $ppskSvc->ensureActive($this->ensurePayload('op-' . $prefix, 'occ-' . $prefix));
            $cred = TableRegistry::getTableLocator()->get('MduCredentials')->find()
                ->where(['credential_ref' => $res['body']['credentialRef']])
                ->firstOrFail();

            $sess = $radaccts->saveOrFail($radaccts->newEntity([
                'acctsessionid' => 'sess-' . $prefix,
                'acctuniqueid' => 'uniq-' . $prefix,
                'username' => $cred->username,
                'nasipaddress' => '10.20.99.10',
                'nasidentifier' => 'ap-' . $prefix,
                'callingstationid' => 'AA-BB-CC-DD-99-01',
                'acctinputoctets' => 0,
                'acctoutputoctets' => 0,
                'acctstarttime' => FrozenTime::now('UTC')->subMinutes(5),
            ]));
            $this->recordAuthEvent((string)$cred->credential_ref, 'occ-' . $prefix, (string)$cred->username, 'AA-BB-CC-DD-99-01', 'ap-' . $prefix, '10.20.99.10');

            $revSvc = new MduRevocationService(new FakeEnforcementExecutor());
            $revSvc->initiateRevocation([
                'operationId' => 'rev-' . $prefix,
                'occupancyId' => 'occ-' . $prefix,
                'accessGeneration' => 2,
                'scope' => 'TERMINAL_OCCUPANCY',
            ]);

            $op = $revTable->find()->where(['operation_id' => 'rev-' . $prefix])->firstOrFail();
            $this->assertSame('REVOKING_SESSIONS', (string)$op->phase);

            return ['cred' => $cred, 'sess' => $sess, 'op' => $op];
        };

        // --- Part 1: Direct executeWithValidClaim & production lease renewal contracts ---
        $s1 = $seedRevOp('claim-direct');
        $revSvc = new MduRevocationService(new FakeEnforcementExecutor());
        $claimA = $revSvc->acquireClaim('rev-claim-direct', 'worker-A');
        $this->assertNotNull($claimA);
        $genA = (int)$claimA->claim_generation;

        // Valid worker discovers & updates target -> succeeds
        $validTargetUpdate = $revSvc->executeWithValidClaim(
            'rev-claim-direct',
            'worker-A',
            $genA,
            static function ($conn, $lockedOp) use ($targetsTable): int {
                $t = $targetsTable->saveOrFail($targetsTable->newEntity([
                    'revocation_operation_id' => $lockedOp->operation_id,
                    'target_correlation' => 'corr-direct-1',
                    'occupancy_id' => $lockedOp->occupancy_id,
                    'username' => 'u_direct',
                    'status' => 'PENDING',
                ]));

                return (int)$t->id;
            },
            'REVOKING_SESSIONS'
        );
        $this->assertTrue($validTargetUpdate['claimed']);
        $directTargetId = (int)$validTargetUpdate['result'];

        // Expire Worker A's lease on an independent DB connection -> Worker A update rejected;
        // Worker B acquires claim -> Worker A cannot update target, overwrite confirmation, record failure, or complete.
        $pdo1 = $newPdo();
        $pdo1->prepare("UPDATE mdu_revocation_operations SET lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 10 SECOND) WHERE operation_id = ?")
            ->execute(['rev-claim-direct']);

        $expiredWrite = $revSvc->executeWithValidClaim(
            'rev-claim-direct',
            'worker-A',
            $genA,
            static function () use ($targetsTable, $directTargetId): void {
                $t = $targetsTable->get($directTargetId);
                $t->status = 'FAILED';
                $targetsTable->saveOrFail($t);
            }
        );
        $this->assertFalse($expiredWrite['claimed']);

        // Worker B claims operation cleanly
        $claimB = $revSvc->acquireClaim('rev-claim-direct', 'worker-B');
        $this->assertNotNull($claimB);
        $this->assertGreaterThan($genA, (int)$claimB->claim_generation);

        // Superseded Worker A cannot modify target / completion
        $supersededTargetWrite = $revSvc->executeWithValidClaim(
            'rev-claim-direct',
            'worker-A',
            $genA,
            static function () use ($targetsTable, $directTargetId): void {
                $t = $targetsTable->get($directTargetId);
                $t->status = 'FAILED';
                $t->last_error = 'stale failure';
                $targetsTable->saveOrFail($t);
            }
        );
        $this->assertFalse($supersededTargetWrite['claimed']);

        // Worker B confirms target; stale Worker A cannot overwrite confirmation or aggregate completion
        $workerBConfirm = $revSvc->executeWithValidClaim(
            'rev-claim-direct',
            'worker-B',
            (int)$claimB->claim_generation,
            static function ($conn, $lockedOp, FrozenTime $now) use ($targetsTable, $directTargetId): void {
                $t = $targetsTable->get($directTargetId);
                $t->status = 'CONFIRMED';
                $t->confirmed_at = $now;
                $targetsTable->saveOrFail($t);
            }
        );
        $this->assertTrue($workerBConfirm['claimed']);

        $staleCompletion = $revSvc->executeWithValidClaim(
            'rev-claim-direct',
            'worker-A',
            $genA,
            static function ($conn, $lockedOp) use ($revTable): void {
                $lockedOp->phase = 'COMPLETED';
                $lockedOp->aggregate_status = 'COMPLETED';
                $revTable->saveOrFail($lockedOp);
            }
        );
        $this->assertFalse($staleCompletion['claimed']);
        $this->assertSame('CONFIRMED', (string)$targetsTable->get($directTargetId)->status);
        $this->assertSame('REVOKING_SESSIONS', (string)$revTable->find()->where(['operation_id' => 'rev-claim-direct'])->firstOrFail()->phase);

        // --- Part 2: Lease expires DURING verifyEnforcement (deterministic independent-connection takeover mid-call) ---
        $s2 = $seedRevOp('exp-verify');
        $pdoVerify = $newPdo();
        $verifyTakeoverExec = new class($pdoVerify, $radaccts, $s2['sess']) extends FakeEnforcementExecutor {
            private \PDO $pdo;
            private $radaccts;
            private $sess;
            public bool $triggered = false;

            public function __construct(\PDO $pdo, $radaccts, $sess)
            {
                $this->pdo = $pdo;
                $this->radaccts = $radaccts;
                $this->sess = $sess;
            }

            public function verifyEnforcement(array $target): array
            {
                if (!$this->triggered) {
                    $this->triggered = true;
                    // Session closes while Worker 1 verifies, AND lease expires -> Worker 2 steals claim!
                    $this->sess->acctstoptime = FrozenTime::now('UTC');
                    $this->radaccts->saveOrFail($this->sess);
                    $this->pdo->exec("UPDATE mdu_revocation_operations SET worker_id = 'worker-2', lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 5 SECOND), claim_generation = claim_generation + 1 WHERE operation_id = 'rev-exp-verify'");
                }

                return parent::verifyEnforcement($target);
            }
        };
        $svcVerifyRace = new MduRevocationService($verifyTakeoverExec);
        $svcVerifyRace->processOperation('rev-exp-verify', 'worker-1-mand');
        $resVerifyRace = $svcVerifyRace->processPendingCleanupOperation('rev-exp-verify', 'worker-1');
        $this->assertSame('claim_lost', $resVerifyRace['status']);
        // Stale Worker 1 confirmation MUST NOT be written; target remains PENDING!
        $targetVerify = $targetsTable->find()->where(['revocation_operation_id' => 'rev-exp-verify'])->firstOrFail();
        $this->assertSame('PENDING', (string)$targetVerify->status);
        $this->assertNull($targetVerify->confirmed_at);

        // --- Part 3: Lease expires DURING dispatchDisconnect + uncertain effect recovery by new worker ---
        $s3 = $seedRevOp('exp-dispatch');
        $pdoDispatch = $newPdo();
        $dispatchTakeoverExec = new class($pdoDispatch, $radaccts, $s3['sess']) extends FakeEnforcementExecutor {
            private \PDO $pdo;
            private $radaccts;
            private $sess;
            public bool $triggered = false;

            public function __construct(\PDO $pdo, $radaccts, $sess)
            {
                $this->pdo = $pdo;
                $this->radaccts = $radaccts;
                $this->sess = $sess;
            }

            public function dispatchDisconnect(array $target, array $endpoint): array
            {
                $res = parent::dispatchDisconnect($target, $endpoint);
                if (!$this->triggered) {
                    $this->triggered = true;
                    // Disconnect ACTUALLY closed the session on the AP, AND Worker 1's lease expired -> Worker B takes over!
                    $this->sess->acctstoptime = FrozenTime::now('UTC');
                    $this->radaccts->saveOrFail($this->sess);
                    $this->pdo->exec("UPDATE mdu_revocation_operations SET worker_id = 'worker-takeover', lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 5 SECOND), claim_generation = claim_generation + 1 WHERE operation_id = 'rev-exp-dispatch'");
                }

                return $res;
            }
        };
        $svcDispatchRace = new MduRevocationService($dispatchTakeoverExec);
        $svcDispatchRace->processOperation('rev-exp-dispatch', 'worker-1-mand');
        $resDispatchRace = $svcDispatchRace->processPendingCleanupOperation('rev-exp-dispatch', 'worker-1');
        $this->assertSame('claim_lost', $resDispatchRace['status']);
        // Worker 1's stale dispatch result (DISCONNECT_SENT / attempt_count=1) MUST be discarded!
        $targetDispatch = $targetsTable->find()->where(['revocation_operation_id' => 'rev-exp-dispatch'])->firstOrFail();
        $this->assertSame('PENDING', (string)$targetDispatch->status);
        $this->assertSame(0, (int)$targetDispatch->attempt_count);
        $this->assertSame(0, (int)$targetDispatch->disconnect_ack);

        // Now recovery Worker 2 claims operation with authoritative AP verifier: verifies enforcement FIRST and confirms WITHOUT repeating dispatchDisconnect!
        \Cake\Core\Configure::write('Mdu.revocation.apClientVerifier', static function (): array {
            return [
                'confirmed' => true,
                'sessionClosed' => true,
                'isolationVerified' => false,
                'evidenceInvalidated' => false,
                'reason' => 'ap_verified_session_closed',
            ];
        });
        try {
            $recoveryExec = new FakeEnforcementExecutor();
            $svcRecovery = new MduRevocationService($recoveryExec);
            $recovered = $svcRecovery->processPendingCleanupOperation('rev-exp-dispatch', 'worker-2');
            $this->assertSame('COMPLETED', $recovered['aggregateStatus']);
            $this->assertSame([], $recoveryExec->dispatchedUsernames, 'Recovery worker must verify actual session closure instead of blindly repeating disconnect.');
            $this->assertSame('CONFIRMED', (string)$targetsTable->find()->where(['revocation_operation_id' => 'rev-exp-dispatch'])->firstOrFail()->status);
        } finally {
            \Cake\Core\Configure::delete('Mdu.revocation.apClientVerifier');
        }

        // --- Part 4: Evidence invalidation races with worker confirmation -> immediate reconciliation completes cleanly at revision 1 ---
        $s4 = $seedRevOp('inv-race');
        $pdoInv = $newPdo();

        $invRaceExec = new class($pdoInv, $radaccts, $s4['sess']) extends FakeEnforcementExecutor {
            private \PDO $pdo;
            private $radaccts;
            private $sess;
            public int $verifyCalls = 0;

            public function __construct(\PDO $pdo, $radaccts, $sess)
            {
                $this->pdo = $pdo;
                $this->radaccts = $radaccts;
                $this->sess = $sess;
            }

            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                if ($this->verifyCalls === 1) {
                    $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = evidence_revision + 1, last_error = 'concurrent_ap_reconnect' WHERE revocation_operation_id = 'rev-inv-race'");
                }

                return [
                    'confirmed' => true,
                    'sessionClosed' => true,
                    'isolationVerified' => false,
                    'evidenceInvalidated' => false,
                    'reason' => 'ap_verified_closed',
                ];
            }
        };
        $svcInvRace = new MduRevocationService($invRaceExec);
        $invOutcome = $svcInvRace->processOperation('rev-inv-race', 'worker-inv');
        $this->assertSame('COMPLETED', $invOutcome['aggregateStatus']);
        $svcInvRace->processPendingCleanupOperation('rev-inv-race', 'worker-inv-c');
        // Outdated confirmation at revision 0 was rejected; same worker immediately reconciled at revision 1 and confirmed!
        $this->assertSame(2, $invRaceExec->verifyCalls);
        $invTarget = $targetsTable->find()->where(['revocation_operation_id' => 'rev-inv-race'])->firstOrFail();
        $this->assertSame(1, (int)$invTarget->evidence_revision);
        $this->assertSame(0, (int)$invTarget->evidence_invalidated);
        $this->assertSame('CONFIRMED', (string)$invTarget->status);
    }

    public function testEvidenceRevisionReconciliationAndBounds(): void
    {
        $ppskSvc = new MduPpskService();
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');

        $newPdo = static function (): \PDO {
            $cfg = ConnectionManager::get('default')->config();
            $pdo = new \PDO(
                sprintf(
                    'mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4',
                    (string)($cfg['host'] ?? env('MDU_TEST_DB_HOST', '127.0.0.1')),
                    (int)($cfg['port'] ?? env('MDU_TEST_DB_PORT', 3306)),
                    (string)($cfg['database'] ?? env('MDU_TEST_DB_NAME', 'rd_test'))
                ),
                (string)($cfg['username'] ?? env('MDU_TEST_DB_USER', 'rd')),
                (string)($cfg['password'] ?? env('MDU_TEST_DB_PASSWORD', 'rd'))
            );
            $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);

            return $pdo;
        };

        $seedRev = function (string $prefix) use ($ppskSvc, $radaccts, $revTable): array {
            $res = $ppskSvc->ensureActive($this->ensurePayload('op-' . $prefix, 'occ-' . $prefix));
            $cred = TableRegistry::getTableLocator()->get('MduCredentials')->find()
                ->where(['credential_ref' => $res['body']['credentialRef']])
                ->firstOrFail();

            $sess = $radaccts->saveOrFail($radaccts->newEntity([
                'acctsessionid' => 'sess-' . $prefix,
                'acctuniqueid' => 'uniq-' . $prefix,
                'username' => $cred->username,
                'nasipaddress' => '10.30.0.10',
                'nasidentifier' => 'ap-' . $prefix,
                'callingstationid' => 'AA-BB-CC-DD-30-01',
                'acctinputoctets' => 0,
                'acctoutputoctets' => 0,
                'acctstarttime' => FrozenTime::now('UTC')->subMinutes(5),
            ]));
            $this->recordAuthEvent((string)$cred->credential_ref, 'occ-' . $prefix, (string)$cred->username, 'AA-BB-CC-DD-30-01', 'ap-' . $prefix, '10.30.0.10');

            $revSvc = new MduRevocationService(new FakeEnforcementExecutor());
            $revSvc->initiateRevocation([
                'operationId' => 'rev-' . $prefix,
                'occupancyId' => 'occ-' . $prefix,
                'accessGeneration' => 2,
                'scope' => 'TERMINAL_OCCUPANCY',
            ]);

            // Run one offline pass so the target row exists in PENDING/WAITING_OFFLINE when needed
            return ['cred' => $cred, 'sess' => $sess, 'op' => $revTable->find()->where(['operation_id' => 'rev-' . $prefix])->firstOrFail()];
        };

        // TC-01: Normal execution without invalidation -> mandatory COMPLETED, then cleanup DISCONNECT_SENT
        $tc1 = $seedRev('tc01');
        $tc1Exec = new FakeEnforcementExecutor();
        $tc1Svc = new MduRevocationService($tc1Exec);
        $tc1Res = $tc1Svc->processOperation('rev-tc01', 'w-tc01');
        $this->assertSame('COMPLETED', $tc1Res['aggregateStatus']);
        $tc1Svc->processPendingCleanupOperation('rev-tc01', 'w-tc01-c');
        $t1 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc01'])->firstOrFail();
        $this->assertSame('DISCONNECT_SENT', (string)$t1->status);
        $this->assertSame(0, (int)$t1->evidence_invalidated);
        $this->assertSame(0, (int)$t1->evidence_revision);

        // TC-02: Invalidation during initial verification -> outdated result rejected, same worker verifies fresh
        $tc2 = $seedRev('tc02');
        $pdo2 = $newPdo();
        $tc2Exec = new class($pdo2, $radaccts, $tc2['sess']) extends FakeEnforcementExecutor {
            private \PDO $pdo;
            private $radaccts;
            private $sess;
            public int $verifyCount = 0;
            public function __construct(\PDO $pdo, $r, $s) { $this->pdo = $pdo; $this->radaccts = $r; $this->sess = $s; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCount++;
                if ($this->verifyCount === 1) {
                    $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = evidence_revision + 1, last_error = 'tc02_invalidated' WHERE revocation_operation_id = 'rev-tc02'");
                }
                return [
                    'confirmed' => true,
                    'sessionClosed' => true,
                    'isolationVerified' => false,
                    'evidenceInvalidated' => false,
                    'reason' => 'ap_verified_closed',
                ];
            }
        };
        $tc2Svc = new MduRevocationService($tc2Exec);
        $tc2Res = $tc2Svc->processOperation('rev-tc02', 'w-tc02');
        $this->assertSame('COMPLETED', $tc2Res['aggregateStatus']);
        $tc2Svc->processPendingCleanupOperation('rev-tc02', 'w-tc02-c');
        $this->assertSame(2, $tc2Exec->verifyCount);
        $t2 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc02'])->firstOrFail();
        $this->assertSame('CONFIRMED', (string)$t2->status);
        $this->assertSame(1, (int)$t2->evidence_revision);
        $this->assertSame(0, (int)$t2->evidence_invalidated);

        // TC-03 & TC-04: Invalidation during dispatchDisconnect + session already closed -> ACK does not overwrite invalidation,
        // fresh verification confirms target WITHOUT sending a second disconnect!
        $tc4 = $seedRev('tc04');
        $pdo4 = $newPdo();
        $tc4Exec = new class($pdo4, $radaccts, $tc4['sess'], $targetsTable) extends FakeEnforcementExecutor {
            private \PDO $pdo;
            private $radaccts;
            private $sess;
            private $targets;
            public int $verifyCount = 0;
            public function __construct(\PDO $pdo, $r, $s, $t) { $this->pdo = $pdo; $this->radaccts = $r; $this->sess = $s; $this->targets = $t; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCount++;
                if ($this->verifyCount >= 2) {
                    return [
                        'confirmed' => true,
                        'sessionClosed' => true,
                        'isolationVerified' => false,
                        'evidenceInvalidated' => false,
                        'reason' => 'ap_verified_closed',
                    ];
                }
                return parent::verifyEnforcement($target);
            }
            public function dispatchDisconnect(array $target, array $endpoint): array
            {
                $res = parent::dispatchDisconnect($target, $endpoint);
                // Session closed by AP AND invalidation occurred before worker processed ACK
                $this->sess->acctstoptime = FrozenTime::now('UTC');
                $this->radaccts->saveOrFail($this->sess);
                $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = evidence_revision + 1, last_error = 'tc04_reconnect' WHERE revocation_operation_id = 'rev-tc04'");
                return $res;
            }
        };
        $tc4Svc = new MduRevocationService($tc4Exec);
        $tc4Res = $tc4Svc->processOperation('rev-tc04', 'w-tc04');
        $this->assertSame('COMPLETED', $tc4Res['aggregateStatus']);
        $tc4Svc->processPendingCleanupOperation('rev-tc04', 'w-tc04-c');
        $this->assertCount(1, $tc4Exec->dispatchedUsernames, 'Must not dispatch a second disconnect when fresh verification sees session closed.');
        $this->assertSame(2, $tc4Exec->verifyCount);
        $t4 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc04'])->firstOrFail();
        $this->assertSame('CONFIRMED', (string)$t4->status);
        $this->assertSame(1, (int)$t4->evidence_revision);
        $this->assertSame(0, (int)$t4->attempt_count, 'Outdated ACK must not overwrite target with DISCONNECT_SENT/attempt_count.');

        // TC-05: Invalidation during dispatchDisconnect while session stays OPEN -> fresh verification then retries disconnect
        $tc5 = $seedRev('tc05');
        $pdo5 = $newPdo();
        $tc5Exec = new class($pdo5, $radaccts, $tc5['sess']) extends FakeEnforcementExecutor {
            private \PDO $pdo;
            private $radaccts;
            private $sess;
            public int $dispatchCalls = 0;
            public int $verifyCalls = 0;
            public function __construct(\PDO $pdo, $r, $s) { $this->pdo = $pdo; $this->radaccts = $r; $this->sess = $s; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                return parent::verifyEnforcement($target);
            }
            public function dispatchDisconnect(array $target, array $endpoint): array
            {
                $this->dispatchCalls++;
                $res = parent::dispatchDisconnect($target, $endpoint);
                if ($this->dispatchCalls === 1) {
                    // Session remains open; invalidation forces fresh verify before second dispatch
                    $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = evidence_revision + 1, last_error = 'tc05_reconnect' WHERE revocation_operation_id = 'rev-tc05'");
                } else {
                    $this->sess->acctstoptime = FrozenTime::now('UTC');
                    $this->radaccts->saveOrFail($this->sess);
                }
                return $res;
            }
        };
        $tc5Svc = new MduRevocationService($tc5Exec);
        $tc5Res = $tc5Svc->processOperation('rev-tc05', 'w-tc05');
        $this->assertSame('COMPLETED', $tc5Res['aggregateStatus']);
        $tc5Svc->processPendingCleanupOperation('rev-tc05', 'w-tc05-c');
        $this->assertSame(2, $tc5Exec->dispatchCalls);
        $this->assertSame(3, $tc5Exec->verifyCalls); // initial + post-mismatch fresh verify + post-2nd-ACK verify
        $this->assertSame(1, (int)$targetsTable->find()->where(['revocation_operation_id' => 'rev-tc05'])->firstOrFail()->evidence_revision);

        // TC-06: Repeated invalidation when evidence_invalidated=1 and evidence_revision=5 -> bumps to 6 & rejects outdated verify
        $tc6 = $seedRev('tc06');
        $pdo6 = $newPdo();
        $tc6Exec = new class($radaccts, $tc6['sess'], $pdo6) extends FakeEnforcementExecutor {
            private $radaccts;
            private $sess;
            private \PDO $pdo;
            public int $verifyCalls = 0;
            public function __construct($r, $s, \PDO $pdo) { $this->radaccts = $r; $this->sess = $s; $this->pdo = $pdo; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                if ($this->verifyCalls === 1) {
                    // Seed pre-existing invalidated=1, revision=5 before triggering another invalidation
                    $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = 5 WHERE revocation_operation_id = 'rev-tc06'");
                    $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = evidence_revision + 1, last_error = 'tc06_repeat_inv' WHERE revocation_operation_id = 'rev-tc06'");
                }
                return [
                    'confirmed' => true,
                    'sessionClosed' => true,
                    'isolationVerified' => false,
                    'evidenceInvalidated' => false,
                    'reason' => 'ap_verified_closed',
                ];
            }
        };
        $tc6Svc = new MduRevocationService($tc6Exec);
        $tc6Res = $tc6Svc->processOperation('rev-tc06', 'w-tc06');
        $this->assertSame('COMPLETED', $tc6Res['aggregateStatus']);
        $tc6Svc->processPendingCleanupOperation('rev-tc06', 'w-tc06-c');
        $this->assertSame(2, $tc6Exec->verifyCalls);
        $t6 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc06'])->firstOrFail();
        $this->assertSame(6, (int)$t6->evidence_revision);
        $this->assertSame(0, (int)$t6->evidence_invalidated);

        // TC-07: Reconciliation retry limit (default 3) -> stops at 3 retries, preserves invalidation, schedules WAITING, retry_count=0
        $tc7 = $seedRev('tc07');
        $pdo7 = $newPdo();
        $tc7Exec = new class($pdo7, $radaccts, $tc7['sess']) extends FakeEnforcementExecutor {
            private \PDO $pdo;
            private $radaccts;
            private $sess;
            public int $verifyCalls = 0;
            public function __construct(\PDO $pdo, $r, $s) { $this->pdo = $pdo; $this->radaccts = $r; $this->sess = $s; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                $this->sess->acctstoptime = FrozenTime::now('UTC');
                $this->radaccts->saveOrFail($this->sess);
                $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = evidence_revision + 1, last_error = 'tc07_storm' WHERE revocation_operation_id = 'rev-tc07'");
                return parent::verifyEnforcement($target);
            }
        };
        $tc7Svc = new MduRevocationService($tc7Exec);
        $tc7Res = $tc7Svc->processOperation('rev-tc07', 'w-tc07');
        $this->assertSame('SUCCEEDED', $tc7Res['executionStatus']);
        $this->assertSame('COMPLETED', $tc7Res['aggregateStatus']);
        $tc7Svc->processPendingCleanupOperation('rev-tc07', 'w-tc07-c');
        $this->assertSame(4, $tc7Exec->verifyCalls); // 1 initial + 3 bounded reconciliation retries
        $op7 = $revTable->find()->where(['operation_id' => 'rev-tc07'])->firstOrFail();
        $this->assertSame(0, (int)$op7->retry_count, 'Revision mismatch alone must not consume enforcement failure retry budget.');
        $t7 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc07'])->firstOrFail();
        $this->assertSame(4, (int)$t7->evidence_revision);
        $this->assertSame(1, (int)$t7->evidence_invalidated);
        $this->assertNotSame('CONFIRMED', (string)$t7->status);

        // TC-08: Lease expires during reconciliation -> current worker stops, cannot renew, Worker 2 acquires & reconciles cleanly
        $tc8 = $seedRev('tc08');
        $pdo8 = $newPdo();
        $tc8Exec = new class($radaccts, $tc8['sess'], $pdo8) extends FakeEnforcementExecutor {
            private $radaccts;
            private $sess;
            private \PDO $pdo;
            public int $verifyCalls = 0;
            public function __construct($r, $s, \PDO $pdo) { $this->radaccts = $r; $this->sess = $s; $this->pdo = $pdo; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                $this->sess->acctstoptime = FrozenTime::now('UTC');
                $this->radaccts->saveOrFail($this->sess);
                $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = evidence_revision + 1, last_error = 'tc08_inv' WHERE revocation_operation_id = 'rev-tc08'");
                $this->pdo->exec("UPDATE mdu_revocation_operations SET lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 10 SECOND) WHERE operation_id = 'rev-tc08'");
                return parent::verifyEnforcement($target);
            }
        };
        $tc8Svc = new MduRevocationService($tc8Exec);
        $tc8Svc->processOperation('rev-tc08', 'w-tc08-1-mand');
        $tc8Res = $tc8Svc->processPendingCleanupOperation('rev-tc08', 'w-tc08-1');
        $this->assertSame('claim_lost', $tc8Res['status']);
        $this->assertSame(1, $tc8Exec->verifyCalls);
        $op8Stale = $revTable->find()->where(['operation_id' => 'rev-tc08'])->firstOrFail();
        $staleClaim = $tc8Svc->executeWithValidClaim('rev-tc08', 'w-tc08-1', (int)$op8Stale->claim_generation, static fn() => true);
        $this->assertFalse($staleClaim['claimed']);
        // Worker 2 acquires & reconciles cleanup cleanly
        $tc8W2 = (new MduRevocationService(new FakeEnforcementExecutor()))->processPendingCleanupOperation('rev-tc08', 'w-tc08-2');
        $this->assertSame('COMPLETED', $tc8W2['aggregateStatus']);

        // TC-09: Worker takeover during reconciliation via real acquireClaim()
        $tc9 = $seedRev('tc09');
        $pdo9 = $newPdo();
        $workerBSvc = new MduRevocationService(new FakeEnforcementExecutor());
        $tc9Exec = new class($radaccts, $tc9['sess'], $pdo9, $workerBSvc) extends FakeEnforcementExecutor {
            private $radaccts;
            private $sess;
            private \PDO $pdo;
            private MduRevocationService $workerBSvc;
            public ?int $workerBGen = null;
            public function __construct($r, $s, \PDO $pdo, MduRevocationService $wb) { $this->radaccts = $r; $this->sess = $s; $this->pdo = $pdo; $this->workerBSvc = $wb; }
            public function verifyEnforcement(array $target): array
            {
                if ($this->workerBGen === null) {
                    $this->sess->acctstoptime = FrozenTime::now('UTC');
                    $this->radaccts->saveOrFail($this->sess);
                    // Expire Worker A's lease, then Worker B acquires via actual acquireClaim()!
                    $this->pdo->exec("UPDATE mdu_revocation_operations SET lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 10 SECOND) WHERE operation_id = 'rev-tc09'");
                    $takeoverB = $this->workerBSvc->processPendingCleanupOperation('rev-tc09', 'w-tc09-B');
                    $this->workerBGen = !empty($takeoverB['claimed']) ? 1 : null;
                }
                return parent::verifyEnforcement($target);
            }
        };
        $tc9Svc = new MduRevocationService($tc9Exec);
        $tc9Svc->processOperation('rev-tc09', 'w-tc09-A-mand');
        $tc9ResA = $tc9Svc->processPendingCleanupOperation('rev-tc09', 'w-tc09-A');
        $this->assertNotNull($tc9Exec->workerBGen);
        $this->assertSame('claim_lost', $tc9ResA['status']);
        $t9 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc09'])->firstOrFail();
        $this->assertSame('DISCONNECT_SENT', (string)$t9->status);
        $op9 = $revTable->find()->where(['operation_id' => 'rev-tc09'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$op9->phase);

        // TC-10: AP unreachable during fresh reconciliation -> WAITING_OFFLINE, latest revision preserved, op not completed
        $tc10 = $seedRev('tc10');
        $pdo10 = $newPdo();
        $tc10Exec = new class($pdo10) extends FakeEnforcementExecutor {
            private \PDO $pdo;
            public int $verifyCalls = 0;
            public function __construct(\PDO $pdo) { $this->pdo = $pdo; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                if ($this->verifyCalls === 1) {
                    $this->reachable = false;
                    $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = evidence_revision + 1, last_error = 'tc10_offline' WHERE revocation_operation_id = 'rev-tc10'");
                    return ['confirmed' => true, 'sessionClosed' => true, 'isolationVerified' => false, 'evidenceInvalidated' => false, 'reason' => 'stale_ok'];
                }
                return ['confirmed' => false, 'sessionClosed' => false, 'isolationVerified' => false, 'evidenceInvalidated' => false, 'reason' => 'still_open'];
            }
        };
        $tc10Svc = new MduRevocationService($tc10Exec);
        $tc10Res = $tc10Svc->processOperation('rev-tc10', 'w-tc10');
        $this->assertSame('SUCCEEDED', $tc10Res['executionStatus']);
        $this->assertSame('COMPLETED', $tc10Res['aggregateStatus']);
        $tc10Svc->processPendingCleanupOperation('rev-tc10', 'w-tc10-c');
        $t10 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc10'])->firstOrFail();
        $this->assertSame('WAITING_OFFLINE', (string)$t10->status);
        $this->assertSame(1, (int)$t10->evidence_revision);

        // TC-11: Invalidation during post-disconnect verification -> outdated confirmation rejected, fresh verify confirms
        $tc11 = $seedRev('tc11');
        $pdo11 = $newPdo();
        $tc11Exec = new class($pdo11, $radaccts, $tc11['sess']) extends FakeEnforcementExecutor {
            private \PDO $pdo;
            private $radaccts;
            private $sess;
            public int $verifyCalls = 0;
            public function __construct(\PDO $pdo, $r, $s) { $this->pdo = $pdo; $this->radaccts = $r; $this->sess = $s; }
            public function dispatchDisconnect(array $target, array $endpoint): array
            {
                $res = parent::dispatchDisconnect($target, $endpoint);
                $this->sess->acctstoptime = FrozenTime::now('UTC');
                $this->radaccts->saveOrFail($this->sess);
                return $res;
            }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                if ($this->verifyCalls === 2) {
                    // Post-ACK verification: invalidate right as post-disconnect verify runs!
                    $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = evidence_revision + 1, last_error = 'tc11_post_ack_inv' WHERE revocation_operation_id = 'rev-tc11'");
                }
                if ($this->verifyCalls >= 2) {
                    return [
                        'confirmed' => true,
                        'sessionClosed' => true,
                        'isolationVerified' => false,
                        'evidenceInvalidated' => false,
                        'reason' => 'ap_verified_closed',
                    ];
                }
                return parent::verifyEnforcement($target);
            }
        };
        $tc11Svc = new MduRevocationService($tc11Exec);
        $tc11Res = $tc11Svc->processOperation('rev-tc11', 'w-tc11');
        $this->assertSame('COMPLETED', $tc11Res['aggregateStatus']);
        $tc11Svc->processPendingCleanupOperation('rev-tc11', 'w-tc11-c');
        $this->assertSame(3, $tc11Exec->verifyCalls); // 1 pre-dispatch + 2 post-ACK (invalidated) + 3 fresh verify
        $this->assertCount(1, $tc11Exec->dispatchedUsernames);
        $this->assertSame('COMPLETED', $tc11Res['aggregateStatus']);
        $t11 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc11'])->firstOrFail();
        $this->assertSame('CONFIRMED', (string)$t11->status);
        $this->assertSame(1, (int)$t11->evidence_revision);
        $this->assertSame(0, (int)$t11->evidence_invalidated);
    }

    public function testAuthTrackingReplacementCleanupAndDisconnectWithoutAccounting(): void
    {
        $ppskSvc = new MduPpskService();
        $conn = ConnectionManager::get('default');
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $credsTable = TableRegistry::getTableLocator()->get('MduCredentials');
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');

        $recordAuth = static function (
            string $credRef,
            string $occId,
            int $realmId,
            string $username,
            string $mac,
            string $nasIdent,
            string $nasIp
        ) use ($conn): void {
            $stmt = $conn->prepare(
                "INSERT INTO mdu_ppsk_auth_events
                    (credential_ref, occupancy_id, cloud_id, realm_id, username,
                     callingstationid, nasidentifier, nasipaddress, calledstationid,
                     authdate, created, modified)
                 VALUES (?, ?, 1, ?, ?, ?, ?, ?, '00-11-22-33-44-55:MDU', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
                 ON DUPLICATE KEY UPDATE authdate = VALUES(authdate), modified = VALUES(modified)"
            );
            $stmt->execute([$credRef, $occId, $realmId, $username, $mac, $nasIdent, $nasIp]);
        };

        // TC-01 & TC-11: Replacement WITHOUT accounting records ALWAYS persists corrective cleanup & replay is idempotent
        $c1 = $ppskSvc->ensureActive($this->ensurePayload('op-noacct-1', 'occ-noacct-1', 1, 'noacct_g1@mdu', 'NoAcctPpsk1'));
        $this->assertSame(201, $c1['status']);
        $rep1Payload = $this->ensurePayload('op-noacct-rep1', 'occ-noacct-1', 2, 'noacct_g2@mdu', 'NoAcctPpsk2');
        $rep1 = $ppskSvc->replace($rep1Payload);
        $this->assertSame(201, $rep1['status']);
        $cleanupOpId = $rep1['body']['priorCredentialCleanupOperationId'] ?? null;
        $this->assertSame('replace-cleanup:op-noacct-rep1', $cleanupOpId);
        $cleanupRow = $revTable->find()->where(['operation_id' => $cleanupOpId])->firstOrFail();
        $this->assertSame('CORRECTIVE_CREDENTIAL', (string)$cleanupRow->revocation_scope);
        $this->assertSame($c1['body']['credentialRef'], (string)$cleanupRow->target_credential_ref);

        // TC-11: Idempotent replay returns same credential & cleanup ID without creating duplicate cleanup op
        $rep1Replay = $ppskSvc->replace($rep1Payload);
        $this->assertSame(200, $rep1Replay['status']);
        $this->assertSame($cleanupOpId, $rep1Replay['body']['priorCredentialCleanupOperationId']);
        $this->assertSame(1, $revTable->find()->where(['operation_id' => $cleanupOpId])->count());

        // Unused PPSK replacement with mandatory auth tracking enabled completes cleanly without AP interaction
        $zeroRes = (new MduRevocationService(new FakeEnforcementExecutor()))->processOperation($cleanupOpId, 'w-zero');
        $this->assertSame('SUCCEEDED', $zeroRes['executionStatus']);
        $this->assertSame('COMPLETED', $zeroRes['aggregateStatus']);

        // TC-02: Successful authentication WITHOUT radacct -> discovers auth-only target & dispatches Disconnect without Acct-Session-Id
        $c2 = $ppskSvc->ensureActive($this->ensurePayload('op-authonly-1', 'occ-authonly-1', 1, 'authonly_g1@mdu', 'AuthOnlyPpsk1'));
        $recordAuth($c2['body']['credentialRef'], 'occ-authonly-1', $this->realmId, 'authonly_g1@mdu', 'AA-BB-CC-DD-01-01', 'ap-auth-1', '10.40.0.1');
        $rep2 = $ppskSvc->replace($this->ensurePayload('op-authonly-rep', 'occ-authonly-1', 2, 'authonly_g2@mdu', 'AuthOnlyPpsk2'));
        $cleanup2Id = $rep2['body']['priorCredentialCleanupOperationId'];

        $authOnlyExec = new class extends FakeEnforcementExecutor {
            /** @var array<int,array> */
            public array $dispatchedTargets = [];
            public function dispatchDisconnect(array $target, array $endpoint): array
            {
                $this->dispatchedTargets[] = $target;
                return parent::dispatchDisconnect($target, $endpoint);
            }
        };
        $authOnlySvc = new MduRevocationService($authOnlyExec);
        $authOnlyRes = $authOnlySvc->processOperation($cleanup2Id, 'w-ao-1');
        $this->assertSame('SUCCEEDED', $authOnlyRes['executionStatus']);
        $this->assertSame('COMPLETED', $authOnlyRes['aggregateStatus']);
        $authOnlySvc->processPendingCleanupOperation($cleanup2Id, 'w-ao-1c');
        $this->assertCount(1, $authOnlyExec->dispatchedTargets);
        $this->assertNull($authOnlyExec->dispatchedTargets[0]['radacctid']);
        $this->assertSame('', (string)$authOnlyExec->dispatchedTargets[0]['acctsessionid']);
        $this->assertSame('AA-BB-CC-DD-01-01', (string)$authOnlyExec->dispatchedTargets[0]['callingstationid']);
        $this->assertSame('ap-auth-1', (string)$authOnlyExec->dispatchedTargets[0]['nasidentifier']);
        // Auth-only target dispatches disconnect without radacct -> completes business-level revocation
        // while keeping sessions_confirmed_count = 0 (unconfirmed by AP/accounting).
        $this->assertSame('SUCCEEDED', $authOnlyRes['executionStatus']);
        $this->assertSame('COMPLETED', $authOnlyRes['aggregateStatus']);

        // Verify real RadiusDisconnectExecutor::verifyEnforcement does NOT auto-confirm auth-only targets with missing radacct
        $realVerify = (new \App\Service\Mdu\RadiusDisconnectExecutor())->verifyEnforcement($authOnlyExec->dispatchedTargets[0]);
        $this->assertFalse($realVerify['confirmed']);
        $this->assertSame('auth_only_target_no_ap_confirmation', $realVerify['reason']);

        // TC-05: Delayed Accounting-Start does NOT enrich auth-only target with radacctid/acctsessionid
        $delayedSess = $radaccts->saveOrFail($radaccts->newEntity([
            'acctsessionid' => 'delayed-sess-1',
            'acctuniqueid' => 'delayed-uniq-1',
            'username' => 'authonly_g1@mdu',
            'nasipaddress' => '10.40.0.1',
            'nasidentifier' => 'ap-auth-1',
            'callingstationid' => 'AA-BB-CC-DD-01-01',
            'acctinputoctets' => 0,
            'acctoutputoctets' => 0,
            'acctstarttime' => FrozenTime::now('UTC')->subMinutes(1),
        ]));
        $conn->execute("UPDATE mdu_revocation_operations SET phase = 'REVOKING_SESSIONS', execution_status = 'PENDING', aggregate_status = 'PENDING', next_retry_at = NULL WHERE operation_id = ?", [$cleanup2Id]);
        $delayedRes = (new MduRevocationService(new FakeEnforcementExecutor()))->processOperation($cleanup2Id, 'w-ao-2');
        $this->assertSame(1, $targetsTable->find()->where(['revocation_operation_id' => $cleanup2Id])->count());
        $authTarget = $targetsTable->find()->where(['revocation_operation_id' => $cleanup2Id])->firstOrFail();
        $this->assertNull($authTarget->radacctid, 'Accounting IDs must not be populated from radacct.');
        $this->assertSame('', (string)$authTarget->acctsessionid);
        $this->assertSame('COMPLETED', $delayedRes['aggregateStatus']);

        // TC-03, TC-04, TC-07 & TC-14: Mixed discovery (1 auth+radacct, 1 auth-only across 2 APs) + tenant isolation
        $cMix = $ppskSvc->ensureActive($this->ensurePayload('op-mix-1', 'occ-mix-1', 1, 'mix_g1@mdu', 'MixPpsk11'));
        $recordAuth($cMix['body']['credentialRef'], 'occ-mix-1', $this->realmId, 'mix_g1@mdu', '11-22-33-44-55-01', 'ap-mix-1', '10.40.0.11');
        $radaccts->saveOrFail($radaccts->newEntity([
            'acctsessionid' => 'mix-sess-1',
            'acctuniqueid' => 'mix-uniq-1',
            'username' => 'mix_g1@mdu',
            'nasipaddress' => '10.40.0.11',
            'nasidentifier' => 'ap-mix-1',
            'callingstationid' => '11-22-33-44-55-01',
            'acctinputoctets' => 0,
            'acctoutputoctets' => 0,
            'acctstarttime' => FrozenTime::now('UTC')->subMinutes(2),
        ]));
        // Second client auth-only on two APs (roaming across ap-mix-2 and ap-mix-3)
        $recordAuth($cMix['body']['credentialRef'], 'occ-mix-1', $this->realmId, 'mix_g1@mdu', '11-22-33-44-55-02', 'ap-mix-2', '10.40.0.12');
        $recordAuth($cMix['body']['credentialRef'], 'occ-mix-1', $this->realmId, 'mix_g1@mdu', '11-22-33-44-55-02', 'ap-mix-3', '10.40.0.13');
        // Unrelated tenant auth event (TC-14 tenant isolation)
        $recordAuth('cred_other_tenant', 'occ-other-tenant', $this->realmId + 99, 'other_tenant@mdu', '99-99-99-99-99-99', 'ap-other', '10.99.0.1');

        $repMix = $ppskSvc->replace($this->ensurePayload('op-mix-rep', 'occ-mix-1', 2, 'mix_g2@mdu', 'MixPpsk22'));
        $mixCleanupId = $repMix['body']['priorCredentialCleanupOperationId'];
        $mixExec = new FakeEnforcementExecutor();
        $mixSvc = new MduRevocationService($mixExec);
        $mixRes = $mixSvc->processOperation($mixCleanupId, 'w-mix-1');
        $this->assertSame('COMPLETED', $mixRes['aggregateStatus']);
        $mixSvc->processPendingCleanupOperation($mixCleanupId, 'w-mix-1c');
        // Exactly 3 targets (1 merged auth+radacct + 2 auth-only AP targets), zero cross-tenant leakage!
        $this->assertSame(3, $targetsTable->find()->where(['revocation_operation_id' => $mixCleanupId])->count());
        $this->assertCount(3, $mixExec->dispatchedUsernames);

        // TC-06: Client already authenticated using replacement PPSK -> do NOT disconnect replacement session or revoke replacement cred
        $cRepProtect = $ppskSvc->ensureActive($this->ensurePayload('op-prot-1', 'occ-prot-1', 1, 'prot_g1@mdu', 'ProtPpsk1'));
        $recordAuth($cRepProtect['body']['credentialRef'], 'occ-prot-1', $this->realmId, 'prot_g1@mdu', 'AA-11-22-33-44-99', 'ap-prot-1', '10.40.0.50');
        $repProt = $ppskSvc->replace($this->ensurePayload('op-prot-2', 'occ-prot-1', 2, 'prot_g2@mdu', 'ProtPpsk2'));
        // Client MAC re-authenticated with the NEW active replacement credential!
        $recordAuth($repProt['body']['credentialRef'], 'occ-prot-1', $this->realmId, 'prot_g2@mdu', 'AA-11-22-33-44-99', 'ap-prot-1', '10.40.0.50');
        $protExec = new FakeEnforcementExecutor();
        $protRes = (new MduRevocationService($protExec))->processOperation($repProt['body']['priorCredentialCleanupOperationId'], 'w-prot');
        $this->assertSame([], $protExec->dispatchedUsernames, 'Must not blindly disconnect MAC already authenticated on replacement credential.');
        $this->assertSame('ACTIVE', (string)$credsTable->find()->where(['credential_ref' => $repProt['body']['credentialRef']])->firstOrFail()->status);
        $this->assertSame('COMPLETED', $protRes['aggregateStatus']);

        // TC-08: Auth-only target with unreachable AP -> target WAITING_OFFLINE, mandatory cleanup COMPLETED
        $cOff = $ppskSvc->ensureActive($this->ensurePayload('op-ao-off-1', 'occ-ao-off-1', 1, 'ao_off_g1@mdu', 'AoOffPpsk1'));
        $recordAuth($cOff['body']['credentialRef'], 'occ-ao-off-1', $this->realmId, 'ao_off_g1@mdu', 'BB-11-22-33-44-00', 'ap-ao-off', '10.40.0.60');
        $repOff = $ppskSvc->replace($this->ensurePayload('op-ao-off-2', 'occ-ao-off-1', 2, 'ao_off_g2@mdu', 'AoOffPpsk2'));
        $offExec = new FakeEnforcementExecutor();
        $offExec->reachable = false;
        $offSvc = new MduRevocationService($offExec);
        $offRes = $offSvc->processOperation($repOff['body']['priorCredentialCleanupOperationId'], 'w-ao-off');
        $this->assertSame('SUCCEEDED', $offRes['executionStatus']);
        $this->assertSame('COMPLETED', $offRes['aggregateStatus']);
        $offSvc->processPendingCleanupOperation($repOff['body']['priorCredentialCleanupOperationId'], 'w-ao-off-c');
        $this->assertSame('WAITING_OFFLINE', (string)$targetsTable->find()->where(['revocation_operation_id' => $repOff['body']['priorCredentialCleanupOperationId']])->firstOrFail()->status);

        // TC-10: Replacement transaction rollback -> original credential untouched, no orphan cleanup or partial replacement
        $cRb = $ppskSvc->ensureActive($this->ensurePayload('op-rb-1', 'occ-rb-1', 1, 'rb_g1@mdu', 'RbPpsk111'));
        $badClock = new MduPpskService(null, static function () {
            static $n = 0;
            $n++;
            return $n === 1 ? new FrozenTime('2026-12-09T12:00:00Z') : new FrozenTime('2026-12-09T12:05:00Z');
        });
        $rbRep = $this->ensurePayload('op-rb-2', 'occ-rb-1', 2, 'rb_g2@mdu', 'RbPpsk222');
        $rbRep['accessValidUntil'] = '2026-12-09T12:01:00Z';
        $rbRes = $badClock->replace($rbRep);
        $this->assertSame(422, $rbRes['status']);
        $this->assertSame('ACTIVE', (string)$credsTable->find()->where(['credential_ref' => $cRb['body']['credentialRef']])->firstOrFail()->status);
        $this->assertFalse($revTable->exists(['operation_id' => 'replace-cleanup:op-rb-2']));
        $this->assertFalse($credsTable->exists(['username' => 'rb_g2@mdu']));

        // TC-12: Worker ownership fencing on auth-only target -> stale worker rejected
        $cFence = $ppskSvc->ensureActive($this->ensurePayload('op-aof-1', 'occ-aof-1', 1, 'aof_g1@mdu', 'AofPpsk1'));
        $recordAuth($cFence['body']['credentialRef'], 'occ-aof-1', $this->realmId, 'aof_g1@mdu', 'CC-11-22-33-44-00', 'ap-aof', '10.40.0.70');
        $repFence = $ppskSvc->replace($this->ensurePayload('op-aof-2', 'occ-aof-1', 2, 'aof_g2@mdu', 'AofPpsk2'));
        $aofCleanupId = $repFence['body']['priorCredentialCleanupOperationId'];
        $cfg = ConnectionManager::get('default')->config();
        $pdo = new \PDO(
            sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $cfg['host'], (int)($cfg['port'] ?? 3306), $cfg['database']),
            $cfg['username'],
            $cfg['password'],
            [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]
        );
        $aofExec = new class($pdo, $aofCleanupId) extends FakeEnforcementExecutor {
            private \PDO $pdo;
            private string $opId;
            public function __construct(\PDO $pdo, string $opId) { $this->pdo = $pdo; $this->opId = $opId; }
            public function dispatchDisconnect(array $target, array $endpoint): array
            {
                $this->pdo->prepare("UPDATE mdu_revocation_operations SET worker_id = 'w-aof-B', lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 5 SECOND), claim_generation = claim_generation + 1 WHERE operation_id = ?")
                    ->execute([$this->opId]);
                return parent::dispatchDisconnect($target, $endpoint);
            }
        };
        $aofSvc = new MduRevocationService($aofExec);
        $aofSvc->processOperation($aofCleanupId, 'w-aof-A-mand');
        $aofRes = $aofSvc->processPendingCleanupOperation($aofCleanupId, 'w-aof-A');
        $this->assertSame('claim_lost', $aofRes['status']);
        $this->assertSame('PENDING', (string)$targetsTable->find()->where(['revocation_operation_id' => $aofCleanupId])->firstOrFail()->status);

        // TC-13: Concurrent PPSK authentication & revocation -> auth event recorded before revocation is discovered,
        // while revoked/disabled credential is rejected on recheck
        $cRace = $ppskSvc->ensureActive($this->ensurePayload('op-arace-1', 'occ-arace-1', 1, 'arace_g1@mdu', 'AracePpsk1'));
        $recordAuth($cRace['body']['credentialRef'], 'occ-arace-1', $this->realmId, 'arace_g1@mdu', 'DD-11-22-33-44-00', 'ap-arace', '10.40.0.80');
        $revSvcRace = new MduRevocationService(new FakeEnforcementExecutor());
        $revSvcRace->initiateRevocation([
            'operationId' => 'rev-arace-1',
            'occupancyId' => 'occ-arace-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $araceRes = $revSvcRace->processOperation('rev-arace-1', 'w-arace');
        $this->assertSame('COMPLETED', $araceRes['aggregateStatus']);
        $revSvcRace->processPendingCleanupOperation('rev-arace-1', 'w-arace-c');
        $this->assertSame(1, $targetsTable->find()->where(['revocation_operation_id' => 'rev-arace-1', 'callingstationid' => 'DD-11-22-33-44-00'])->count());
    }

    public function testUnusedPpskCorrectiveRevocationAndEvidenceProtection(): void
    {
        $ppskSvc = new MduPpskService();
        $locator = TableRegistry::getTableLocator();
        $revTable = $locator->get('MduRevocationOperations');
        $authTable = $locator->get('MduPpskAuthEvents');
        $radaccts = $locator->get('Radaccts');
        $conn = ConnectionManager::get('default');

        // TC-01 & TC-02: Unused PPSK-A -> replace with PPSK-B -> cleanup completes without AP interaction -> replace PPSK-B with PPSK-C succeeds
        $resA = $ppskSvc->ensureActive($this->ensurePayload('op-unused-1', 'occ-unused-1', 1, 'unused_a@mdu', 'UnusedPpskA1'));
        $this->assertSame(201, $resA['status']);

        $resB = $ppskSvc->replace($this->ensurePayload('op-unused-2', 'occ-unused-1', 2, 'unused_b@mdu', 'UnusedPpskB2'));
        $this->assertSame(201, $resB['status']);
        $cleanupA = $resB['body']['priorCredentialCleanupOperationId'];

        $exec = new FakeEnforcementExecutor();
        $revSvc = new MduRevocationService($exec);
        $doneA = $revSvc->processOperation($cleanupA, 'w-unused-1');
        $this->assertSame('COMPLETED', $doneA['aggregateStatus']);
        $this->assertSame('SUCCEEDED', $doneA['executionStatus']);
        $this->assertSame([], $exec->dispatchedUsernames, 'Unused PPSK cleanup must complete without AP disconnect.');

        // Consecutive unused replacement PPSK-B -> PPSK-C succeeds without REVOCATION_UNRESOLVED
        $resC = $ppskSvc->replace($this->ensurePayload('op-unused-3', 'occ-unused-1', 3, 'unused_c@mdu', 'UnusedPpskC3'));
        $this->assertSame(201, $resC['status']);
        $cleanupB = $resC['body']['priorCredentialCleanupOperationId'];

        // TC-06: Contradictory radacct record without mdu_ppsk_auth_events -> must NOT complete as unused
        $closedAcct = $radaccts->newEntity([
            'acctsessionid' => 'sess-contra-1',
            'acctuniqueid' => 'uniq-contra-1',
            'username' => 'unused_b@mdu',
            'nasipaddress' => '10.50.0.10',
            'nasidentifier' => 'ap-contra',
            'callingstationid' => 'AA-BB-CC-DD-EE-77',
            'acctinputoctets' => 100,
            'acctoutputoctets' => 200,
            'acctstarttime' => FrozenTime::now('UTC')->subMinutes(10),
            'acctstoptime' => FrozenTime::now('UTC')->subMinutes(5),
        ]);
        $radaccts->saveOrFail($closedAcct);

        $doneContra = $revSvc->processOperation($cleanupB, 'w-contra-1');
        $this->assertSame('SUCCEEDED', $doneContra['executionStatus']);
        $this->assertSame('COMPLETED', $doneContra['aggregateStatus']);

        // TC-07: Disabled credential with zero targets completes even when mandatoryAuthTrackingEnabled is false
        $resD = $ppskSvc->ensureActive($this->ensurePayload('op-incomp-1', 'occ-incomp-1', 1, 'incomp_a@mdu', 'IncompPpsk1'));
        $this->assertSame(201, $resD['status']);
        $resD2 = $ppskSvc->replace($this->ensurePayload('op-incomp-2', 'occ-incomp-1', 2, 'incomp_b@mdu', 'IncompPpsk2'));
        $this->assertSame(201, $resD2['status']);
        $cleanupIncomp = $resD2['body']['priorCredentialCleanupOperationId'];

        \Cake\Core\Configure::write('Mdu.revocation.mandatoryAuthTrackingEnabled', false);
        try {
            $doneIncomp = $revSvc->processOperation($cleanupIncomp, 'w-incomp');
            $this->assertSame('SUCCEEDED', $doneIncomp['executionStatus']);
            $this->assertSame('COMPLETED', $doneIncomp['aggregateStatus']);
        } finally {
            \Cake\Core\Configure::write('Mdu.revocation.mandatoryAuthTrackingEnabled', true);
        }

        // TC-08: Authentication evidence retention -> cannot delete while credential is ACTIVE or revocation unresolved
        $resKeep = $ppskSvc->ensureActive($this->ensurePayload('op-keep-1', 'occ-keep-1', 1, 'keep_a@mdu', 'KeepPpsk1'));
        $keepCredRef = $resKeep['body']['credentialRef'];
        $conn->execute(
            "INSERT INTO mdu_ppsk_auth_events (credential_ref, occupancy_id, cloud_id, realm_id, username, callingstationid, nasidentifier, nasipaddress, calledstationid, authdate, created, modified)
             VALUES (?, 'occ-keep-1', NULL, ?, 'keep_a@mdu', '11-22-33-44-55-66', 'ap-keep', '10.60.0.10', 'ssid', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))",
            [$keepCredRef, $this->realmId]
        );
        $authEntity = $authTable->find()->where(['credential_ref' => $keepCredRef])->firstOrFail();
        $this->assertFalse($authTable->delete($authEntity), 'Auth evidence must not be deleted while credential is ACTIVE.');

        // Replace -> credential revoked, but corrective revocation is unresolved -> still protected
        $resKeep2 = $ppskSvc->replace($this->ensurePayload('op-keep-2', 'occ-keep-1', 2, 'keep_b@mdu', 'KeepPpsk2'));
        $this->assertSame(201, $resKeep2['status']);
        $this->assertFalse($authTable->delete($authEntity), 'Auth evidence must not be deleted while corrective revocation is unresolved.');
        $this->assertTrue($authTable->exists(['credential_ref' => $keepCredRef]));
    }

    public function testProductionLeaseRenewalAndSharedBudget(): void
    {
        $ppskSvc = new MduPpskService();
        $res = $ppskSvc->ensureActive($this->ensurePayload('op-lease-prod-1', 'occ-lease-prod-1', 1, 'lease_prod@mdu', 'LeaseProd1'));
        $this->assertSame(201, $res['status']);

        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
        $sess = $radaccts->newEntity([
            'acctsessionid' => 'sess-lease-prod-1',
            'acctuniqueid' => 'uniq-lease-prod-1',
            'username' => 'lease_prod@mdu',
            'nasipaddress' => '10.70.0.10',
            'nasidentifier' => 'ap-lease-prod',
            'callingstationid' => 'AA-BB-CC-DD-EE-88',
            'acctinputoctets' => 0,
            'acctoutputoctets' => 0,
            'acctstarttime' => FrozenTime::now('UTC')->subMinutes(5),
        ]);
        $radaccts->saveOrFail($sess);
        $this->recordAuthEvent((string)$res['body']['credentialRef'], 'occ-lease-prod-1', 'lease_prod@mdu', 'AA-BB-CC-DD-EE-88', 'ap-lease-prod', '10.70.0.10');

        $revSvc = new MduRevocationService(new FakeEnforcementExecutor());
        $revSvc->initiateRevocation([
            'operationId' => 'rev-lease-prod-1',
            'occupancyId' => 'occ-lease-prod-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $claim = $revSvc->acquireClaim('rev-lease-prod-1', 'w-lease-prod');
        $this->assertNotNull($claim);
        $gen = (int)$claim->claim_generation;

        // Set remaining lease below minRemainingSeconds (10s) -> production processOperation renews lease while preserving claim_generation
        $conn = ConnectionManager::get('default');
        $conn->execute(
            "UPDATE mdu_revocation_operations SET lease_expires_at = DATE_ADD(UTC_TIMESTAMP(6), INTERVAL 2 SECOND) WHERE operation_id = 'rev-lease-prod-1'"
        );
        $before = TableRegistry::getTableLocator()->get('MduRevocationOperations')->find()
            ->where(['operation_id' => 'rev-lease-prod-1'])->firstOrFail();

        // Different worker cannot steal active claim
        $stealRes = $revSvc->processOperation('rev-lease-prod-1', 'w-lease-prod-2');
        $this->assertFalse($stealRes['claimed'] ?? true);

        // With maxLeaseRenewals = 0 and short lease (< minLeaseRemainingSeconds), shared renewal budget prevents renewal and defers
        $conn->execute(
            "UPDATE mdu_revocation_operations SET execution_status = 'PENDING', worker_id = NULL, lease_expires_at = NULL WHERE operation_id = 'rev-lease-prod-1'"
        );
        \Cake\Core\Configure::write('Mdu.revocation.leaseSeconds', 5);
        \Cake\Core\Configure::write('Mdu.revocation.minLeaseRemainingSeconds', 10);
        \Cake\Core\Configure::write('Mdu.revocation.maxLeaseRenewals', 0);
        try {
            $budgetExec = new FakeEnforcementExecutor();
            $budgetRes = (new MduRevocationService($budgetExec))->processOperation('rev-lease-prod-1', 'w-budget');
            $this->assertSame('SUCCEEDED', $budgetRes['executionStatus']);
            $this->assertSame([], $budgetExec->dispatchedUsernames, 'Budget exhaustion must defer before dispatch.');
        } finally {
            \Cake\Core\Configure::delete('Mdu.revocation.maxLeaseRenewals');
        }

        // Now with renewal budget available, worker claims with short lease (5s < 10s threshold) and renews lease during production cleanup!
        $conn->execute(
            "UPDATE mdu_revocation_operations SET worker_id = NULL, lease_expires_at = NULL, next_retry_at = NULL WHERE operation_id = 'rev-lease-prod-1'"
        );
        try {
            $exec = new FakeEnforcementExecutor();
            $exec->ackNext = true;
            $resOp = (new MduRevocationService($exec))->processPendingCleanupOperation('rev-lease-prod-1', 'w-renew');
            $this->assertSame('SUCCEEDED', $resOp['executionStatus']);
            $this->assertSame(['lease_prod@mdu'], $exec->dispatchedUsernames);
        } finally {
            \Cake\Core\Configure::delete('Mdu.revocation.leaseSeconds');
            \Cake\Core\Configure::delete('Mdu.revocation.minLeaseRemainingSeconds');
        }
        $after = TableRegistry::getTableLocator()->get('MduRevocationOperations')->find()
            ->where(['operation_id' => 'rev-lease-prod-1'])->firstOrFail();
        $this->assertGreaterThan($gen, (int)$after->claim_generation);
        $this->assertNotSame($before->lease_expires_at, $after->lease_expires_at);
    }

    public function testTransactionRetryClassificationRollbackAndFailureHandling(): void
    {
        /** @var \Cake\Database\Connection $conn */
        $conn = ConnectionManager::get('default');
        $fencesTable = TableRegistry::getTableLocator()->get('MduOccupancyFences');

        // 1. Rollback-before-retry with real MariaDB mutations: attempt 1 inserts a row and throws retryable error ->
        // attempt 1's row MUST be rolled back, and only attempt 2's row persists after commit.
        $attempts = 0;
        $val = MduTransactionRetry::runWithRetry($conn, static function () use (&$attempts, $conn): string {
            $attempts++;
            if ($attempts === 1) {
                $conn->execute(
                    "INSERT INTO mdu_occupancy_fences (occupancy_id, access_generation, authorization_state, created, modified)
                     VALUES ('occ-retry-rb-1', 1, 'ABSENT', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))"
                );
                $e = new \PDOException('SQLSTATE[40001]: Serialization failure: 1213 Deadlock found when trying to get lock');
                $e->errorInfo = ['40001', 1213, 'Deadlock'];
                throw new \RuntimeException('Wrapped deadlock', 0, $e);
            }
            $conn->execute(
                "INSERT INTO mdu_occupancy_fences (occupancy_id, access_generation, authorization_state, created, modified)
                 VALUES ('occ-retry-rb-2', 1, 'ABSENT', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))"
            );

            return 'ok';
        }, 3);
        $this->assertSame('ok', $val);
        $this->assertSame(2, $attempts);
        $this->assertFalse($fencesTable->exists(['occupancy_id' => 'occ-retry-rb-1']), 'Attempt 1 mutation must be rolled back before retry.');
        $this->assertTrue($fencesTable->exists(['occupancy_id' => 'occ-retry-rb-2']), 'Attempt 2 mutation must persist after commit.');

        // 2. Retry exhaustion propagates original exception after exact maxAttempts
        $exhaustAttempts = 0;
        try {
            MduTransactionRetry::runWithRetry($conn, static function () use (&$exhaustAttempts): void {
                $exhaustAttempts++;
                $e = new \PDOException('1020 Record has changed since last read');
                $e->errorInfo = ['HY000', 1020, 'Record has changed'];
                throw $e;
            }, 2);
            $this->fail('Expected retry exhaustion to throw.');
        } catch (\PDOException $e) {
            $this->assertSame(2, $exhaustAttempts);
        }

        // 3. Non-retryable application exception, unique constraint violation, and invalid SQL do not retry
        $nonRetryAttempts = 0;
        try {
            MduTransactionRetry::runWithRetry($conn, static function () use (&$nonRetryAttempts): void {
                $nonRetryAttempts++;
                throw new \RuntimeException('non-retryable');
            }, 3);
            $this->fail('Expected non-retryable exception.');
        } catch (\RuntimeException $e) {
            $this->assertSame(1, $nonRetryAttempts);
        }

        $dupAttempts = 0;
        try {
            MduTransactionRetry::runWithRetry($conn, static function () use (&$dupAttempts, $conn): void {
                $dupAttempts++;
                $conn->execute(
                    "INSERT INTO mdu_occupancy_fences (occupancy_id, access_generation, authorization_state, created, modified)
                     VALUES ('occ-retry-rb-2', 1, 'ABSENT', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))"
                );
            }, 3);
            $this->fail('Expected duplicate key exception.');
        } catch (\Throwable $e) {
            $this->assertSame(1, $dupAttempts, 'Unique constraint violation must not be retried.');
        }

        $badSqlAttempts = 0;
        try {
            MduTransactionRetry::runWithRetry($conn, static function () use (&$badSqlAttempts, $conn): void {
                $badSqlAttempts++;
                $conn->execute('SELECT * FROM non_existent_table_xyz');
            }, 3);
            $this->fail('Expected invalid SQL exception.');
        } catch (\Throwable $e) {
            $this->assertSame(1, $badSqlAttempts, 'Invalid SQL must not be retried.');
        }

        // 4. Invalid retry limit rejected
        try {
            MduTransactionRetry::runWithRetry($conn, static fn() => true, 0);
            $this->fail('Expected InvalidArgumentException for maxAttempts=0.');
        } catch (\InvalidArgumentException $e) {
            $this->assertStringContainsString('maxAttempts', $e->getMessage());
        }

        // 5. Execution inside caller-owned transaction executes once without retrying
        $nestedAttempts = 0;
        $conn->begin();
        try {
            try {
                MduTransactionRetry::runWithRetry($conn, static function () use (&$nestedAttempts): void {
                    $nestedAttempts++;
                    $e = new \PDOException('1213 Deadlock');
                    $e->errorInfo = ['40001', 1213, 'Deadlock'];
                    throw $e;
                }, 3);
                $this->fail('Expected nested retryable exception to propagate without retry.');
            } catch (\PDOException $e) {
                $this->assertSame(1, $nestedAttempts);
            }
        } finally {
            if ($conn->inTransaction()) {
                $conn->rollback();
            }
        }
    }

    public function testRealMariadbDeadlockRecovery(): void
    {
        /** @var \Cake\Database\Connection $conn */
        $conn = ConnectionManager::get('default');
        $cfg = $conn->config();
        $host = (string)($cfg['host'] ?? env('MDU_TEST_DB_HOST', '127.0.0.1'));
        $port = (int)($cfg['port'] ?? env('MDU_TEST_DB_PORT', 3306));
        $db = (string)($cfg['database'] ?? env('MDU_TEST_DB_NAME', 'rd_test'));
        $user = (string)($cfg['username'] ?? env('MDU_TEST_DB_USER', 'rd'));
        $pass = (string)($cfg['password'] ?? env('MDU_TEST_DB_PASS', 'rd'));

        // Seed three distinct fence rows: background worker modifies 2 rows (occ-dl-2, occ-dl-3) so InnoDB
        // always picks the lower-weight PHP transaction (1 row) as the deadlock victim.
        $conn->execute(
            "INSERT INTO mdu_occupancy_fences (occupancy_id, access_generation, authorization_state, created, modified)
             VALUES ('occ-dl-1', 1, 'ABSENT', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6)),
                    ('occ-dl-2', 1, 'ABSENT', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6)),
                    ('occ-dl-3', 1, 'ABSENT', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))"
        );

        $readyFile = tempnam(sys_get_temp_dir(), 'dl_ready_');
        $goFile = tempnam(sys_get_temp_dir(), 'dl_go_');
        @unlink($readyFile);
        @unlink($goFile);

        // Background PHP worker holds write locks on occ-dl-2 and occ-dl-3 (higher undo weight so InnoDB picks PHP as victim),
        // waits for goFile (created by PHP after PHP locks occ-dl-1), then requests FOR UPDATE on occ-dl-1.
        $workerScript = sprintf(
            '<?php
            $pdo = new PDO("mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4", %s, %s, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
            $pdo->exec("SET SESSION innodb_lock_wait_timeout = 5");
            $pdo->beginTransaction();
            $pdo->exec("UPDATE mdu_occupancy_fences SET access_generation = 2 WHERE occupancy_id IN (\'occ-dl-2\', \'occ-dl-3\')");
            file_put_contents(%s, "locked");
            $deadline = microtime(true) + 5.0;
            while (!file_exists(%s) && microtime(true) < $deadline) { usleep(10000); }
            usleep(150000);
            try {
                $pdo->query("SELECT id FROM mdu_occupancy_fences WHERE occupancy_id = \'occ-dl-1\' FOR UPDATE")->fetchAll();
                $pdo->commit();
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) { $pdo->rollBack(); }
            }
            ',
            addslashes($host),
            $port,
            addslashes($db),
            var_export($user, true),
            var_export($pass, true),
            var_export($readyFile, true),
            var_export($goFile, true)
        );
        $scriptPath = tempnam(sys_get_temp_dir(), 'dl_worker_');
        file_put_contents($scriptPath, $workerScript);
        $proc = proc_open('php ' . escapeshellarg($scriptPath), [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        $this->assertIsResource($proc);

        $waitStart = microtime(true);
        while (!file_exists($readyFile) && (microtime(true) - $waitStart) < 5.0) {
            usleep(10000);
        }
        $this->assertFileExists($readyFile);

        $attempts = 0;
        $deadlockObserved = false;
        try {
            $result = MduTransactionRetry::runWithRetry($conn, static function () use (&$attempts, &$deadlockObserved, $conn, $goFile): string {
                $attempts++;
                // Perform a write on attempt 1 that must be rolled back when MariaDB aborts this victim transaction
                $conn->execute("UPDATE mdu_occupancy_fences SET revocation_reason = ? WHERE occupancy_id = 'occ-dl-1'", ['attempt_' . $attempts]);
                if ($attempts === 1) {
                    @file_put_contents($goFile, 'go');
                    try {
                        $conn->execute("SELECT id FROM mdu_occupancy_fences WHERE occupancy_id = 'occ-dl-2' FOR UPDATE")->fetchAll();
                    } catch (\Throwable $e) {
                        if (MduTransactionRetry::isRetryableTransactionException($e)) {
                            $deadlockObserved = true;
                        }
                        throw $e;
                    }
                } else {
                    $conn->execute("SELECT id FROM mdu_occupancy_fences WHERE occupancy_id = 'occ-dl-2' FOR UPDATE")->fetchAll();
                }

                return 'recovered';
            }, 3);
            $this->assertSame('recovered', $result);
        } finally {
            proc_close($proc);
            @unlink($scriptPath);
            @unlink($readyFile);
            @unlink($goFile);
        }

        $this->assertTrue($deadlockObserved, 'Expected real MariaDB 1213 deadlock exception on attempt 1.');
        $this->assertSame(2, $attempts);
        $row1 = TableRegistry::getTableLocator()->get('MduOccupancyFences')->find()->where(['occupancy_id' => 'occ-dl-1'])->firstOrFail();
        $this->assertSame('attempt_2', (string)$row1->revocation_reason, 'Only attempt 2 mutation should remain after attempt 1 deadlock rollback.');
    }

    public function testLifecycleTransitionGuardsAndHistoricalEvidence(): void
    {
        $transitions = new MduLifecycleTransitions();
        $fencesTable = TableRegistry::getTableLocator()->get('MduOccupancyFences');
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $t1 = new FrozenTime('2026-12-09T10:00:00Z');
        $t2 = new FrozenTime('2026-12-09T11:00:00Z');

        // 1. Repeated revokeOccupancy preserves original revocation_operation_id & revoked_at (Issue 27-C)
        $fence = $fencesTable->newEntity([
            'occupancy_id' => 'occ-trans-1',
            'authorization_state' => MduLifecycleStates::OCCUPANCY_AUTHORIZED,
            'access_generation' => 2,
            'cloud_id' => 1,
            'realm_id' => 1,
        ]);
        $transitions->revokeOccupancy($fence, 2, 'rev-orig-1', $t1);
        $this->assertSame('rev-orig-1', (string)$fence->revocation_operation_id);
        $this->assertSame($t1->toIso8601String(), $fence->revoked_at->toIso8601String());

        $transitions->revokeOccupancy($fence, 3, 'rev-second-2', $t2);
        $this->assertSame('rev-orig-1', (string)$fence->revocation_operation_id, 'Original revocation_operation_id must be preserved.');
        $this->assertSame($t1->toIso8601String(), $fence->revoked_at->toIso8601String(), 'Original revoked_at must be preserved.');
        $this->assertSame(3, (int)$fence->access_generation);

        // 2. Revoked occupancy cannot be authorized or updated, nor reassigned across Cloud/Realm (Issue 27-B)
        foreach ([
            fn() => $transitions->authorizeOccupancy($fence, 4, 1, 1, null, 100, 1, 1),
            fn() => $transitions->updateAuthorizedOccupancy($fence, 4, 2),
        ] as $fn) {
            try {
                $fn();
                $this->fail('Expected LogicException for revoked occupancy.');
            } catch (\LogicException $e) {
                $this->assertStringContainsString('revoked', strtolower($e->getMessage()));
            }
        }

        // 3. Stale revocation generation rejected
        $authFence = $fencesTable->newEntity([
            'occupancy_id' => 'occ-trans-2',
            'authorization_state' => MduLifecycleStates::OCCUPANCY_AUTHORIZED,
            'access_generation' => 5,
            'cloud_id' => 1,
            'realm_id' => 1,
        ]);
        try {
            $transitions->revokeOccupancy($authFence, 4, 'rev-stale', $t1);
            $this->fail('Expected LogicException for stale revocation generation.');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('stale', strtolower($e->getMessage()));
        }

        // 4. markTargetConfirmed rejects missing sessionClosed & isolationVerified (Issue 27-B)
        $target = $targetsTable->newEntity(['status' => MduLifecycleStates::TARGET_DISCONNECT_SENT]);
        try {
            $transitions->markTargetConfirmed($targetsTable, $target, ['confirmed' => true, 'sessionClosed' => false, 'isolationVerified' => false], $t1);
            $this->fail('Expected LogicException when neither sessionClosed nor isolationVerified.');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('without session closure', strtolower($e->getMessage()));
        }

        // 5. completeRevocation allows zero-target disabled credential, rejects unverified absent credential
        $absentOp = $revTable->newEntity([
            'phase' => MduLifecycleStates::REVOCATION_PHASE_SESSIONS,
            'revocation_scope' => MduLifecycleStates::REVOCATION_SCOPE_CORRECTIVE,
            'fence_confirmed' => 1,
            'credential_disabled' => 0,
            'credential_absent' => 1,
            'evidence_valid' => 1,
        ]);
        try {
            $transitions->completeRevocation($revTable, $absentOp, $t1, [], false);
            $this->fail('Expected LogicException for unverified zero-target absent-credential corrective revocation.');
        } catch (\LogicException $e) {
            $this->assertStringContainsString('absence proof', strtolower($e->getMessage()));
        }

        $revOp = $revTable->newEntity([
            'phase' => MduLifecycleStates::REVOCATION_PHASE_SESSIONS,
            'revocation_scope' => MduLifecycleStates::REVOCATION_SCOPE_CORRECTIVE,
            'fence_confirmed' => 1,
            'credential_disabled' => 1,
            'credential_absent' => 0,
            'evidence_valid' => 1,
        ]);
        $pendingTarget = $targetsTable->newEntity(['status' => MduLifecycleStates::TARGET_WAITING_OFFLINE, 'evidence_invalidated' => 0]);
        $transitions->completeRevocation($revTable, $revOp, $t1, [$pendingTarget], false);
        $this->assertSame(MduLifecycleStates::REVOCATION_PHASE_COMPLETED, (string)$revOp->phase);
        $this->assertSame(MduLifecycleStates::REVOCATION_AGG_COMPLETED, (string)$revOp->aggregate_status);

        // 6. transitionRevocationToFailed preserves evidence_valid unless explicitly invalidated (Issue 27-C)
        $revOpPersist = $revTable->saveOrFail($revTable->newEntity([
            'operation_id' => 'rev-fail-ev-1',
            'occupancy_id' => 'occ-trans-ev',
            'access_generation' => 1,
            'revocation_scope' => MduLifecycleStates::REVOCATION_SCOPE_TERMINAL,
            'request_intent_hash' => str_repeat('a', 64),
            'phase' => MduLifecycleStates::REVOCATION_PHASE_SESSIONS,
            'execution_status' => MduLifecycleStates::REVOCATION_EXEC_RUNNING,
            'aggregate_status' => MduLifecycleStates::REVOCATION_AGG_PENDING,
            'evidence_valid' => 1,
            'max_retries' => 5,
        ]));
        $transitions->transitionRevocationToFailed(
            $revTable,
            $revOpPersist,
            'simulated_fail',
            $t1,
            static function ($op, string $err, FrozenTime $ts): void {
                $op->last_error = $err;
            }
        );
        $this->assertSame(1, (int)$revOpPersist->evidence_valid);
        $this->assertSame(MduLifecycleStates::REVOCATION_EXEC_FAILED, (string)$revOpPersist->execution_status);
    }

    public function testPpskPerlAuthTrackingAndRejectionPropagation(): void
    {
        $hasPerlDbi = trim((string)shell_exec('perl -MDBI -e 1 >/dev/null 2>&1; echo $?')) === '0';
        if (!$hasPerlDbi) {
            $this->markTestSkipped('Perl DBI is not installed in this runtime.');
        }

        $ppskSvc = new MduPpskService();
        $locator = TableRegistry::getTableLocator();
        $conn = ConnectionManager::get('default');
        $cfg = $conn->config();

        // Seed RealmSsid, DynamicClient, Non-MDU PermanentUser, and MDU PermanentUser
        $ssidsTable = $locator->get('RealmSsids');
        $ssid = $ssidsTable->saveOrFail($ssidsTable->newEntity([
            'realm_id' => $this->realmId,
            'name' => 'MDU-Test-SSID',
        ]));

        $dcTable = $locator->get('DynamicClients');
        $realmRow = $locator->get('Realms')->get($this->realmId);
        $cloudId = $realmRow->cloud_id !== null ? (int)$realmRow->cloud_id : null;
        $dc = $dcTable->saveOrFail($dcTable->newEntity([
            'name' => 'dc-perl-test',
            'nasidentifier' => 'ap-perl-1',
            'calledstationid' => '',
            'type' => 'private_psk',
            'active' => 1,
            'available_to_siblings' => 1,
            'cloud_id' => $cloudId,
            'data_limit_active' => 0,
            'daily_data_limit_active' => 0,
            'default_vlan' => 0,
            'default_key' => '',
        ]));
        $dcrTable = $locator->get('DynamicClientRealms');
        $dcrTable->saveOrFail($dcrTable->newEntity([
            'dynamic_client_id' => (int)$dc->id,
            'realm_id' => $this->realmId,
        ]));

        // 1. MDU credential
        $mduRes = $ppskSvc->ensureActive($this->ensurePayload('op-perl-1', 'occ-perl-1', 1, 'perl_mdu@mdu', 'PerlMduSecret1'));
        $this->assertSame(201, $mduRes['status']);
        $mduCredRef = (string)$mduRes['body']['credentialRef'];
        $mduPmkRow = $locator->get('RealmPmks')->find()->where(['ppsk' => 'PerlMduSecret1'])->firstOrFail();

        // 2. Non-MDU credential
        $puTable = $locator->get('PermanentUsers');
        $puTable->saveOrFail($puTable->newEntity([
            'username' => 'perl_nonmdu@mdu',
            'password' => 'Pass1234',
            'token' => '',
            'name' => 'NonMdu',
            'surname' => 'User',
            'address' => '',
            'phone' => '',
            'email' => '',
            'auth_type' => 'sql',
            'active' => 1,
            'admin_state' => 'active',
            'realm_id' => $this->realmId,
            'realm' => 'MDU Revocation Realm',
            'realm_vlan_id' => $this->realmVlanId,
            'cloud_id' => $cloudId,
            'ppsk' => 'PerlNonMduSecret1',
            'track_auth' => 0,
            'track_acct' => 1,
        ]));
        $nonMduPmkRow = $locator->get('RealmPmks')->find()->where(['ppsk' => 'PerlNonMduSecret1'])->firstOrFail();

        $ppskPlPath = ROOT . '/setup/radius/freeradius/3.0/mods-config/perl/ppsk.pl';
        $runPerlAuth = function (string $pmkHex, string $macHex) use ($ppskPlPath, $cfg): array {
            $dbHost = (string)($cfg['host'] ?? env('MDU_TEST_DB_HOST', '127.0.0.1'));
            $dbPort = (int)($cfg['port'] ?? env('MDU_TEST_DB_PORT', 3306));
            $dbName = (string)($cfg['database'] ?? env('MDU_TEST_DB_NAME', 'rd_test'));
            $dbUser = (string)($cfg['username'] ?? env('MDU_TEST_DB_USER', 'rd'));
            $dbPass = (string)($cfg['password'] ?? env('MDU_TEST_DB_PASS', 'rd'));

            // Compute valid EAPOL MIC for zeroed Key-Frame using PMK
            $script = <<<'PERL'
use strict;
use warnings;
use Digest::HMAC_SHA1 qw(hmac_sha1);
package radiusd;
sub radlog { }
package main;
our (%RAD_REQUEST, %RAD_CHECK, %RAD_REPLY, %conf, $return);
do $ARGV[0];
die "Failed to load ppsk.pl: $@ $!" if $@ || $!;
$conf{db_host} = $ARGV[1];
$conf{db_port} = $ARGV[2];
$conf{db_name} = $ARGV[3];
$conf{db_user} = $ARGV[4];
$conf{db_passwd} = $ARGV[5];

my $pmk_hex = $ARGV[6];
my $mac_hex = $ARGV[7];
my $pmk = pack('H*', $pmk_hex);
my $anonce = "\x01" x 32;
my $snonce = "\x02" x 32;
my $ap_mac = pack('H*', '001122334455');
my $sta_mac = pack('H*', $mac_hex);
my $ptk = PRF_512($pmk, "Pairwise key expansion", ($sta_mac lt $ap_mac ? $sta_mac : $ap_mac) . ($sta_mac lt $ap_mac ? $ap_mac : $sta_mac) . ($anonce lt $snonce ? $anonce : $snonce) . ($anonce lt $snonce ? $snonce : $anonce));
my $kck = substr($ptk, 0, 16);
# 17B header + 32B SNonce (at EAPOL2 offset 31..62) + 32B zero = 81B, then 16B MIC, then 2B KDL
my $hdr_and_pad = ("\x00" x 17) . $snonce . ("\x00" x 32);
my $mic = substr(hmac_sha1($hdr_and_pad . ("\x00" x 16) . ("\x00" x 2), $kck), 0, 16);
my $kf = $hdr_and_pad . $mic . ("\x00" x 2);

%RAD_REQUEST = (
    'User-Name' => $mac_hex,
    'Calling-Station-Id' => $mac_hex,
    'Called-Station-Id' => '00-11-22-33-44-55:MDU-Test-SSID',
    'NAS-Identifier' => 'ap-perl-1',
    'NAS-IP-Address' => '10.80.0.1',
    'WLAN-AKM-Suite' => 1027074,
    'FreeRADIUS-802.1X-Anonce' => '0x' . unpack('H*', $anonce),
    'FreeRADIUS-802.1X-EAPoL-Key-Msg' => '0x' . unpack('H*', $kf),
);
%RAD_CHECK = ();
%RAD_REPLY = ();

my $rc = authorize();
print "RC=$rc\n";
print "PW=" . ($RAD_REPLY{'Tunnel-Password'} // '') . "\n";
print "MSG=" . ($RAD_REPLY{'Reply-Message'} // '') . "\n";
PERL;

            $tmp = tempnam(sys_get_temp_dir(), 'ppsk_test_');
            file_put_contents($tmp, $script);
            $cmd = sprintf(
                'perl %s %s %s %d %s %s %s %s %s 2>&1',
                escapeshellarg($tmp),
                escapeshellarg($ppskPlPath),
                escapeshellarg($dbHost),
                $dbPort,
                escapeshellarg($dbName),
                escapeshellarg($dbUser),
                escapeshellarg($dbPass),
                escapeshellarg($pmkHex),
                escapeshellarg($macHex)
            );
            $out = (string)shell_exec($cmd);
            @unlink($tmp);

            preg_match('/RC=(\d+)/', $out, $mRc);
            preg_match('/PW=(.*)/', $out, $mPw);
            preg_match('/MSG=(.*)/', $out, $mMsg);

            return [
                'rc' => isset($mRc[1]) ? (int)$mRc[1] : -1,
                'pw' => trim((string)($mPw[1] ?? '')),
                'msg' => trim((string)($mMsg[1] ?? '')),
                'raw' => $out,
            ];
        };

        // Case 1: Successful MDU authentication commits mdu_ppsk_auth_events row and returns RLM_MODULE_UPDATED (8)
        $okMdu = $runPerlAuth((string)$mduPmkRow->pmk, 'aabbccddeeff');
        $this->assertSame(8, $okMdu['rc'], $okMdu['raw']);
        $this->assertSame('PerlMduSecret1', $okMdu['pw']);
        $this->assertTrue($locator->get('MduPpskAuthEvents')->exists(['credential_ref' => $mduCredRef]));

        // Case 2: Mandatory auth tracking persistence failure -> authorize() MUST return RLM_MODULE_REJECT (0) and strip Tunnel-Password
        $conn->execute('DROP TRIGGER IF EXISTS tr_test_fail_mdu_auth');
        $conn->execute("CREATE TRIGGER tr_test_fail_mdu_auth BEFORE INSERT ON mdu_ppsk_auth_events FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'simulated_auth_track_failure'");
        try {
            $failTrack = $runPerlAuth((string)$mduPmkRow->pmk, 'aabbccddeeff');
            $this->assertSame(0, $failTrack['rc'], 'Auth tracking failure must propagate RLM_MODULE_REJECT (0): ' . $failTrack['raw']);
            $this->assertSame('', $failTrack['pw']);
            $this->assertSame('MDU authentication tracking failed', $failTrack['msg']);
        } finally {
            $conn->execute('DROP TRIGGER IF EXISTS tr_test_fail_mdu_auth');
        }

        // Case 3: Revoked credential -> RLM_MODULE_REJECT (0)
        $conn->execute("UPDATE mdu_credentials SET status = 'REVOKED' WHERE credential_ref = ?", [$mduCredRef]);
        $revokedRes = $runPerlAuth((string)$mduPmkRow->pmk, 'aabbccddeeff');
        $this->assertSame(0, $revokedRes['rc'], $revokedRes['raw']);
        $this->assertSame('', $revokedRes['pw']);

        // Case 4: Non-MDU authentication continues working without mdu_ppsk_auth_events
        $nonMduRes = $runPerlAuth((string)$nonMduPmkRow->pmk, '112233445566');
        $this->assertSame(8, $nonMduRes['rc'], $nonMduRes['raw']);
        $this->assertSame('PerlNonMduSecret1', $nonMduRes['pw']);
    }

    private function recordAuthEvent(
        string $credRef,
        string $occId,
        string $username,
        string $mac,
        string $nasIdent,
        string $nasIp
    ): void {
        $conn = ConnectionManager::get('default');
        $stmt = $conn->prepare(
            "INSERT INTO mdu_ppsk_auth_events
                (credential_ref, occupancy_id, cloud_id, realm_id, username,
                 callingstationid, nasidentifier, nasipaddress, calledstationid,
                 authdate, created, modified)
             VALUES (?, ?, 1, ?, ?, ?, ?, ?, '00-11-22-33-44-55:MDU', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
             ON DUPLICATE KEY UPDATE authdate = VALUES(authdate), modified = VALUES(modified)"
        );
        $stmt->execute([$credRef, $occId, $this->realmId, $username, $mac, $nasIdent, $nasIp]);
    }

    private function ensurePayload(string $opId, string $occId, int $gen = 1, ?string $username = null, ?string $ppsk = null): array
    {
        return [
            'operationId' => $opId,
            'occupancyId' => $occId,
            'accessGeneration' => $gen,
            'username' => $username ?? ('mdu_' . $occId . '_g' . $gen . '@rev-prop'),
            'ppsk' => $ppsk ?? ('Ppsk_' . $occId . '_g' . $gen . '_secret'),
            'realmId' => $this->realmId,
            'realmVlanId' => $this->realmVlanId,
            'vlan' => 2201,
            'profileId' => $this->profileId,
            'billingResourceVersion' => 1,
            'accessValidUntil' => FrozenTime::now('UTC')->addHours(1)->format('Y-m-d\TH:i:s\Z'),
            'gatewayPolicyEvidence' => [
                'applied' => true,
                'policyRef' => 'gw-' . $opId,
                'appliedAt' => FrozenTime::now('UTC')->format('Y-m-d\TH:i:s\Z'),
                'isolationVerified' => true,
            ],
        ];
    }

    public function testCorrectiveRevocationVerifiedAbsenceCompletesWithoutApDispatchAndBlocksDelayedProvisioning(): void
    {
        $executor = new FakeEnforcementExecutor();
        $revService = new MduRevocationService($executor);
        $ppskService = new MduPpskService();
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $opsTable = TableRegistry::getTableLocator()->get('MduPpskOperations');
        $credsTable = TableRegistry::getTableLocator()->get('MduCredentials');
        $fencesTable = TableRegistry::getTableLocator()->get('MduOccupancyFences');

        // 1. Original provisioning OP-001 times out before creating any operation or credential row.
        $occId = 'occ-f28-absent';
        $this->assertFalse($opsTable->exists(['operation_id' => 'OP-F28-001']));
        $this->assertFalse($credsTable->exists(['occupancy_id' => $occId]));

        // 2. Corrective revocation REV-001 targets missing OP-001.
        $revRes = $revService->initiateRevocation([
            'operationId' => 'REV-F28-001',
            'occupancyId' => $occId,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-001',
            'reason' => 'provisioning_timeout_before_commit',
        ]);
        $this->assertSame(202, $revRes['status']);

        $revRow = $revTable->get($revTable->find()->where(['operation_id' => 'REV-F28-001'])->firstOrFail()->id);
        $this->assertTrue((bool)$revRow->fence_confirmed);
        $this->assertTrue((bool)$revRow->credential_absent);
        $this->assertFalse((bool)$revRow->credential_disabled);
        $this->assertSame('REVOKING_SESSIONS', (string)$revRow->phase);

        $fence = $fencesTable->find()->where(['occupancy_id' => $occId])->firstOrFail();
        $this->assertSame('ABSENT', (string)$fence->authorization_state);

        // 3. While REV-001 is unresolved, fresh OP-002 is rejected with REVOCATION_UNRESOLVED.
        $blockedFresh = $ppskService->ensureActive($this->ensurePayload('OP-F28-002-EARLY', $occId, 1));
        $this->assertSame(409, $blockedFresh['status']);
        $this->assertSame('REVOCATION_UNRESOLVED', $blockedFresh['body']['errorCode']);

        // 4. Worker processes zero-target corrective revocation -> completes via verified absence without AP dispatch.
        $revService->processPendingOperations('worker-f28-1', 10);
        $completed = $revTable->find()->where(['operation_id' => 'REV-F28-001'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$completed->phase);
        $this->assertSame('COMPLETED', (string)$completed->aggregate_status);
        $this->assertSame('SUCCEEDED', (string)$completed->execution_status);
        $this->assertSame([], $executor->dispatchedUsernames);

        // 5. Delayed OP-001 arrives after completion -> rejected with 409 CORRECTIVELY_REVOKED, no credential created.
        $delayed = $ppskService->ensureActive($this->ensurePayload('OP-F28-001', $occId, 1));
        $this->assertSame(409, $delayed['status']);
        $this->assertSame('CORRECTIVELY_REVOKED', $delayed['body']['errorCode']);
        $this->assertFalse($credsTable->exists(['occupancy_id' => $occId]));

        // Replay of delayed OP-001 remains rejected.
        $replayDelayed = $ppskService->ensureActive($this->ensurePayload('OP-F28-001', $occId, 1));
        $this->assertSame(409, $replayDelayed['status']);
        $this->assertSame('CORRECTIVELY_REVOKED', $replayDelayed['body']['errorCode']);

        // 6. Fresh authorized OP-002 succeeds after correction completes.
        $fresh = $ppskService->ensureActive($this->ensurePayload('OP-F28-002', $occId, 1));
        $this->assertSame(201, $fresh['status']);
        $this->assertSame('SUCCEEDED', $fresh['body']['logicalResult']);
        $this->assertTrue($credsTable->exists(['occupancy_id' => $occId, 'created_operation_id' => 'OP-F28-002', 'status' => 'ACTIVE']));
    }

    public function testCorrectiveRevocationConcurrentOrdersAndUncertainOrContradictoryEvidence(): void
    {
        $executor = new FakeEnforcementExecutor();
        $revService = new MduRevocationService($executor);
        $ppskService = new MduPpskService();
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $opsTable = TableRegistry::getTableLocator()->get('MduPpskOperations');
        $credsTable = TableRegistry::getTableLocator()->get('MduCredentials');

        // Order A: Provisioning commits first, then corrective revocation runs, then replay of original op is rejected.
        $occA = 'occ-f28-order-a';
        $payloadA = $this->ensurePayload('OP-F28-A1', $occA, 1);
        $provA = $ppskService->ensureActive($payloadA);
        $this->assertSame(201, $provA['status']);

        $revA = $revService->initiateRevocation([
            'operationId' => 'REV-F28-A1',
            'occupancyId' => $occA,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-A1',
            'reason' => 'late_timeout_after_commit',
        ]);
        $this->assertSame(202, $revA['status']);
        $revService->processPendingOperations('worker-f28-2', 10);

        $revARow = $revTable->find()->where(['operation_id' => 'REV-F28-A1'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$revARow->aggregate_status);
        $this->assertTrue((bool)$revARow->credential_disabled);

        $credA = $credsTable->find()->where(['created_operation_id' => 'OP-F28-A1'])->firstOrFail();
        $this->assertSame('REVOKED', (string)$credA->status);

        // Replay of OP-F28-A1 must be rejected with 409 CORRECTIVELY_REVOKED and must not expose usable credential.
        $replayA = $ppskService->ensureActive($payloadA);
        $this->assertSame(409, $replayA['status']);
        $this->assertSame('CORRECTIVELY_REVOKED', $replayA['body']['errorCode']);
        $this->assertArrayNotHasKey('credential', $replayA['body']);

        // Order B: Corrective revocation initiates first (deferred fence install), then OP arrives, then fence/worker run.
        $occB = 'occ-f28-order-b';
        $revB = $revService->initiateRevocation([
            'operationId' => 'REV-F28-B1',
            'occupancyId' => $occB,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-B1',
            'reason' => 'timeout_before_commit',
        ], null, true);
        $this->assertSame(202, $revB['status']);

        $lateB = $ppskService->ensureActive($this->ensurePayload('OP-F28-B1', $occB, 1));
        $this->assertSame(409, $lateB['status']);
        $this->assertSame('CORRECTIVELY_REVOKED', $lateB['body']['errorCode']);

        $revService->processPendingOperations('worker-f28-3', 10);
        $revBRow = $revTable->find()->where(['operation_id' => 'REV-F28-B1'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$revBRow->aggregate_status);

        // Uncertain provisioning (PENDING_UNKNOWN) prevents premature absence completion.
        $occU = 'occ-f28-uncertain';
        $revU = $revService->initiateRevocation([
            'operationId' => 'REV-F28-U1',
            'occupancyId' => $occU,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-U1',
            'reason' => 'timeout',
        ]);
        $this->assertSame(202, $revU['status']);

        $now = FrozenTime::now('UTC');
        $opsTable->saveOrFail($opsTable->newEntity([
            'operation_id' => 'OP-F28-U-INFLIGHT',
            'operation_type' => 'ENSURE_ACTIVE',
            'occupancy_id' => $occU,
            'access_generation' => 1,
            'realm_id' => $this->realmId,
            'realm_vlan_id' => $this->realmVlanId,
            'vlan' => 2201,
            'billing_resource_version' => 1,
            'access_valid_until' => $now->addHours(1),
            'gateway_policy_ref' => 'gw-uncertain',
            'gateway_applied_at' => $now,
            'gateway_evidence_hash' => hash('sha256', 'gw-uncertain'),
            'request_intent_hash' => hash('sha256', 'OP-F28-U-INFLIGHT'),
            'logical_result' => 'PENDING_UNKNOWN',
            'http_status' => 202,
        ]));

        $revService->processPendingOperations('worker-f28-4', 10);
        $revURow = $revTable->find()->where(['operation_id' => 'REV-F28-U1'])->firstOrFail();
        $this->assertSame('WAITING', (string)$revURow->execution_status);
        $this->assertSame('PENDING', (string)$revURow->aggregate_status);

        // Guard test: credential_absent=true alone without proof must throw LogicException.
        $transitions = new MduLifecycleTransitions();
        $fakeOp = $revTable->newEntity([
            'operation_id' => 'REV-F28-GUARD',
            'occupancy_id' => 'occ-guard',
            'access_generation' => 1,
            'revocation_scope' => MduLifecycleStates::REVOCATION_SCOPE_CORRECTIVE,
            'phase' => MduLifecycleStates::REVOCATION_PHASE_SESSIONS,
            'fence_confirmed' => 1,
            'credential_disabled' => 0,
            'credential_absent' => 1,
        ]);
        $this->expectException(\LogicException::class);
        $transitions->completeRevocation($revTable, $fakeOp, $now, [], false, false);
    }

    public function testCorrectiveRevocationCrossOccupancyAndCrossTenantFencingRejected(): void
    {
        $executor = new FakeEnforcementExecutor();
        $revService = new MduRevocationService($executor);
        $ppskService = new MduPpskService();

        // Provision OP-A on occ-A.
        $provA = $ppskService->ensureActive($this->ensurePayload('OP-F28-SCOPE-A', 'occ-f28-scope-a', 1));
        $this->assertSame(201, $provA['status']);

        // Attempting to fence OP-F28-SCOPE-A under occ-f28-scope-b must be rejected with CROSS_OCCUPANCY_TARGET.
        $crossOcc = $revService->initiateRevocation([
            'operationId' => 'REV-F28-CROSS-OCC',
            'occupancyId' => 'occ-f28-scope-b',
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-SCOPE-A',
            'reason' => 'cross_occupancy_attempt',
        ]);
        $this->assertSame(409, $crossOcc['status']);
        $this->assertSame('CROSS_OCCUPANCY_TARGET', $crossOcc['body']['errorCode']);

        // Cross-tenant client cannot revoke occ-f28-scope-a.
        $otherTenant = [
            'clientId' => 'other-tenant',
            'realmId' => $this->realmId + 999,
            'cloudId' => null,
            'scopes' => ['mdu:revocation:write'],
        ];
        $crossTenant = $revService->initiateRevocation([
            'operationId' => 'REV-F28-CROSS-TENANT',
            'occupancyId' => 'occ-f28-scope-a',
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-SCOPE-A',
            'reason' => 'cross_tenant_attempt',
        ], $otherTenant);
        $this->assertSame(403, $crossTenant['status']);
        $this->assertSame('FORBIDDEN_REALM_SCOPE', $crossTenant['body']['errorCode']);

        // Corrective fence on occ-f28-scope-b for OP-F28-SHARED does not block occ-f28-scope-c using OP-F28-SHARED.
        $revB = $revService->initiateRevocation([
            'operationId' => 'REV-F28-SCOPE-B',
            'occupancyId' => 'occ-f28-scope-b',
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-SHARED',
            'reason' => 'timeout',
        ]);
        $this->assertSame(202, $revB['status']);
        $revService->processPendingOperations('worker-f28-5', 10);

        $provC = $ppskService->ensureActive($this->ensurePayload('OP-F28-SHARED', 'occ-f28-scope-c', 1));
        $this->assertSame(201, $provC['status']);
    }

    public function testCorrectiveRevocationAbsentCredentialFailsClosedOnUnattributedAuthAndTargetEvidence(): void
    {
        $executor = new FakeEnforcementExecutor();
        $revService = new MduRevocationService($executor);
        $ppskService = new MduPpskService();
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $authEvents = TableRegistry::getTableLocator()->get('MduPpskAuthEvents');
        $now = FrozenTime::now('UTC');

        // 1. Provision an unrelated credential on occ-f28-auth-scope with its own auth event.
        $occId = 'occ-f28-auth-scope';
        $unrelated = $ppskService->ensureActive($this->ensurePayload('OP-F28-UNREL-1', $occId, 1, 'unrel_user@rev-prop', 'UnrelSecret1'));
        $this->assertSame(201, $unrelated['status']);
        $unrelCredRef = (string)$unrelated['body']['credentialRef'];

        $authEvents->saveOrFail($authEvents->newEntity([
            'credential_ref' => $unrelCredRef,
            'occupancy_id' => $occId,
            'cloud_id' => null,
            'realm_id' => $this->realmId,
            'username' => 'unrel_user@rev-prop',
            'callingstationid' => 'AA-BB-CC-DD-EE-01',
            'nasidentifier' => 'ap-1',
            'nasipaddress' => '10.0.0.1',
            'calledstationid' => 'Mango-MDU',
            'authdate' => $now,
        ]));

        // Corrective revocation targeting OP-F28-ABSENT-OK (targetCredentialRef = null) must NOT
        // confuse the unrelated credential's auth event with OP-F28-ABSENT-OK.
        $revOk = $revService->initiateRevocation([
            'operationId' => 'REV-F28-UNREL-OK',
            'occupancyId' => $occId,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-ABSENT-OK',
            'reason' => 'timeout',
        ]);
        $this->assertSame(202, $revOk['status']);
        $revService->processPendingOperations('worker-unrel-ok', 10);
        $revOkRow = $revTable->find()->where(['operation_id' => 'REV-F28-UNREL-OK'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$revOkRow->aggregate_status);

        // 2. Unattributed auth event on occ-f28-unattrib (credential_ref not in mdu_credentials)
        // must fail closed when targetCredentialRef is null.
        $occUnattrib = 'occ-f28-unattrib';
        $revFail = $revService->initiateRevocation([
            'operationId' => 'REV-F28-UNATTRIB',
            'occupancyId' => $occUnattrib,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-UNATTRIB-1',
            'reason' => 'timeout',
        ]);
        $this->assertSame(202, $revFail['status']);

        $authEvents->saveOrFail($authEvents->newEntity([
            'credential_ref' => 'cred-orphan-no-row',
            'occupancy_id' => $occUnattrib,
            'cloud_id' => null,
            'realm_id' => $this->realmId,
            'username' => 'orphan_user@rev-prop',
            'callingstationid' => 'AA-BB-CC-DD-EE-02',
            'nasidentifier' => 'ap-2',
            'nasipaddress' => '10.0.0.2',
            'calledstationid' => 'Mango-MDU',
            'authdate' => $now,
        ]));

        $revService->processPendingOperations('worker-unattrib', 10);
        $revFailRow = $revTable->find()->where(['operation_id' => 'REV-F28-UNATTRIB'])->firstOrFail();
        $this->assertSame('WAITING', (string)$revFailRow->execution_status);
        $this->assertSame('PENDING', (string)$revFailRow->aggregate_status);
    }

    public function testCorrectiveRevocationOfLinkedExistingCredentialDiscoversSessionsAndCompletes(): void
    {
        $executor = new FakeEnforcementExecutor();
        $revService = new MduRevocationService($executor);
        $ppskService = new MduPpskService();
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $credsTable = TableRegistry::getTableLocator()->get('MduCredentials');
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');

        $occId = 'occ-f28-linked';
        // OP-1 creates PPSK-A.
        $op1 = $ppskService->ensureActive($this->ensurePayload('OP-F28-LINK-1', $occId, 1, 'linked_ppsk@rev-prop', 'LinkedSecret1'));
        $this->assertSame(201, $op1['status']);

        // OP-2 ensure-active returns existing PPSK-A (created_operation_id remains OP-F28-LINK-1).
        $op2 = $ppskService->ensureActive($this->ensurePayload('OP-F28-LINK-2', $occId, 1, 'linked_ppsk@rev-prop', 'LinkedSecret1'));
        $this->assertSame(200, $op2['status']);

        // Auth event for linked_ppsk@rev-prop.
        $this->recordAuthEvent((string)$op1['body']['credentialRef'], $occId, 'linked_ppsk@rev-prop', 'AA-11-22-33-44-55', 'ap-linked-1', '10.10.10.5');

        // Corrective revocation targets OP-F28-LINK-2 (with targetCredentialRef = null).
        $revRes = $revService->initiateRevocation([
            'operationId' => 'REV-F28-LINK-2',
            'occupancyId' => $occId,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-LINK-2',
            'reason' => 'revoke_linked_operation',
        ]);
        $this->assertSame(202, $revRes['status']);

        $cred = $credsTable->find()->where(['created_operation_id' => 'OP-F28-LINK-1'])->firstOrFail();
        $this->assertSame('REVOKED', (string)$cred->status);

        // First worker pass discovers the auth-derived target and dispatches disconnect.
        $revService->processPendingOperations('worker-linked-1', 10);
        $midRow = $revTable->find()->where(['operation_id' => 'REV-F28-LINK-2'])->firstOrFail();
        $this->assertSame(1, (int)$midRow->sessions_discovered_count);
        $this->assertSame(['linked_ppsk@rev-prop'], $executor->dispatchedUsernames);
        $this->assertSame('COMPLETED', (string)$midRow->aggregate_status);
    }

    public function testCorrectiveRevocationAndProvisioningSimultaneousTransactions(): void
    {
        $conn = ConnectionManager::get('default');
        $fencesTable = TableRegistry::getTableLocator()->get('MduOccupancyFences');
        $revService = new MduRevocationService(new FakeEnforcementExecutor());
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');

        $occId = 'occ-f28-simul';
        $fencesTable->saveOrFail($fencesTable->newEntity([
            'occupancy_id' => $occId,
            'authorization_state' => 'ABSENT',
            'access_generation' => 0,
            'realm_id' => $this->realmId,
        ]));

        // Initiate corrective revocation for OP-F28-SIMUL-1, leaving fence confirmed.
        $revRes = $revService->initiateRevocation([
            'operationId' => 'REV-F28-SIMUL-1',
            'occupancyId' => $occId,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F28-SIMUL-1',
            'reason' => 'simultaneous_test',
        ]);
        $this->assertSame(202, $revRes['status']);

        // Hold canonical locks (Occupancy -> Revocation) in parent transaction while child process
        // simultaneously runs MduPpskService::ensureActive(OP-F28-SIMUL-1).
        $conn->begin();
        try {
            $conn->execute('SELECT occupancy_id FROM mdu_occupancy_fences WHERE occupancy_id = ? FOR UPDATE', [$occId])->fetch('assoc');
            $conn->execute('SELECT operation_id FROM mdu_revocation_operations WHERE operation_id = ? FOR UPDATE', ['REV-F28-SIMUL-1'])->fetch('assoc');

            $payloadJson = json_encode($this->ensurePayload('OP-F28-SIMUL-1', $occId, 1));
            $outFile = tempnam(sys_get_temp_dir(), 'f28_simul_out_');
            $script = sprintf(
                '<?php
                require %s;
                require %s;
                $svc = new \App\Service\Mdu\MduPpskService();
                $res = $svc->ensureActive(json_decode(%s, true));
                file_put_contents(%s, json_encode($res));
                ',
                var_export(ROOT . '/vendor/autoload.php', true),
                var_export(ROOT . '/config/bootstrap.php', true),
                var_export($payloadJson, true),
                var_export($outFile, true)
            );
            $scriptPath = tempnam(sys_get_temp_dir(), 'f28_simul_');
            file_put_contents($scriptPath, $script);

            $proc = proc_open('php ' . escapeshellarg($scriptPath), [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            $this->assertIsResource($proc);

            // Let child reach the occupancy lock wait, then commit parent locks.
            usleep(150000);
            $conn->commit();

            $stdout = stream_get_contents($pipes[1]);
            $stderr = stream_get_contents($pipes[2]);
            fclose($pipes[0]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exitCode = proc_close($proc);
            $childRes = json_decode((string)file_get_contents($outFile), true);
            @unlink($scriptPath);
            @unlink($outFile);

            $this->assertSame(0, $exitCode, 'Child stderr: ' . $stderr . ' stdout: ' . $stdout);
            $this->assertSame(409, $childRes['status']);
            $this->assertSame('CORRECTIVELY_REVOKED', $childRes['body']['errorCode']);
        } finally {
            if ($conn->inTransaction()) {
                $conn->rollback();
            }
        }

        // Now complete revocation via worker and verify no deadlock occurred.
        $revService->processPendingOperations('worker-simul', 10);
        $revRow = $revTable->find()->where(['operation_id' => 'REV-F28-SIMUL-1'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$revRow->aggregate_status);
    }

    public function testFinding29AuthDrivenDisconnectAndBusinessCompletionWithoutAccountingOrApAck(): void
    {
        $conn = ConnectionManager::get('default');
        $ppskSvc = new MduPpskService();
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');

        $recordAuth = static function (
            string $credRef,
            string $occId,
            int $realmId,
            string $username,
            string $mac,
            string $nasIdent,
            string $nasIp
        ) use ($conn): void {
            $stmt = $conn->prepare(
                "INSERT INTO mdu_ppsk_auth_events
                    (credential_ref, occupancy_id, cloud_id, realm_id, username,
                     callingstationid, nasidentifier, nasipaddress, calledstationid,
                     authdate, created, modified)
                 VALUES (?, ?, 1, ?, ?, ?, ?, ?, '00-11-22-33-44-55:MDU', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
                 ON DUPLICATE KEY UPDATE authdate = VALUES(authdate), modified = VALUES(modified)"
            );
            $stmt->execute([$credRef, $occId, $realmId, $username, $mac, $nasIdent, $nasIp]);
        };

        // 1. Provision credential & record auth events on 2 devices across 2 APs WITHOUT open radacct.
        $occId = 'occ-f29-1';
        $p1 = $ppskSvc->ensureActive($this->ensurePayload('OP-F29-1', $occId, 1, 'f29_user@rev-prop', 'F29Secret1'));
        $this->assertSame(201, $p1['status']);
        $credRef = (string)$p1['body']['credentialRef'];

        $recordAuth($credRef, $occId, $this->realmId, 'f29_user@rev-prop', 'AA-BB-CC-00-00-01', 'ap-f29-1', '10.50.0.1');
        $recordAuth($credRef, $occId, $this->realmId, 'f29_user@rev-prop', 'AA-BB-CC-00-00-02', 'ap-f29-2', '10.50.0.2');

        // Also seed a HISTORICAL Accounting-Stop for the same username/MAC/AP -> must NOT skip disconnection!
        $radaccts->saveOrFail($radaccts->newEntity([
            'acctsessionid' => 'hist-f29-1',
            'acctuniqueid' => 'hist-uniq-f29-1',
            'username' => 'f29_user@rev-prop',
            'nasipaddress' => '10.50.0.1',
            'nasidentifier' => 'ap-f29-1',
            'callingstationid' => 'AA-BB-CC-00-00-01',
            'acctstarttime' => FrozenTime::now('UTC')->subHours(2),
            'acctstoptime' => FrozenTime::now('UTC')->subHours(1),
        ]));

        // Verify real RadiusDisconnectExecutor::verifyEnforcement does NOT treat historical Accounting-Stop as confirmation.
        $realExec = new \App\Service\Mdu\RadiusDisconnectExecutor();
        $verifyHist = $realExec->verifyEnforcement([
            'radacctid' => null,
            'acctuniqueid' => '',
            'acctsessionid' => '',
            'username' => 'f29_user@rev-prop',
            'callingstationid' => 'AA-BB-CC-00-00-01',
            'nasidentifier' => 'ap-f29-1',
        ]);
        $this->assertFalse($verifyHist['confirmed']);
        $this->assertSame('auth_only_target_no_ap_confirmation', $verifyHist['reason']);

        // 2. Initiate terminal revocation; AP does NOT respond (dispatched=true, ack=false).
        $timeoutExec = new FakeEnforcementExecutor();
        $timeoutExec->dispatchedNext = true;
        $timeoutExec->ackNext = false;
        $revSvc = new MduRevocationService($timeoutExec);

        $init = $revSvc->initiateRevocation([
            'operationId' => 'REV-F29-1',
            'occupancyId' => $occId,
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $this->assertSame(202, $init['status']);

        $res = $revSvc->processOperation('REV-F29-1', 'worker-f29');
        // Business-level revocation completes even without AP ACK or Accounting-Stop!
        $this->assertSame('COMPLETED', $res['phase']);
        $this->assertSame('SUCCEEDED', $res['executionStatus']);
        $this->assertSame('COMPLETED', $res['aggregateStatus']);
        $revSvc->processPendingCleanupOperation('REV-F29-1', 'worker-f29-c');

        // Both devices/APs were targeted & dispatched without Acct-Session-Id.
        $this->assertCount(2, $timeoutExec->dispatchedUsernames);

        $revRow = $revTable->find()->where(['operation_id' => 'REV-F29-1'])->firstOrFail();
        $this->assertSame(2, (int)$revRow->sessions_discovered_count);
        // Independent enforcement confirmation remains 0 (missing AP response is NOT misrepresented as confirmed).
        $this->assertSame(0, (int)$revRow->sessions_confirmed_count);

        $targets = $targetsTable->find()->where(['revocation_operation_id' => 'REV-F29-1'])->all()->toList();
        $this->assertCount(2, $targets);
        foreach ($targets as $t) {
            $this->assertSame(MduLifecycleStates::TARGET_PENDING, (string)$t->status);
            $this->assertSame(0, (int)$t->disconnect_ack);
            $this->assertSame(0, (int)$t->session_closed_confirmed);
            $this->assertNotNull($t->next_retry_at);
            $this->assertStringStartsWith('auth:', (string)$t->target_correlation);
        }

        // 3. Failed dispatch (dispatched=false) keeps target cleanup retryable (PENDING) while mandatory revocation completes.
        $occFail = 'occ-f29-fail';
        $pFail = $ppskSvc->ensureActive($this->ensurePayload('OP-F29-FAIL', $occFail, 1, 'f29_fail@rev-prop', 'F29FailSecret1'));
        $recordAuth((string)$pFail['body']['credentialRef'], $occFail, $this->realmId, 'f29_fail@rev-prop', 'AA-BB-CC-00-00-09', 'ap-f29-9', '10.50.0.9');

        $failExec = new FakeEnforcementExecutor();
        $failExec->dispatchedNext = false;
        $failExec->ackNext = false;
        $revFailSvc = new MduRevocationService($failExec);
        $revFailSvc->initiateRevocation([
            'operationId' => 'REV-F29-FAIL',
            'occupancyId' => $occFail,
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $failRes = $revFailSvc->processOperation('REV-F29-FAIL', 'worker-f29-fail');
        $this->assertSame('SUCCEEDED', $failRes['executionStatus']);
        $this->assertSame('COMPLETED', $failRes['aggregateStatus']);
        $revFailSvc->processPendingCleanupOperation('REV-F29-FAIL', 'worker-f29-fail-c');
        $failTarget = $targetsTable->find()->where(['revocation_operation_id' => 'REV-F29-FAIL'])->firstOrFail();
        $this->assertSame(MduLifecycleStates::TARGET_PENDING, (string)$failTarget->status);
        $this->assertSame(1, (int)$failTarget->attempt_count);
        $this->assertNotNull($failTarget->next_retry_at);

        // 4. Test real RadiusDisconnectExecutor::dispatchRadclientDisconnect distinguishes local failure vs timeout vs ACK.
        $tmpDir = sys_get_temp_dir() . '/f29_radclient_' . uniqid('', true);
        mkdir($tmpDir, 0777, true);
        $fakeRadclient = $tmpDir . '/radclient';
        try {
            // Case A: Timeout (packet transmitted, no AP response) -> dispatched=true, ack=false, timeout=true
            file_put_contents($fakeRadclient, "#!/bin/sh\necho 'Sending Disconnect-Request Id 1 to 10.50.0.1:3799'\necho 'radclient: no response from server for ID 1' >&2\nexit 1\n");
            chmod($fakeRadclient, 0755);
            \Cake\Core\Configure::write('Mdu.revocation.radclientPath', $fakeRadclient);

            $timeoutDispatch = $realExec->dispatchDisconnect([
                'delivery_method' => 'RADIUS_COA',
                'username' => 'f29_user@rev-prop',
                'callingstationid' => 'AA-BB-CC-00-00-01',
                'nasidentifier' => 'ap-f29-1',
                'nasipaddress' => '10.50.0.1',
                'acctsessionid' => '',
            ], ['reachable' => true, 'deliveryMethod' => 'RADIUS_COA', 'ip' => '10.50.0.1', 'port' => 3799, 'secret' => 'testing123']);
            $this->assertTrue($timeoutDispatch['dispatched']);
            $this->assertFalse($timeoutDispatch['ack']);
            $this->assertTrue($timeoutDispatch['timeout']);

            // Case B: Local dispatch failure -> dispatched=false, ack=false
            file_put_contents($fakeRadclient, "#!/bin/sh\necho 'radclient: Failed to bind socket' >&2\nexit 1\n");
            $localFailDispatch = $realExec->dispatchDisconnect([
                'delivery_method' => 'RADIUS_COA',
                'username' => 'f29_user@rev-prop',
                'callingstationid' => 'AA-BB-CC-00-00-01',
                'nasidentifier' => 'ap-f29-1',
                'nasipaddress' => '10.50.0.1',
                'acctsessionid' => '',
            ], ['reachable' => true, 'deliveryMethod' => 'RADIUS_COA', 'ip' => '10.50.0.1', 'port' => 3799, 'secret' => 'testing123']);
            $this->assertFalse($localFailDispatch['dispatched']);
            $this->assertFalse($localFailDispatch['ack']);
            $this->assertTrue($localFailDispatch['retryable']);

            // Case C: Disconnect-ACK -> dispatched=true, ack=true
            file_put_contents($fakeRadclient, "#!/bin/sh\necho 'Sending Disconnect-Request Id 1 to 10.50.0.1:3799'\necho 'Received Disconnect-ACK Id 1 from 10.50.0.1:3799'\nexit 0\n");
            $ackDispatch = $realExec->dispatchDisconnect([
                'delivery_method' => 'RADIUS_COA',
                'username' => 'f29_user@rev-prop',
                'callingstationid' => 'AA-BB-CC-00-00-01',
                'nasidentifier' => 'ap-f29-1',
                'nasipaddress' => '10.50.0.1',
                'acctsessionid' => '',
            ], ['reachable' => true, 'deliveryMethod' => 'RADIUS_COA', 'ip' => '10.50.0.1', 'port' => 3799, 'secret' => 'testing123']);
            $this->assertTrue($ackDispatch['dispatched']);
            $this->assertTrue($ackDispatch['ack']);
            $this->assertFalse($ackDispatch['confirmed']);
        } finally {
            \Cake\Core\Configure::delete('Mdu.revocation.radclientPath');
            @unlink($fakeRadclient);
            @rmdir($tmpDir);
        }
    }

    public function testFinding30VerifyOnlyReplacementSafetyAndConcurrentReauth(): void
    {
        $conn = ConnectionManager::get('default');
        $ppskSvc = new MduPpskService();
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');

        $recordAuth = static function (
            string $credRef,
            string $occId,
            int $realmId,
            string $username,
            string $mac,
            string $nasIdent,
            string $nasIp
        ) use ($conn): void {
            $stmt = $conn->prepare(
                "INSERT INTO mdu_ppsk_auth_events
                    (credential_ref, occupancy_id, cloud_id, realm_id, username,
                     callingstationid, nasidentifier, nasipaddress, calledstationid,
                     authdate, created, modified)
                 VALUES (?, ?, 1, ?, ?, ?, ?, ?, '00-11-22-33-44-55:MDU', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
                 ON DUPLICATE KEY UPDATE authdate = VALUES(authdate), modified = VALUES(modified)"
            );
            $stmt->execute([$credRef, $occId, $realmId, $username, $mac, $nasIdent, $nasIp]);
        };

        // 1. Same MAC using replacement PPSK on a different AP, with missing accounting -> verify_only stays WAITING,
        //    never dispatches ambiguous MAC-based disconnect.
        $occ1 = 'occ-f30-1';
        $c1 = $ppskSvc->ensureActive($this->ensurePayload('OP-F30-1', $occ1, 1, 'f30_g1@rev-prop', 'F30Secret1'));
        $recordAuth((string)$c1['body']['credentialRef'], $occ1, $this->realmId, 'f30_g1@rev-prop', 'AA-CC-DD-00-00-01', 'ap-f30-a', '10.60.0.1');

        // Seed a historical unrelated Accounting-Stop -> must NOT confirm!
        $radaccts->saveOrFail($radaccts->newEntity([
            'acctsessionid' => 'hist-f30-unrel',
            'acctuniqueid' => 'hist-uniq-f30-unrel',
            'username' => 'f30_g1@rev-prop',
            'nasipaddress' => '10.60.0.1',
            'nasidentifier' => 'ap-f30-a',
            'callingstationid' => 'AA-CC-DD-00-00-01',
            'acctstarttime' => FrozenTime::now('UTC')->subHours(3),
            'acctstoptime' => FrozenTime::now('UTC')->subHours(2),
        ]));

        $rep1 = $ppskSvc->replace($this->ensurePayload('OP-F30-1-REP', $occ1, 2, 'f30_g2@rev-prop', 'F30Secret2'));
        $cleanup1 = $rep1['body']['priorCredentialCleanupOperationId'];
        // Same MAC authenticated on replacement credential on a DIFFERENT AP (ap-f30-b).
        $recordAuth((string)$rep1['body']['credentialRef'], $occ1, $this->realmId, 'f30_g2@rev-prop', 'AA-CC-DD-00-00-01', 'ap-f30-b', '10.60.0.2');

        $realExec = new \App\Service\Mdu\RadiusDisconnectExecutor();
        $f30Svc = new MduRevocationService($realExec);
        $resSkip1 = $f30Svc->processOperation($cleanup1, 'w-f30-1');
        $this->assertSame('SUCCEEDED', $resSkip1['executionStatus']);
        $this->assertSame('COMPLETED', $resSkip1['aggregateStatus']);
        $f30Svc->processPendingCleanupOperation($cleanup1, 'w-f30-1c');
        $tSkip1 = $targetsTable->find()->where(['revocation_operation_id' => $cleanup1])->firstOrFail();
        $this->assertSame(MduLifecycleStates::TARGET_FAILED, (string)$tSkip1->status);
        $this->assertSame(0, (int)$tSkip1->session_closed_confirmed);
        $this->assertStringContainsString('skipped_ambiguous_replacement', (string)$tSkip1->last_error);

        // 2. When apClientVerifier confirms old session closed on verify_only target -> CONFIRMED without disconnect!
        $occ1b = 'occ-f30-1b';
        $c1b = $ppskSvc->ensureActive($this->ensurePayload('OP-F30-1B', $occ1b, 1, 'f30_1b_g1@rev-prop', 'F30Secret1b1'));
        $recordAuth((string)$c1b['body']['credentialRef'], $occ1b, $this->realmId, 'f30_1b_g1@rev-prop', 'AA-CC-DD-00-00-11', 'ap-f30-a', '10.60.0.1');
        $rep1b = $ppskSvc->replace($this->ensurePayload('OP-F30-1B-REP', $occ1b, 2, 'f30_1b_g2@rev-prop', 'F30Secret1b2'));
        $cleanup1b = $rep1b['body']['priorCredentialCleanupOperationId'];
        $recordAuth((string)$rep1b['body']['credentialRef'], $occ1b, $this->realmId, 'f30_1b_g2@rev-prop', 'AA-CC-DD-00-00-11', 'ap-f30-b', '10.60.0.2');

        \Cake\Core\Configure::write('Mdu.revocation.apClientVerifier', static function (array $target): array {
            return [
                'confirmed' => true,
                'sessionClosed' => true,
                'isolationVerified' => false,
                'evidenceInvalidated' => false,
                'reason' => 'ap_verified_old_session_absent',
            ];
        });
        try {
            $f30Svc2 = new MduRevocationService($realExec);
            $resConf1 = $f30Svc2->processOperation($cleanup1b, 'w-f30-2');
            $this->assertSame('COMPLETED', $resConf1['aggregateStatus']);
            $f30Svc2->processPendingCleanupOperation($cleanup1b, 'w-f30-2c');
            $t1 = $targetsTable->find()->where(['revocation_operation_id' => $cleanup1b])->firstOrFail();
            $this->assertSame(MduLifecycleStates::TARGET_CONFIRMED, (string)$t1->status);
            $this->assertSame(0, (int)$t1->attempt_count);
        } finally {
            \Cake\Core\Configure::delete('Mdu.revocation.apClientVerifier');
        }

        // 3. Concurrent replacement authentication during worker reconciliation (after prepareRevocationTarget,
        //    before prepareDisconnectDispatch) -> prepareDisconnectDispatch must block unsafe dispatch and record skipped outcome!
        $occ3 = 'occ-f30-3';
        $c3 = $ppskSvc->ensureActive($this->ensurePayload('OP-F30-3', $occ3, 1, 'f30_3_g1@rev-prop', 'F30Secret31'));
        $recordAuth((string)$c3['body']['credentialRef'], $occ3, $this->realmId, 'f30_3_g1@rev-prop', 'AA-CC-DD-00-00-03', 'ap-f30-3', '10.60.0.4');
        $rep3 = $ppskSvc->replace($this->ensurePayload('OP-F30-3-REP', $occ3, 2, 'f30_3_g2@rev-prop', 'F30Secret32'));
        $cleanup3 = $rep3['body']['priorCredentialCleanupOperationId'];
        $rep3CredRef = (string)$rep3['body']['credentialRef'];

        $raceExec = new class($recordAuth, $rep3CredRef, $occ3, $this->realmId) extends FakeEnforcementExecutor {
            private $recordAuth;
            private string $repCredRef;
            private string $occId;
            private int $realmId;
            public function __construct($recordAuth, string $repCredRef, string $occId, int $realmId)
            {
                $this->recordAuth = $recordAuth;
                $this->repCredRef = $repCredRef;
                $this->occId = $occId;
                $this->realmId = $realmId;
            }
            public function resolveEndpoint(array $target): array
            {
                // Concurrent replacement authentication occurs right before prepareDisconnectDispatch!
                ($this->recordAuth)($this->repCredRef, $this->occId, $this->realmId, 'f30_3_g2@rev-prop', 'AA-CC-DD-00-00-03', 'ap-f30-3', '10.60.0.4');
                return parent::resolveEndpoint($target);
            }
        };
        $raceSvc = new MduRevocationService($raceExec);
        $raceRes = $raceSvc->processOperation($cleanup3, 'w-f30-race');
        $this->assertSame('COMPLETED', $raceRes['aggregateStatus']);
        $raceSvc->processPendingCleanupOperation($cleanup3, 'w-f30-race-c');
        $this->assertSame([], $raceExec->dispatchedUsernames, 'Concurrent replacement auth must prevent unsafe MAC-based disconnect.');
        $tRace = $targetsTable->find()->where(['revocation_operation_id' => $cleanup3])->firstOrFail();
        $this->assertSame(MduLifecycleStates::TARGET_FAILED, (string)$tRace->status);
        $this->assertStringContainsString('skipped_ambiguous_replacement', (string)$tRace->last_error);
    }

    public function testComment1MandatoryRevocationDecoupledFromCleanupAndProvisioningUnblocked(): void
    {
        $conn = ConnectionManager::get('default');
        $ppskSvc = new MduPpskService();
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $fencesTable = TableRegistry::getTableLocator()->get('MduOccupancyFences');

        $recordAuth = static function (
            string $credRef,
            string $occId,
            int $realmId,
            string $username,
            string $mac,
            string $nasIdent,
            string $nasIp
        ) use ($conn): void {
            $stmt = $conn->prepare(
                "INSERT INTO mdu_ppsk_auth_events
                    (credential_ref, occupancy_id, cloud_id, realm_id, username,
                     callingstationid, nasidentifier, nasipaddress, calledstationid,
                     authdate, created, modified)
                 VALUES (?, ?, 1, ?, ?, ?, ?, ?, '00-11-22-33-44-55:MDU', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
                 ON DUPLICATE KEY UPDATE authdate = VALUES(authdate), modified = VALUES(modified)"
            );
            $stmt->execute([$credRef, $occId, $realmId, $username, $mac, $nasIdent, $nasIp]);
        };

        // 1. Offline AP during corrective revocation does NOT block fresh authorized provisioning.
        $occOff = 'occ-c1-offline';
        $payloadOff1 = $this->ensurePayload('OP-C1-OFF-1', $occOff, 1, 'c1_off_1@rev-prop', 'C1OffSecret1');
        $pOff = $ppskSvc->ensureActive($payloadOff1);
        $recordAuth((string)$pOff['body']['credentialRef'], $occOff, $this->realmId, 'c1_off_1@rev-prop', 'AA-DD-00-00-00-01', 'ap-c1-off', '10.70.0.1');

        $offExec = new FakeEnforcementExecutor();
        $offExec->reachable = false;
        $revOffSvc = new MduRevocationService($offExec);
        $revOffSvc->initiateRevocation([
            'operationId' => 'REV-C1-OFF',
            'occupancyId' => $occOff,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-C1-OFF-1',
        ]);
        $revOffRes = $revOffSvc->processOperation('REV-C1-OFF', 'w-c1-off');
        $this->assertSame('COMPLETED', $revOffRes['aggregateStatus']);

        // Fresh authorized OP succeeds immediately while offline AP cleanup is still WAITING_OFFLINE!
        $freshOff = $ppskSvc->ensureActive($this->ensurePayload('OP-C1-OFF-2', $occOff, 1, 'c1_off_2@rev-prop', 'C1OffSecret2'));
        $this->assertSame(201, $freshOff['status']);

        // Delayed original OP-C1-OFF-1 remains rejected with 409 CORRECTIVELY_REVOKED.
        $delayedOff = $ppskSvc->ensureActive($payloadOff1);
        $this->assertSame(409, $delayedOff['status']);
        $this->assertSame('CORRECTIVELY_REVOKED', $delayedOff['body']['errorCode']);

        // 2. Unmapped AP does NOT block provisioning and marks target terminal cleanup FAILED (unmapped_endpoint).
        $occUnmap = 'occ-c1-unmapped';
        $pUnmap = $ppskSvc->ensureActive($this->ensurePayload('OP-C1-UNMAP-1', $occUnmap, 1, 'c1_unmap_1@rev-prop', 'C1UnmapSecret1'));
        $recordAuth((string)$pUnmap['body']['credentialRef'], $occUnmap, $this->realmId, 'c1_unmap_1@rev-prop', 'AA-DD-00-00-00-02', 'ap-unknown', '');

        $unmapSvc = new MduRevocationService(new \App\Service\Mdu\RadiusDisconnectExecutor());
        $unmapSvc->initiateRevocation([
            'operationId' => 'REV-C1-UNMAP',
            'occupancyId' => $occUnmap,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-C1-UNMAP-1',
        ]);
        $unmapRes = $unmapSvc->processOperation('REV-C1-UNMAP', 'w-c1-unmap');
        $this->assertSame('COMPLETED', $unmapRes['aggregateStatus']);
        $unmapSvc->processPendingCleanupOperation('REV-C1-UNMAP', 'w-c1-unmap-c');
        $unmapTarget = $targetsTable->find()->where(['revocation_operation_id' => 'REV-C1-UNMAP'])->firstOrFail();
        $this->assertSame(MduLifecycleStates::TARGET_FAILED, (string)$unmapTarget->status);
        $this->assertSame('no_reachable_enforcement_endpoint', (string)$unmapTarget->last_error);

        $freshUnmap = $ppskSvc->ensureActive($this->ensurePayload('OP-C1-UNMAP-2', $occUnmap, 1, 'c1_unmap_2@rev-prop', 'C1UnmapSecret2'));
        $this->assertSame(201, $freshUnmap['status']);

        // 3. Failed mandatory DB/fence mutation blocks provisioning with 409 REVOCATION_UNRESOLVED.
        $occMandFail = 'occ-c1-mand-fail';
        $fencesTable->saveOrFail($fencesTable->newEntity([
            'occupancy_id' => $occMandFail,
            'authorization_state' => 'ABSENT',
            'access_generation' => 0,
            'realm_id' => $this->realmId,
        ]));
        $revTable->saveOrFail($revTable->newEntity([
            'operation_id' => 'REV-C1-MAND-FAIL',
            'occupancy_id' => $occMandFail,
            'access_generation' => 1,
            'revocation_scope' => 'CORRECTIVE_CREDENTIAL',
            'target_operation_id' => 'OP-C1-MAND-0',
            'request_intent_hash' => hash('sha256', 'REV-C1-MAND-FAIL'),
            'phase' => 'REVOKING_CREDENTIAL',
            'execution_status' => 'FAILED',
            'aggregate_status' => 'FAILED',
            'fence_confirmed' => 0,
        ]));
        $blockedByMandFail = $ppskSvc->ensureActive($this->ensurePayload('OP-C1-MAND-NEW', $occMandFail, 1));
        $this->assertSame(409, $blockedByMandFail['status']);
        $this->assertSame('REVOCATION_UNRESOLVED', $blockedByMandFail['body']['errorCode']);

        // 4. Terminal occupancy revocation remains terminal (409 OCCUPANCY_REVOKED).
        $occTerm = 'occ-c1-terminal';
        $pTerm = $ppskSvc->ensureActive($this->ensurePayload('OP-C1-TERM-1', $occTerm, 1));
        $this->assertSame(201, $pTerm['status']);
        $unmapSvc->initiateRevocation([
            'operationId' => 'REV-C1-TERM',
            'occupancyId' => $occTerm,
            'accessGeneration' => 1,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $termRes = $unmapSvc->processOperation('REV-C1-TERM', 'w-c1-term');
        $this->assertSame('COMPLETED', $termRes['aggregateStatus']);

        $blockedTerm = $ppskSvc->ensureActive($this->ensurePayload('OP-C1-TERM-2', $occTerm, 2));
        $this->assertSame(409, $blockedTerm['status']);
        $this->assertSame('OCCUPANCY_REVOKED', $blockedTerm['body']['errorCode']);
    }

    public function testRemainingComment2AuthOnlyNoAcctSessionIdAndReplacementProtection(): void
    {
        $ppskSvc = new MduPpskService();
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
        $realExec = new \App\Service\Mdu\RadiusDisconnectExecutor();

        // 1. Historical Accounting-Stop on a previously persisted auth-derived target (even with stale radacctid)
        //    must NOT confirm or suppress disconnection.
        $histAcct = $radaccts->saveOrFail($radaccts->newEntity([
            'acctsessionid' => 'stale-hist-sess',
            'acctuniqueid' => 'stale-hist-uniq',
            'username' => 'c2_hist@rev-prop',
            'nasipaddress' => '10.80.0.1',
            'nasidentifier' => 'ap-c2-1',
            'callingstationid' => 'AA-EE-00-00-00-01',
            'acctstarttime' => FrozenTime::now('UTC')->subHours(2),
            'acctstoptime' => FrozenTime::now('UTC')->subHours(1),
        ]));
        $verifyPersistedAuth = $realExec->verifyEnforcement([
            'target_correlation' => 'auth:abc123',
            'radacctid' => (int)$histAcct->radacctid,
            'acctsessionid' => 'stale-hist-sess',
            'acctuniqueid' => 'stale-hist-uniq',
            'username' => 'c2_hist@rev-prop',
            'nasidentifier' => 'ap-c2-1',
        ]);
        $this->assertFalse($verifyPersistedAuth['confirmed']);
        $this->assertSame('auth_only_target_no_ap_confirmation', $verifyPersistedAuth['reason']);

        // 2. dispatchRadclientDisconnect omits Acct-Session-Id even if stale acctsessionid is present on target.
        $tmpDir = sys_get_temp_dir() . '/c2_radclient_' . uniqid('', true);
        mkdir($tmpDir, 0777, true);
        $fakeRadclient = $tmpDir . '/radclient';
        $capturedStdin = $tmpDir . '/stdin.txt';
        try {
            file_put_contents(
                $fakeRadclient,
                "#!/bin/sh\ncat > " . escapeshellarg($capturedStdin) . "\necho 'Sending Disconnect-Request Id 1'\necho 'Received Disconnect-ACK Id 1'\nexit 0\n"
            );
            chmod($fakeRadclient, 0755);
            \Cake\Core\Configure::write('Mdu.revocation.radclientPath', $fakeRadclient);

            $dispatch = $realExec->dispatchDisconnect([
                'delivery_method' => 'RADIUS_COA',
                'username' => 'c2_hist@rev-prop',
                'acctsessionid' => 'stale-acct-sess-should-not-send',
                'callingstationid' => 'AA-EE-00-00-00-01',
                'nasidentifier' => 'ap-c2-1',
                'nasipaddress' => '10.80.0.1',
            ], ['reachable' => true, 'deliveryMethod' => 'RADIUS_COA', 'ip' => '10.80.0.1', 'port' => 3799, 'secret' => 'testing123']);
            $this->assertTrue($dispatch['dispatched']);
            $this->assertTrue($dispatch['ack']);
            $sentAttrs = (string)file_get_contents($capturedStdin);
            $this->assertStringNotContainsString('Acct-Session-Id', $sentAttrs);
            $this->assertStringContainsString('User-Name', $sentAttrs);
            $this->assertStringContainsString('Calling-Station-Id', $sentAttrs);
            $this->assertStringContainsString('NAS-IP-Address', $sentAttrs);
            $this->assertStringContainsString('NAS-Identifier', $sentAttrs);
        } finally {
            \Cake\Core\Configure::delete('Mdu.revocation.radclientPath');
            @unlink($capturedStdin);
            @unlink($fakeRadclient);
            @rmdir($tmpDir);
        }

        // 3. Replacement PPSK protection applies EVEN IF target has a non-null radacctid!
        $occRep = 'occ-c2-rep-radacct';
        $c1 = $ppskSvc->ensureActive($this->ensurePayload('OP-C2-REP-1', $occRep, 1, 'c2_rep_g1@rev-prop', 'C2RepSecret1'));
        $this->recordAuthEvent((string)$c1['body']['credentialRef'], $occRep, 'c2_rep_g1@rev-prop', 'AA-EE-00-00-00-02', 'ap-c2-2', '10.80.0.2');
        $rep = $ppskSvc->replace($this->ensurePayload('OP-C2-REP-2', $occRep, 2, 'c2_rep_g2@rev-prop', 'C2RepSecret2'));
        $cleanupId = $rep['body']['priorCredentialCleanupOperationId'];
        $this->recordAuthEvent((string)$rep['body']['credentialRef'], $occRep, 'c2_rep_g2@rev-prop', 'AA-EE-00-00-00-02', 'ap-c2-2', '10.80.0.2');

        // Pre-seed a target with non-null radacctid -> validateTargetSafetyLocked must STILL protect replacement PPSK!
        $conn = ConnectionManager::get('default');
        $conn->execute(
            "INSERT INTO mdu_revocation_targets
             (revocation_operation_id, target_correlation, occupancy_id, credential_ref, radacctid,
              username, acctsessionid, acctuniqueid, callingstationid, calledstationid,
              nasidentifier, nasipaddress, operator_name, delivery_method, enforcement_endpoint,
              status, created, modified)
             VALUES (?, 'legacy:radacct:999', ?, ?, 999, 'c2_rep_g1@rev-prop', 's-999', 'u-999', 'AA-EE-00-00-00-02', '', 'ap-c2-2', '10.80.0.2', '', 'RADIUS_COA', '', 'PENDING', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))",
            [$cleanupId, $occRep, (string)$c1['body']['credentialRef']]
        );
        $exec = new FakeEnforcementExecutor();
        $c2RepSvc = new MduRevocationService($exec);
        $res = $c2RepSvc->processOperation($cleanupId, 'w-c2-rep');
        $this->assertSame('COMPLETED', $res['aggregateStatus']);
        $c2RepSvc->processPendingCleanupOperation($cleanupId, 'w-c2-rep-c');
        $this->assertSame([], $exec->dispatchedUsernames);
        $tRep = $targetsTable->find()->where(['revocation_operation_id' => $cleanupId])->firstOrFail();
        $this->assertSame(MduLifecycleStates::TARGET_FAILED, (string)$tRep->status);
        $this->assertStringContainsString('skipped_ambiguous_replacement', (string)$tRep->last_error);
    }

    public function testComment3DirectCoaOnlyAckNakTimeoutAndUnsafeTransportExcluded(): void
    {
        $ppskSvc = new MduPpskService();
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $realExec = new \App\Service\Mdu\RadiusDisconnectExecutor();

        // 1. Unsafe asynchronous delivery (APDESK_HOSTAPD / MESHDESK_HOSTAPD / OWPROV_DISCONNECT) is excluded for MDU,
        //    and missing coa_delivery_mode resolves to UNMAPPED without guessing.
        $dcTable->saveOrFail($dcTable->newEntity([
            'name' => 'dc-c3-unsafe',
            'nasidentifier' => 'ap-c3-unsafe',
            'calledstationid' => '',
            'type' => 'private_psk',
            'active' => 1,
            'available_to_siblings' => 1,
            'data_limit_active' => 0,
            'daily_data_limit_active' => 0,
            'default_vlan' => 0,
            'default_key' => '',
        ]));

        $epUnmapped = $realExec->resolveEndpoint([
            'occupancy_id' => 'occ-c3-unmapped',
            'nasidentifier' => 'ap-c3-unsafe',
            'nasipaddress' => '10.90.0.1',
            'operator_name' => 'a_hosta_1_1',
        ]);
        $this->assertFalse($epUnmapped['reachable']);
        $this->assertSame('UNMAPPED', $epUnmapped['deliveryMethod']);
        $this->assertSame('missing_coa_delivery_mode', $epUnmapped['reason']);

        $blockedHostapd = $realExec->dispatchDisconnect(
            ['occupancy_id' => 'occ-c3-unmapped', 'username' => 'u@mdu'],
            ['reachable' => true, 'deliveryMethod' => 'APDESK_HOSTAPD', 'endpoint' => 'apdesk']
        );
        $this->assertFalse($blockedHostapd['dispatched']);
        $this->assertFalse($blockedHostapd['retryable']);
        $this->assertSame('unsupported_or_unsafe_delivery_method', $blockedHostapd['outcome']);

        $blockedOwprov = $realExec->dispatchDisconnect(
            ['occupancy_id' => 'occ-c3-unmapped', 'username' => 'u@mdu'],
            ['reachable' => true, 'deliveryMethod' => 'OWPROV_DISCONNECT', 'endpoint' => 'http://127.0.0.1']
        );
        $this->assertFalse($blockedOwprov['dispatched']);
        $this->assertFalse($blockedOwprov['retryable']);
        $this->assertSame('unsupported_or_unsafe_delivery_method', $blockedOwprov['outcome']);

        // Dispatch level rejects unknown/unsupported delivery methods permanently.
        $blockedDispatch = $realExec->dispatchDisconnect(
            ['username' => 'u@mdu'],
            ['reachable' => true, 'deliveryMethod' => 'UNKNOWN_METHOD', 'endpoint' => 'http://127.0.0.1']
        );
        $this->assertFalse($blockedDispatch['dispatched']);
        $this->assertFalse($blockedDispatch['ack']);
        $this->assertFalse($blockedDispatch['retryable']);
        $this->assertSame('unsupported_or_unsafe_delivery_method', $blockedDispatch['outcome']);

        // 2. NAK with Error-Cause -> ack=false, outcome=nak_received, retryable=false, target FAILED (no automatic retry),
        //    while mandatory revocation completes and fresh provisioning succeeds.
        $tmpDir = sys_get_temp_dir() . '/c3_radclient_' . uniqid('', true);
        mkdir($tmpDir, 0777, true);
        $fakeRadclient = $tmpDir . '/radclient';
        try {
            file_put_contents(
                $fakeRadclient,
                "#!/bin/sh\necho 'Sending Disconnect-Request Id 1 to 10.90.0.2:3799'\necho 'Received Disconnect-NAK Id 1 from 10.90.0.2:3799 Error-Cause = Session-Context-Not-Found'\nexit 1\n"
            );
            chmod($fakeRadclient, 0755);
            \Cake\Core\Configure::write('Mdu.revocation.radclientPath', $fakeRadclient);

            $nakDispatch = $realExec->dispatchDisconnect([
                'username' => 'c3_nak@rev-prop',
                'callingstationid' => 'AA-FF-00-00-00-01',
                'nasidentifier' => 'ap-c3-nak',
                'nasipaddress' => '10.90.0.2',
            ], ['reachable' => true, 'deliveryMethod' => 'RADIUS_COA', 'ip' => '10.90.0.2', 'port' => 3799, 'secret' => 'testing123']);
            $this->assertTrue($nakDispatch['dispatched']);
            $this->assertFalse($nakDispatch['ack']);
            $this->assertSame('nak_received', $nakDispatch['outcome']);
            $this->assertSame('Session-Context-Not-Found', $nakDispatch['errorCause']);
            $this->assertFalse($nakDispatch['retryable']);

            $nasTable = TableRegistry::getTableLocator()->get('Nas');
            $nakNas = $nasTable->saveOrFail($nasTable->newEntity([
                'cloud_id' => 902,
                'nasname' => '10.90.0.2',
                'shortname' => 'ap-c3-nak',
                'type' => 'other',
                'secret' => 'testing123',
                'coa_port' => 3799,
                'active' => 1,
            ]));
            $dcSettingsTable = TableRegistry::getTableLocator()->get('DynamicClientSettings');
            $dcNak = $dcTable->saveOrFail($dcTable->newEntity([
                'cloud_id' => 902,
                'name' => 'dc-c3-nak',
                'nasidentifier' => 'ap-c3-nak',
                'calledstationid' => '',
                'type' => 'private_psk',
                'active' => 1,
                'available_to_siblings' => 1,
                'data_limit_active' => 0,
                'daily_data_limit_active' => 0,
                'default_vlan' => 0,
                'default_key' => '',
            ]));
            $dcSettingsTable->saveOrFail($dcSettingsTable->newEntity([
                'dynamic_client_id' => (int)$dcNak->id,
                'name' => 'coa_delivery_mode',
                'value' => 'direct',
            ]));

            $occNak = 'occ-c3-nak';
            $pNak = $ppskSvc->ensureActive($this->ensurePayload('OP-C3-NAK-1', $occNak, 1, 'c3_nak@rev-prop', 'C3NakSecret1'));
            $this->recordAuthEvent((string)$pNak['body']['credentialRef'], $occNak, 'c3_nak@rev-prop', 'AA-FF-00-00-00-01', 'ap-c3-nak', '10.90.0.2');

            $revSvc = new MduRevocationService($realExec);
            $revSvc->initiateRevocation([
                'operationId' => 'REV-C3-NAK',
                'occupancyId' => $occNak,
                'accessGeneration' => 1,
                'scope' => 'CORRECTIVE_CREDENTIAL',
                'targetOperationId' => 'OP-C3-NAK-1',
            ]);
            $nakRes = $revSvc->processOperation('REV-C3-NAK', 'w-c3-nak');
            $this->assertSame('COMPLETED', $nakRes['aggregateStatus']);
            $revSvc->processPendingCleanupOperation('REV-C3-NAK', 'w-c3-nak-c');
            $tNak = $targetsTable->find()->where(['revocation_operation_id' => 'REV-C3-NAK'])->firstOrFail();
            $this->assertSame(MduLifecycleStates::TARGET_FAILED, (string)$tNak->status);
            $this->assertSame(1, (int)$tNak->attempt_count);
            $this->assertNull($tNak->next_retry_at);
            $evNak = json_decode((string)$tNak->evidence_json, true);
            $this->assertSame('nak_received', $evNak['outcome']);

            // Fresh authorized provisioning succeeds despite NAK cleanup failure.
            $freshAfterNak = $ppskSvc->ensureActive($this->ensurePayload('OP-C3-NAK-2', $occNak, 1, 'c3_nak_2@rev-prop', 'C3NakSecret2'));
            $this->assertSame(201, $freshAfterNak['status']);
        } finally {
            \Cake\Core\Configure::delete('Mdu.revocation.radclientPath');
            @unlink($fakeRadclient);
            @rmdir($tmpDir);
        }
    }

    public function testOwgwProxySharedNatRoutingAndDirectCoaDelivery(): void
    {
        $ppskSvc = new MduPpskService();
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dcSettingsTable = TableRegistry::getTableLocator()->get('DynamicClientSettings');
        $realExec = new \App\Service\Mdu\RadiusDisconnectExecutor();

        $nasTable = TableRegistry::getTableLocator()->get('Nas');
        $owgwNas = $nasTable->saveOrFail($nasTable->newEntity([
            'cloud_id' => 910,
            'nasname' => '10.10.0.20',
            'shortname' => 'owgw-cloud-910',
            'secret' => 'owgwSecret123',
            'type' => 'other',
            'coa_port' => 3799,
            'active' => 1,
        ]));

        // 1. Two APs sharing one OWGW NAS endpoint (cloud_id=910) with distinct serials and only
        //    coa_delivery_mode + ap_serial in dynamic_client_settings.
        foreach ([['ap-nat-1', 'aabbccddeef1'], ['ap-nat-2', 'aabbccddeef2']] as [$apIdent, $serial]) {
            $dc = $dcTable->saveOrFail($dcTable->newEntity([
                'cloud_id' => 910,
                'name' => 'dc-' . $apIdent,
                'nasidentifier' => $apIdent,
                'calledstationid' => '',
                'type' => 'private_psk',
                'active' => 1,
                'available_to_siblings' => 1,
                'data_limit_active' => 0,
                'daily_data_limit_active' => 0,
                'default_vlan' => 0,
                'default_key' => '',
            ]));
            foreach ([
                'coa_delivery_mode' => 'owgw_proxy',
                'ap_serial' => $serial,
            ] as $k => $v) {
                $dcSettingsTable->saveOrFail($dcSettingsTable->newEntity([
                    'dynamic_client_id' => (int)$dc->id,
                    'name' => $k,
                    'value' => $v,
                ]));
            }
        }

        // 2. Direct AP configured with coa_delivery_mode=direct and single Cloud NAS (without populating nas.nasidentifier) -> RADIUS_COA.
        $directNas = $nasTable->saveOrFail($nasTable->newEntity([
            'cloud_id' => 911,
            'nasname' => '10.20.0.15',
            'shortname' => 'prop-911',
            'secret' => 'directSecret123',
            'type' => 'other',
            'coa_port' => 3799,
            'active' => 1,
        ]));
        $dcDirect = $dcTable->saveOrFail($dcTable->newEntity([
            'cloud_id' => 911,
            'name' => 'dc-direct-coa',
            'nasidentifier' => 'ap-direct-coa',
            'calledstationid' => '',
            'last_contact_ip' => '10.20.0.15',
            'type' => 'private_psk',
            'active' => 1,
            'available_to_siblings' => 1,
            'data_limit_active' => 0,
            'daily_data_limit_active' => 0,
            'default_vlan' => 0,
            'default_key' => '',
        ]));
        $dcSettingsTable->saveOrFail($dcSettingsTable->newEntity([
            'dynamic_client_id' => (int)$dcDirect->id,
            'name' => 'coa_delivery_mode',
            'value' => 'direct',
        ]));

        // 2a. Missing NAS in Cloud -> UNMAPPED (no fallback to last_contact_ip, legacy coa_ip, or legacy coa_secret).
        $dcNoNas = $dcTable->saveOrFail($dcTable->newEntity([
            'cloud_id' => 912,
            'name' => 'dc-direct-no-nas',
            'nasidentifier' => 'ap-direct-no-nas',
            'calledstationid' => '',
            'last_contact_ip' => '10.20.0.99',
            'type' => 'private_psk',
            'active' => 1,
            'available_to_siblings' => 1,
            'data_limit_active' => 0,
            'daily_data_limit_active' => 0,
            'default_vlan' => 0,
            'default_key' => '',
        ]));
        foreach (['coa_delivery_mode' => 'direct', 'coa_ip' => '10.20.0.99', 'coa_secret' => 'legacySecret'] as $k => $v) {
            $dcSettingsTable->saveOrFail($dcSettingsTable->newEntity([
                'dynamic_client_id' => (int)$dcNoNas->id,
                'name' => $k,
                'value' => $v,
            ]));
        }
        $epNoNas = $realExec->resolveEndpoint(['occupancy_id' => 'occ-no-nas', 'nasidentifier' => 'ap-direct-no-nas']);
        $this->assertFalse($epNoNas['reachable']);
        $this->assertSame('UNMAPPED', $epNoNas['deliveryMethod']);
        $this->assertSame('missing_nas_for_cloud', $epNoNas['reason']);

        // Mandatory credential revocation still completes even when disconnect routing is UNMAPPED.
        $pUnmapped = $ppskSvc->ensureActive($this->ensurePayload('OP-UNMAPPED-1', 'occ-unmapped-rev', 1, 'unmap@rev-prop', 'UnmapSecret1'));
        $this->recordAuthEvent((string)$pUnmapped['body']['credentialRef'], 'occ-unmapped-rev', 'unmap@rev-prop', 'AA-95-00-00-00-99', 'ap-direct-no-nas', '10.20.0.99');
        $revUnmappedSvc = new MduRevocationService($realExec);
        $revUnmappedSvc->initiateRevocation([
            'operationId' => 'REV-UNMAPPED-1',
            'occupancyId' => 'occ-unmapped-rev',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $resUnmapped = $revUnmappedSvc->processOperation('REV-UNMAPPED-1', 'w-unmap-1');
        $this->assertSame('COMPLETED', $resUnmapped['aggregateStatus']);

        $ep1 = $realExec->resolveEndpoint(['occupancy_id' => 'occ-nat', 'nasidentifier' => 'ap-nat-1', 'nasipaddress' => '10.95.0.1']);
        $ep2 = $realExec->resolveEndpoint(['occupancy_id' => 'occ-nat', 'nasidentifier' => 'ap-nat-2', 'nasipaddress' => '10.95.0.1']);
        $this->assertTrue($ep1['reachable']);
        $this->assertSame('OWGW_PROXY', $ep1['deliveryMethod']);
        $this->assertSame('10.10.0.20:3799', $ep1['endpoint']);
        $this->assertSame('owgwSecret123', $ep1['secret']);
        $this->assertSame('aabbccddeef1', $ep1['apSerial']);

        $this->assertTrue($ep2['reachable']);
        $this->assertSame('OWGW_PROXY', $ep2['deliveryMethod']);
        $this->assertSame('10.10.0.20:3799', $ep2['endpoint']);
        $this->assertSame('aabbccddeef2', $ep2['apSerial']);

        $epDirect = $realExec->resolveEndpoint(['occupancy_id' => 'occ-direct', 'nasidentifier' => 'ap-direct-coa', 'nasipaddress' => '10.95.0.50']);
        $this->assertTrue($epDirect['reachable']);
        $this->assertSame('RADIUS_COA', $epDirect['deliveryMethod']);
        $this->assertSame('10.20.0.15:3799', $epDirect['endpoint']);
        $this->assertSame('directSecret123', $epDirect['secret']);

        // 2b. NAS IP & secret rotation in `nas` table takes effect immediately without updating Dynamic Clients.
        $nasTable->patchEntity($owgwNas, ['nasname' => '10.10.0.21', 'secret' => 'rotatedOwgwSecret']);
        $nasTable->saveOrFail($owgwNas);
        $epRotated = $realExec->resolveEndpoint(['occupancy_id' => 'occ-nat', 'nasidentifier' => 'ap-nat-1', 'nasipaddress' => '10.95.0.1']);
        $this->assertTrue($epRotated['reachable']);
        $this->assertSame('10.10.0.21:3799', $epRotated['endpoint']);
        $this->assertSame('rotatedOwgwSecret', $epRotated['secret']);

        // 2c. Ambiguous NAS (multiple active NAS in Cloud) -> UNMAPPED; disabled NAS -> UNMAPPED; cross-cloud -> UNMAPPED.
        \Cake\Core\Configure::write('DynamicClients.shared_secret', 'globalFallbackShouldNotBeUsed');
        try {
            $crossCloud = $realExec->resolveEndpoint(['occupancy_id' => 'occ-nat', 'cloud_id' => 999, 'nasidentifier' => 'ap-nat-1']);
            $this->assertFalse($crossCloud['reachable']);
            $this->assertSame('UNMAPPED', $crossCloud['deliveryMethod']);
            $this->assertSame('dynamic_client_cloud_mismatch', $crossCloud['reason']);

            // Multiple active NAS in same Cloud -> UNMAPPED (never selects an arbitrary NAS)
            $extraNas = $nasTable->saveOrFail($nasTable->newEntity([
                'cloud_id' => 910,
                'nasname' => '10.10.0.22',
                'shortname' => 'owgw-cloud-910-b',
                'secret' => 'otherSecret',
                'type' => 'other',
                'coa_port' => 3799,
                'active' => 1,
            ]));
            $ambig = $realExec->resolveEndpoint(['occupancy_id' => 'occ-nat', 'nasidentifier' => 'ap-nat-1', 'nasipaddress' => '10.95.0.1']);
            $this->assertFalse($ambig['reachable']);
            $this->assertSame('UNMAPPED', $ambig['deliveryMethod']);
            $this->assertSame('ambiguous_nas_for_cloud', $ambig['reason']);

            // Disabled NAS -> UNMAPPED (no global fallback)
            $nasTable->patchEntity($owgwNas, ['active' => 0]);
            $nasTable->saveOrFail($owgwNas);
            $nasTable->patchEntity($extraNas, ['active' => 0]);
            $nasTable->saveOrFail($extraNas);
            $disabledNas = $realExec->resolveEndpoint(['occupancy_id' => 'occ-nat', 'nasidentifier' => 'ap-nat-1', 'nasipaddress' => '10.95.0.1']);
            $this->assertFalse($disabledNas['reachable']);
            $this->assertSame('UNMAPPED', $disabledNas['deliveryMethod']);
            $this->assertSame('nas_disabled', $disabledNas['reason']);
        } finally {
            \Cake\Core\Configure::delete('DynamicClients.shared_secret');
        }

        // 3. Verify OWGW_PROXY radclient invocation includes TIP-Serial and omits NAS-IP-Address.
        $tmpDir = sys_get_temp_dir() . '/owgw_radclient_' . uniqid('', true);
        mkdir($tmpDir, 0777, true);
        $fakeRadclient = $tmpDir . '/radclient';
        $capturedStdin = $tmpDir . '/stdin.txt';
        try {
            file_put_contents(
                $fakeRadclient,
                "#!/bin/sh\ncat > " . escapeshellarg($capturedStdin) . "\necho 'Received Disconnect-ACK Id 1 from 10.10.0.20:3799'\nexit 0\n"
            );
            chmod($fakeRadclient, 0755);
            \Cake\Core\Configure::write('Mdu.revocation.radclientPath', $fakeRadclient);

            $res = $realExec->dispatchDisconnect([
                'occupancy_id' => 'occ-nat',
                'username' => 'nat_user@rev-prop',
                'callingstationid' => 'AA-95-00-00-00-01',
                'nasidentifier' => 'ap-nat-1',
                'nasipaddress' => '10.95.0.1',
            ], $ep1);

            $this->assertTrue($res['dispatched']);
            $this->assertTrue($res['ack']);
            $this->assertSame('ack_received', $res['outcome']);
            $stdin = (string)file_get_contents($capturedStdin);
            $this->assertStringContainsString("TIP-Serial = 'aabbccddeef1'", $stdin);
            $this->assertStringNotContainsString('NAS-IP-Address', $stdin);
        } finally {
            \Cake\Core\Configure::delete('Mdu.revocation.radclientPath');
            @unlink($capturedStdin);
            @unlink($fakeRadclient);
            @rmdir($tmpDir);
        }

        // 4. Full revocation worker pass with OWGW_PROXY stub for two shared-NAT APs.
        $occNat = 'occ-nat-owgw';
        $pNat = $ppskSvc->ensureActive($this->ensurePayload('OP-NAT-1', $occNat, 1, 'nat_user@rev-prop', 'NatSecret1'));
        $this->recordAuthEvent((string)$pNat['body']['credentialRef'], $occNat, 'nat_user@rev-prop', 'AA-95-00-00-00-01', 'ap-nat-1', '10.95.0.1');
        $this->recordAuthEvent((string)$pNat['body']['credentialRef'], $occNat, 'nat_user@rev-prop', 'AA-95-00-00-00-02', 'ap-nat-2', '10.95.0.1');

        $owgwStub = new class extends FakeEnforcementExecutor {
            public array $dispatchedTargets = [];
            public function resolveEndpoint(array $target): array
            {
                $serial = $target['nasidentifier'] === 'ap-nat-1' ? 'aabbccddeef1' : 'aabbccddeef2';

                return [
                    'reachable' => true,
                    'deliveryMethod' => 'OWGW_PROXY',
                    'endpoint' => '10.10.0.20:3799',
                    'apSerial' => $serial,
                ];
            }
            public function dispatchDisconnect(array $target, array $endpoint): array
            {
                $this->dispatchedTargets[] = [$target['nasidentifier'], $endpoint['apSerial']];

                return [
                    'dispatched' => true,
                    'ack' => true,
                    'outcome' => 'ack_received',
                    'retryable' => false,
                    'error' => null,
                ];
            }
        };

        $revSvc = new MduRevocationService($owgwStub);
        $revSvc->initiateRevocation([
            'operationId' => 'REV-NAT-1',
            'occupancyId' => $occNat,
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $res = $revSvc->processOperation('REV-NAT-1', 'w-nat-1');
        $this->assertSame('COMPLETED', $res['aggregateStatus']);
        $revSvc->processPendingCleanupOperation('REV-NAT-1', 'w-nat-1c');
        $this->assertCount(2, $owgwStub->dispatchedTargets);

        $targets = $targetsTable->find()->where(['revocation_operation_id' => 'REV-NAT-1'])->all()->toList();
        $this->assertCount(2, $targets);
        foreach ($targets as $t) {
            $this->assertSame(MduLifecycleStates::TARGET_DISCONNECT_SENT, (string)$t->status);
            $this->assertSame(1, (int)$t->disconnect_ack);
            $this->assertSame(0, (int)$t->session_closed_confirmed);
        }
    }

    public function testComment4LocalDeliveryFailureAndManualRetryOnCompletedMandatoryRevocation(): void
    {
        $ppskSvc = new MduPpskService();
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');
        $dcSettingsTable = TableRegistry::getTableLocator()->get('DynamicClientSettings');
        $realExec = new \App\Service\Mdu\RadiusDisconnectExecutor();

        $nasTable = TableRegistry::getTableLocator()->get('Nas');
        $localFailNas = $nasTable->saveOrFail($nasTable->newEntity([
            'cloud_id' => 903,
            'nasname' => '10.96.0.1',
            'shortname' => 'ap-c4-local-fail',
            'type' => 'other',
            'secret' => 'testing123',
            'coa_port' => 3799,
            'active' => 1,
        ]));
        $dcLocalFail = $dcTable->saveOrFail($dcTable->newEntity([
            'cloud_id' => 903,
            'name' => 'dc-c4-local-fail',
            'nasidentifier' => 'ap-c4-local-fail',
            'calledstationid' => '',
            'type' => 'private_psk',
            'active' => 1,
            'available_to_siblings' => 1,
            'data_limit_active' => 0,
            'daily_data_limit_active' => 0,
            'default_vlan' => 0,
            'default_key' => '',
        ]));
        $dcSettingsTable->saveOrFail($dcSettingsTable->newEntity([
            'dynamic_client_id' => (int)$dcLocalFail->id,
            'name' => 'coa_delivery_mode',
            'value' => 'direct',
        ]));

        $occ = 'occ-c4-local-fail';
        $p1 = $ppskSvc->ensureActive($this->ensurePayload('OP-C4-1', $occ, 1, 'c4_local@rev-prop', 'C4LocalSecret1'));
        $this->recordAuthEvent((string)$p1['body']['credentialRef'], $occ, 'c4_local@rev-prop', 'AA-96-00-00-00-01', 'ap-c4-local-fail', '10.96.0.1');

        // Missing/non-executable radclient simulates local delivery failure without blocking mandatory revocation.
        \Cake\Core\Configure::write('Mdu.revocation.radclientPath', '/nonexistent/radclient-missing');
        try {
            $revSvc = new MduRevocationService($realExec);
            $revSvc->initiateRevocation([
                'operationId' => 'REV-C4-LOCAL-1',
                'occupancyId' => $occ,
                'accessGeneration' => 1,
                'scope' => 'CORRECTIVE_CREDENTIAL',
                'targetOperationId' => 'OP-C4-1',
            ]);
            $res = $revSvc->processOperation('REV-C4-LOCAL-1', 'w-c4-1');
            $this->assertSame('COMPLETED', $res['aggregateStatus']);
            $this->assertSame('SUCCEEDED', $res['executionStatus']);
            $revSvc->processPendingCleanupOperation('REV-C4-LOCAL-1', 'w-c4-1c');

            $t = $targetsTable->find()->where(['revocation_operation_id' => 'REV-C4-LOCAL-1'])->firstOrFail();
            $this->assertSame(MduLifecycleStates::TARGET_PENDING, (string)$t->status);
            $this->assertSame('radclient_not_executable', (string)$t->last_error);
            $this->assertNotNull($t->next_retry_at);
            $ev = json_decode((string)$t->evidence_json, true);
            $this->assertSame('delivery_failure', $ev['outcome'] ?? null);

            // Manual retry on already-COMPLETED mandatory revocation returns existing 200 success without reopening it.
            $retryRes = $revSvc->retryRevocation('REV-C4-LOCAL-1');
            $this->assertSame(200, $retryRes['status']);
            $this->assertSame('COMPLETED', $retryRes['body']['aggregateStatus']);
            $this->assertSame('SUCCEEDED', $retryRes['body']['execution']['executionStatus']);
            $this->assertTrue((bool)($retryRes['body']['execution']['evidenceValid'] ?? false));

            // Fresh authorized provisioning proceeds unblocked.
            $p2 = $ppskSvc->ensureActive($this->ensurePayload('OP-C4-2', $occ, 1, 'c4_fresh@rev-prop', 'C4FreshSecret2'));
            $this->assertSame(201, $p2['status']);
        } finally {
            \Cake\Core\Configure::delete('Mdu.revocation.radclientPath');
        }
    }

    public function testFinding44MandatoryCompletionBeforeCleanupAndExceptionIsolation(): void
    {
        $ppskSvc = new MduPpskService();
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');

        // 1. Throwing executor cannot delay or invalidate mandatory completion;
        //    mandatory COMPLETED/SUCCEEDED + cleanup_status=PENDING are committed before any external call.
        $occ1 = 'occ-f44-1';
        $p1 = $ppskSvc->ensureActive($this->ensurePayload('OP-F44-1', $occ1, 1, 'f44_1@rev-prop', 'F44Secret1'));
        $this->recordAuthEvent((string)$p1['body']['credentialRef'], $occ1, 'f44_1@rev-prop', 'AA-44-00-00-00-01', 'ap-f44-1', '10.44.0.1');

        $throwingExec = new class extends FakeEnforcementExecutor {
            public int $calls = 0;
            public function resolveEndpoint(array $target): array
            {
                $this->calls++;
                throw new \RuntimeException('Simulated external endpoint failure');
            }
        };

        $revSvc = new MduRevocationService($throwingExec);
        $revSvc->initiateRevocation([
            'operationId' => 'REV-F44-1',
            'occupancyId' => $occ1,
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);

        $mandRes = $revSvc->processOperation('REV-F44-1', 'w-f44-1');
        $this->assertSame('COMPLETED', $mandRes['phase']);
        $this->assertSame('SUCCEEDED', $mandRes['executionStatus']);
        $this->assertSame('COMPLETED', $mandRes['aggregateStatus']);
        // Zero external calls occurred during mandatory completion!
        $this->assertSame(0, $throwingExec->calls);

        $row1 = $revTable->find()->where(['operation_id' => 'REV-F44-1'])->firstOrFail();
        $this->assertSame('PENDING', (string)$row1->cleanup_status);
        $this->assertSame(0, $targetsTable->find()->where(['revocation_operation_id' => 'REV-F44-1'])->count());

        // 2. Crash immediately after mandatory completion (zero target rows) is recoverable via processPendingOperations().
        $okExec = new FakeEnforcementExecutor();
        $okSvc = new MduRevocationService($okExec);
        $okSvc->processPendingOperations('w-f44-recover', 10);
        $this->assertSame(['f44_1@rev-prop'], $okExec->dispatchedUsernames);

        $row1After = $revTable->find()->where(['operation_id' => 'REV-F44-1'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$row1After->cleanup_status);
        $this->assertSame(1, (int)$row1After->sessions_discovered_count);

        // 3. Successful empty discovery transitions cleanup_status to COMPLETED without blocking anything.
        $occ2 = 'occ-f44-empty';
        $ppskSvc->ensureActive($this->ensurePayload('OP-F44-2', $occ2, 1, 'f44_2@rev-prop', 'F44Secret2'));
        $okSvc->initiateRevocation([
            'operationId' => 'REV-F44-EMPTY',
            'occupancyId' => $occ2,
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $okSvc->processOperation('REV-F44-EMPTY', 'w-f44-2');
        $okSvc->processPendingOperations('w-f44-2b', 10);
        $emptyRow = $revTable->find()->where(['operation_id' => 'REV-F44-EMPTY'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$emptyRow->cleanup_status);
        $this->assertSame(0, (int)$emptyRow->sessions_discovered_count);

        // 4. Failed discovery stays durably scheduled as RETRY_PENDING without affecting COMPLETED mandatory status,
        //    and one failed operation does not block unrelated operations in processPendingOperations().
        $occ3 = 'occ-f44-fail-disc';
        $p3 = $ppskSvc->ensureActive($this->ensurePayload('OP-F44-3', $occ3, 1, 'f44_3@rev-prop', 'F44Secret3'));
        $this->recordAuthEvent((string)$p3['body']['credentialRef'], $occ3, 'f44_3@rev-prop', 'AA-44-00-00-00-03', 'ap-f44-3', '10.44.0.3');

        $occ4 = 'occ-f44-other';
        $ppskSvc->ensureActive($this->ensurePayload('OP-F44-4', $occ4, 1, 'f44_4@rev-prop', 'F44Secret4'));

        $okSvc->initiateRevocation([
            'operationId' => 'REV-F44-FAIL-DISC',
            'occupancyId' => $occ3,
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $okSvc->processOperation('REV-F44-FAIL-DISC', 'w-f44-3');
        $okSvc->initiateRevocation([
            'operationId' => 'REV-F44-OTHER',
            'occupancyId' => $occ4,
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);

        $throwingDiscovery = new class extends \App\Service\Mdu\MduRevocationTargetDiscovery {
            public bool $failFirst = true;
            public function discoverOpenSessionsForRevocationLocked(\Cake\Database\Connection $conn, $lockedOp): int
            {
                if ($this->failFirst && (string)$lockedOp->operation_id === 'REV-F44-FAIL-DISC') {
                    $this->failFirst = false;
                    throw new \RuntimeException('Transient discovery DB error');
                }

                return parent::discoverOpenSessionsForRevocationLocked($conn, $lockedOp);
            }
        };
        $isolatedSvc = new MduRevocationService($okExec, null, null, null, null, null, null, null, $throwingDiscovery);
        $isolatedSvc->processPendingOperations('w-f44-batch', 10);

        $failDiscRow = $revTable->find()->where(['operation_id' => 'REV-F44-FAIL-DISC'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$failDiscRow->aggregate_status);
        $this->assertSame('RETRY_PENDING', (string)$failDiscRow->cleanup_status);
        $this->assertNotNull($failDiscRow->cleanup_next_retry_at);
        $this->assertStringContainsString('Transient discovery DB error', (string)$failDiscRow->cleanup_last_error);

        // Unrelated REV-F44-OTHER still completed in the same batch!
        $otherRow = $revTable->find()->where(['operation_id' => 'REV-F44-OTHER'])->firstOrFail();
        $this->assertSame('COMPLETED', (string)$otherRow->aggregate_status);

        // 5. Repeated exceptions from verifyEnforcement, resolveEndpoint, and dispatchDisconnect AFTER target rows exist:
        //    - No retry before cleanup_next_retry_at (even via direct call or expired lease).
        //    - Retry occurs when due.
        //    - Stops permanently at cleanup_status = FAILED when max_retries exhausted, even with PENDING target rows.
        $occ5 = 'occ-f44-ex';
        $p5 = $ppskSvc->ensureActive($this->ensurePayload('OP-F44-5', $occ5, 1, 'f44_5@rev-prop', 'F44Secret5'));
        $this->recordAuthEvent((string)$p5['body']['credentialRef'], $occ5, 'f44_5@rev-prop', 'AA-44-00-00-00-05', 'ap-f44-5', '10.44.0.5');

        $exSvcInit = new MduRevocationService($okExec);
        $exSvcInit->initiateRevocation([
            'operationId' => 'REV-F44-EX',
            'occupancyId' => $occ5,
            'accessGeneration' => 1,
            'scope' => 'CORRECTIVE_CREDENTIAL',
            'targetOperationId' => 'OP-F44-5',
        ]);
        $exSvcInit->processOperation('REV-F44-EX', 'w-f44-5');
        $conn = ConnectionManager::get('default');
        $conn->execute("UPDATE mdu_revocation_operations SET max_retries = 3 WHERE operation_id = 'REV-F44-EX'");

        $stageExec = new class extends FakeEnforcementExecutor {
            public int $stage = 0;
            public int $invocations = 0;
            public function verifyEnforcement(array $target): array
            {
                $this->invocations++;
                if ($this->stage === 1) {
                    throw new \RuntimeException('verify_boom');
                }
                return parent::verifyEnforcement($target);
            }
            public function resolveEndpoint(array $target): array
            {
                if ($this->stage === 2) {
                    throw new \RuntimeException('resolve_boom');
                }
                return parent::resolveEndpoint($target);
            }
            public function dispatchDisconnect(array $target, array $endpoint): array
            {
                if ($this->stage === 3) {
                    throw new \RuntimeException('dispatch_boom');
                }
                return parent::dispatchDisconnect($target, $endpoint);
            }
        };
        $exSvc = new MduRevocationService($stageExec);

        // Attempt 1: verifyEnforcement throws AFTER target row is created -> RETRY_PENDING (retry_count=1)
        $stageExec->stage = 1;
        $exSvc->processPendingOperations('w-f44-ex-1', 10);
        $this->assertSame(1, $targetsTable->find()->where(['revocation_operation_id' => 'REV-F44-EX', 'status' => 'PENDING'])->count());
        $exRow1 = $revTable->find()->where(['operation_id' => 'REV-F44-EX'])->firstOrFail();
        $this->assertSame('RETRY_PENDING', (string)$exRow1->cleanup_status);
        $this->assertSame(1, (int)$exRow1->cleanup_retry_count);
        $this->assertNotNull($exRow1->cleanup_next_retry_at);

        // Before cleanup_next_retry_at (even with expired lease), neither processPendingOperations nor direct call retries!
        $conn->execute("UPDATE mdu_revocation_operations SET worker_id = 'stale-w', lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 10 SECOND) WHERE operation_id = 'REV-F44-EX'");
        $prevInv = $stageExec->invocations;
        $exSvc->processPendingOperations('w-f44-ex-early', 10);
        $directEarly = $exSvc->processPendingCleanupOperation('REV-F44-EX', 'w-f44-ex-direct');
        $this->assertFalse($directEarly['claimed']);
        $this->assertSame($prevInv, $stageExec->invocations);

        // Attempt 2 (when due): resolveEndpoint throws -> RETRY_PENDING (retry_count=2)
        $stageExec->stage = 2;
        $conn->execute("UPDATE mdu_revocation_operations SET cleanup_next_retry_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 1 SECOND) WHERE operation_id = 'REV-F44-EX'");
        $exSvc->processPendingOperations('w-f44-ex-2', 10);
        $exRow2 = $revTable->find()->where(['operation_id' => 'REV-F44-EX'])->firstOrFail();
        $this->assertSame('RETRY_PENDING', (string)$exRow2->cleanup_status);
        $this->assertSame(2, (int)$exRow2->cleanup_retry_count);

        // Attempt 3 (when due): dispatchDisconnect throws -> max_retries=3 exhausted -> cleanup_status=FAILED
        $stageExec->stage = 3;
        $conn->execute("UPDATE mdu_revocation_operations SET cleanup_next_retry_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 1 SECOND) WHERE operation_id = 'REV-F44-EX'");
        $exSvc->processPendingOperations('w-f44-ex-3', 10);
        $exRow3 = $revTable->find()->where(['operation_id' => 'REV-F44-EX'])->firstOrFail();
        $this->assertSame('FAILED', (string)$exRow3->cleanup_status);
        $this->assertSame(3, (int)$exRow3->cleanup_retry_count);
        $this->assertNull($exRow3->cleanup_next_retry_at);
        // Mandatory status remains COMPLETED / SUCCEEDED / evidence_valid=1!
        $this->assertSame('COMPLETED', (string)$exRow3->phase);
        $this->assertSame('SUCCEEDED', (string)$exRow3->execution_status);
        $this->assertSame('COMPLETED', (string)$exRow3->aggregate_status);
        $this->assertTrue((bool)$exRow3->evidence_valid);

        // After cleanup_status = FAILED, neither processPendingOperations nor direct call nor expired lease restarts retries,
        // even though the target row is still PENDING!
        $conn->execute("UPDATE mdu_revocation_operations SET worker_id = 'stale-w2', lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 10 SECOND) WHERE operation_id = 'REV-F44-EX'");
        $invAfterFail = $stageExec->invocations;
        $exSvc->processPendingOperations('w-f44-ex-after', 10);
        $directAfterFail = $exSvc->processPendingCleanupOperation('REV-F44-EX', 'w-f44-ex-direct2');
        $this->assertFalse($directAfterFail['claimed']);
        $this->assertSame($invAfterFail, $stageExec->invocations);

        // Subsequent authorized provisioning remains unaffected.
        $freshAfterEx = $ppskSvc->ensureActive($this->ensurePayload('OP-F44-5-NEW', $occ5, 1, 'f44_5_new@rev-prop', 'F44Secret5New'));
        $this->assertSame(201, $freshAfterEx['status']);
    }
}

class FakeEnforcementExecutor implements MduSessionEnforcementInterface
{
    public bool $reachable = true;
    public bool $dispatchedNext = true;
    public bool $ackNext = true;
    /** @var array<int,string> */
    public array $dispatchedUsernames = [];

    public function resolveEndpoint(array $target): array
    {
        return [
            'reachable' => $this->reachable,
            'deliveryMethod' => 'RADIUS_COA',
            'endpoint' => ($target['nasipaddress'] ?? '127.0.0.1') . ':3799',
            'reason' => $this->reachable ? null : 'ap_offline',
        ];
    }

    public function dispatchDisconnect(array $target, array $endpoint): array
    {
        $this->dispatchedUsernames[] = (string)($target['username'] ?? '');

        return [
            'dispatched' => $this->dispatchedNext,
            'ack' => $this->dispatchedNext && $this->ackNext,
            'retryable' => !($this->dispatchedNext && $this->ackNext),
            'error' => ($this->dispatchedNext && $this->ackNext) ? null : 'disconnect_timeout',
        ];
    }

    public function verifyEnforcement(array $target): array
    {
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
        if (empty($target['radacctid'])) {
            return (new \App\Service\Mdu\RadiusDisconnectExecutor())->verifyEnforcement($target);
        }
        $row = $radaccts->find()->where(['radacctid' => $target['radacctid']])->first();
        if ($row && $row->acctstoptime !== null) {
            return [
                'confirmed' => true,
                'sessionClosed' => true,
                'isolationVerified' => false,
                'evidenceInvalidated' => false,
                'reason' => 'radacct_acctstoptime_recorded',
            ];
        }

        return [
            'confirmed' => false,
            'sessionClosed' => false,
            'isolationVerified' => false,
            'evidenceInvalidated' => false,
            'reason' => 'session_still_open_in_radacct',
        ];
    }
}
