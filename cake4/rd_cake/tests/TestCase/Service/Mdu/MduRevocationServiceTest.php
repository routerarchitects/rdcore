<?php
declare(strict_types=1);

namespace App\Test\TestCase\Service\Mdu;

use App\Service\Mdu\MduPpskService;
use App\Service\Mdu\MduRevocationService;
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

        $executor = new FakeEnforcementExecutor();
        $revSvc = new MduRevocationService($executor, null, $ppskSvc);

        $init = $revSvc->initiateRevocation([
            'operationId' => 'rev-ack-test',
            'occupancyId' => 'occ-r1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $this->assertSame(202, $init['status']);
        $this->assertTrue($init['body']['fenceConfirmation']['fenceConfirmed']);
        $this->assertSame('PENDING', $init['body']['aggregateStatus']);

        // Pass 1: Disconnect-ACK received, but acctstoptime is STILL NULL -> MUST stay WAITING / PENDING!
        $pass1 = $revSvc->processOperation('rev-ack-test', 'worker-1');
        $this->assertSame('REVOKING_SESSIONS', $pass1['phase']);
        $this->assertSame('WAITING', $pass1['executionStatus']);
        $this->assertSame('PENDING', $pass1['aggregateStatus']);
        $this->assertSame([$cred1->username], $executor->dispatchedUsernames);

        // Now AP sends Accounting-Stop -> next pass confirms and completes!
        $sess1->acctstoptime = FrozenTime::now('UTC');
        $radaccts->saveOrFail($sess1);

        $conn = ConnectionManager::get('default');
        $conn->execute("UPDATE mdu_revocation_operations SET next_retry_at = NULL WHERE operation_id = 'rev-ack-test'");
        $pass2 = $revSvc->processOperation('rev-ack-test', 'worker-2');
        $this->assertSame('COMPLETED', $pass2['phase']);
        $this->assertSame('SUCCEEDED', $pass2['executionStatus']);
        $this->assertSame('COMPLETED', $pass2['aggregateStatus']);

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

        $executor = new FakeEnforcementExecutor();
        $executor->reachable = false;
        $revSvc = new MduRevocationService($executor, null, $ppskSvc);

        $revSvc->initiateRevocation([
            'operationId' => 'rev-off-1',
            'occupancyId' => 'occ-off-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);

        // Offline AP enters WAITING (not COMPLETED, not FAILED).
        $p1 = $revSvc->processOperation('rev-off-1', 'w1');
        $this->assertSame('WAITING', $p1['executionStatus']);
        $this->assertSame('PENDING', $p1['aggregateStatus']);

        // AP comes online but returns transient NAK/timeout until retries exhausted -> FAILED.
        $executor->reachable = true;
        $executor->ackNext = false;
        $conn = ConnectionManager::get('default');
        $conn->execute("UPDATE mdu_revocation_operations SET max_retries = 2, next_retry_at = NULL WHERE operation_id = 'rev-off-1'");

        $p2 = $revSvc->processOperation('rev-off-1', 'w1');
        $this->assertSame('RETRY_PENDING', $p2['executionStatus']);
        $conn->execute("UPDATE mdu_revocation_operations SET next_retry_at = NULL WHERE operation_id = 'rev-off-1'");
        $p3 = $revSvc->processOperation('rev-off-1', 'w1');
        $this->assertSame('FAILED', $p3['executionStatus']);
        $this->assertSame('FAILED', $p3['aggregateStatus']);

        // Fence remains REVOKED and credential remains REVOKED even while FAILED!
        $fence = TableRegistry::getTableLocator()->get('MduOccupancyFences')->find()
            ->where(['occupancy_id' => 'occ-off-1'])->first();
        $this->assertSame('REVOKED', $fence->authorization_state);

        // Authorized manual retry schedules PENDING without clearing fence/phase, and succeeds when session stops.
        $retryRes = $revSvc->retryRevocation('rev-off-1');
        $this->assertSame(202, $retryRes['status']);
        $this->assertSame('REVOKING_SESSIONS', $retryRes['body']['execution']['phase']);
        $this->assertTrue($retryRes['body']['fenceConfirmation']['fenceConfirmed']);

        $executor->ackNext = true;
        $sess->acctstoptime = FrozenTime::now('UTC');
        $radaccts->saveOrFail($sess);
        $p4 = $revSvc->processOperation('rev-off-1', 'w2');
        $this->assertSame('COMPLETED', $p4['aggregateStatus']);
    }

    public function testCorrectiveRevocationDoesNotTerminallyRevokeOccupancyAndAbandonedClaimRecovers(): void
    {
        $ppskSvc = new MduPpskService();
        $res = $ppskSvc->ensureActive($this->ensurePayload('op-corr-1', 'occ-corr-1'));
        $credRef = $res['body']['credentialRef'];

        $executor = new FakeEnforcementExecutor();
        $revSvc = new MduRevocationService($executor, null, $ppskSvc);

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

    public function testReconnectInvalidatesStaleCoverageWithoutReopeningFence(): void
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

        $executor = new FakeEnforcementExecutor();
        $executor->reachable = false;
        $revSvc = new MduRevocationService($executor, null, $ppskSvc);

        $revSvc->initiateRevocation([
            'operationId' => 'rev-reconn-1',
            'occupancyId' => 'occ-reconn-1',
            'accessGeneration' => 2,
            'scope' => 'TERMINAL_OCCUPANCY',
        ]);
        $waiting = $revSvc->processOperation('rev-reconn-1', 'w1');
        $this->assertSame('WAITING', $waiting['executionStatus']);

        // AP reconnects -> invalidateCoverageForNas moves WAITING back to PENDING immediately,
        // then worker disconnects & confirms once acctstoptime is recorded.
        $reopened = $revSvc->invalidateCoverageForNas('ap-reconn-1', '10.20.0.12');
        $this->assertSame(1, $reopened);

        $executor->reachable = true;
        $revSvc->processOperation('rev-reconn-1', 'w2');
        $sess->acctstoptime = FrozenTime::now('UTC');
        $radaccts->saveOrFail($sess);
        ConnectionManager::get('default')->execute("UPDATE mdu_revocation_operations SET next_retry_at = NULL WHERE operation_id = 'rev-reconn-1'");
        $done = $revSvc->processOperation('rev-reconn-1', 'w3');
        $this->assertSame('COMPLETED', $done['aggregateStatus']);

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

            $revSvc = new MduRevocationService(new FakeEnforcementExecutor(), null, $ppskSvc);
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

        // --- Part 1: Direct executeWithValidClaim & renewWorkerLease contracts (cases 1, 2, 3, 6, 7, 8, 9, 10, 11, 13) ---
        $s1 = $seedRevOp('claim-direct');
        $revSvc = new MduRevocationService(new FakeEnforcementExecutor(), null, $ppskSvc);
        $claimA = $revSvc->acquireClaim('rev-claim-direct', 'worker-A');
        $this->assertNotNull($claimA);
        $genA = (int)$claimA->claim_generation;

        // Valid worker renews lease -> extends lease_expires_at while preserving claim_generation
        $origLease = $claimA->lease_expires_at;
        $this->assertTrue($revSvc->renewWorkerLease('rev-claim-direct', 'worker-A', $genA, 120));
        $renewedOp = $revTable->find()->where(['operation_id' => 'rev-claim-direct'])->firstOrFail();
        $this->assertSame($genA, (int)$renewedOp->claim_generation);
        $this->assertTrue($renewedOp->lease_expires_at > $origLease);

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

        // Expire Worker A's lease on an independent DB connection -> Worker A update & renewal rejected;
        // Worker B acquires claim -> Worker A cannot update target, overwrite confirmation, record failure, or complete.
        $pdo1 = $newPdo();
        $pdo1->prepare("UPDATE mdu_revocation_operations SET lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 10 SECOND) WHERE operation_id = ?")
            ->execute(['rev-claim-direct']);

        $this->assertFalse($revSvc->renewWorkerLease('rev-claim-direct', 'worker-A', $genA));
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

        // Superseded Worker A cannot renew lease or modify target / completion
        $this->assertFalse($revSvc->renewWorkerLease('rev-claim-direct', 'worker-A', $genA));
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
        $svcVerifyRace = new MduRevocationService($verifyTakeoverExec, null, $ppskSvc);
        $resVerifyRace = $svcVerifyRace->processOperation('rev-exp-verify', 'worker-1');
        $this->assertSame('claim_lost', $resVerifyRace['status']);
        // Stale Worker 1 confirmation MUST NOT be written; target remains PENDING and op remains REVOKING_SESSIONS!
        $targetVerify = $targetsTable->find()->where(['revocation_operation_id' => 'rev-exp-verify'])->firstOrFail();
        $this->assertSame('PENDING', (string)$targetVerify->status);
        $this->assertNull($targetVerify->confirmed_at);
        $this->assertSame('REVOKING_SESSIONS', (string)$revTable->find()->where(['operation_id' => 'rev-exp-verify'])->firstOrFail()->phase);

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
        $svcDispatchRace = new MduRevocationService($dispatchTakeoverExec, null, $ppskSvc);
        $resDispatchRace = $svcDispatchRace->processOperation('rev-exp-dispatch', 'worker-1');
        $this->assertSame('claim_lost', $resDispatchRace['status']);
        // Worker 1's stale dispatch result (DISCONNECT_SENT / attempt_count=1) MUST be discarded!
        $targetDispatch = $targetsTable->find()->where(['revocation_operation_id' => 'rev-exp-dispatch'])->firstOrFail();
        $this->assertSame('PENDING', (string)$targetDispatch->status);
        $this->assertSame(0, (int)$targetDispatch->attempt_count);
        $this->assertSame(0, (int)$targetDispatch->disconnect_ack);

        // Now recovery Worker 2 claims operation: MUST verify enforcement FIRST and confirm WITHOUT repeating dispatchDisconnect!
        $recoveryExec = new FakeEnforcementExecutor();
        $svcRecovery = new MduRevocationService($recoveryExec, null, $ppskSvc);
        $recovered = $svcRecovery->processOperation('rev-exp-dispatch', 'worker-2');
        $this->assertSame('COMPLETED', $recovered['aggregateStatus']);
        $this->assertSame([], $recoveryExec->dispatchedUsernames, 'Recovery worker must verify actual session closure instead of blindly repeating disconnect.');
        $this->assertSame('CONFIRMED', (string)$targetsTable->find()->where(['revocation_operation_id' => 'rev-exp-dispatch'])->firstOrFail()->status);

        // --- Part 4: Evidence invalidation races with worker confirmation -> immediate reconciliation completes cleanly at revision 1 ---
        $s4 = $seedRevOp('inv-race');
        $invSvc = new MduRevocationService(null, null, $ppskSvc);

        $invRaceExec = new class($invSvc, $radaccts, $s4['sess']) extends FakeEnforcementExecutor {
            private MduRevocationService $svc;
            private $radaccts;
            private $sess;
            public int $verifyCalls = 0;

            public function __construct(MduRevocationService $svc, $radaccts, $sess)
            {
                $this->svc = $svc;
                $this->radaccts = $radaccts;
                $this->sess = $sess;
            }

            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                if ($this->verifyCalls === 1) {
                    // Session closes right as worker verifies, AND concurrent NAS reconnect invalidates target evidence!
                    $this->sess->acctstoptime = FrozenTime::now('UTC');
                    $this->radaccts->saveOrFail($this->sess);
                    $this->svc->invalidateCoverageForNas('ap-inv-race', '10.20.99.10', 'concurrent_ap_reconnect');
                }

                return parent::verifyEnforcement($target);
            }
        };
        $svcInvRace = new MduRevocationService($invRaceExec, null, $ppskSvc);
        $invOutcome = $svcInvRace->processOperation('rev-inv-race', 'worker-inv');
        // Outdated confirmation at revision 0 was rejected; same worker immediately reconciled at revision 1 and confirmed!
        $this->assertSame(2, $invRaceExec->verifyCalls);
        $this->assertSame('COMPLETED', $invOutcome['aggregateStatus']);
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

            $revSvc = new MduRevocationService(new FakeEnforcementExecutor(), null, $ppskSvc);
            $revSvc->initiateRevocation([
                'operationId' => 'rev-' . $prefix,
                'occupancyId' => 'occ-' . $prefix,
                'accessGeneration' => 2,
                'scope' => 'TERMINAL_OCCUPANCY',
            ]);

            // Run one offline pass so the target row exists in PENDING/WAITING_OFFLINE when needed
            return ['cred' => $cred, 'sess' => $sess, 'op' => $revTable->find()->where(['operation_id' => 'rev-' . $prefix])->firstOrFail()];
        };

        // TC-01: Normal execution without invalidation -> CONFIRMED, evidence_invalidated=0, evidence_revision=0
        $tc1 = $seedRev('tc01');
        $tc1['sess']->acctstoptime = FrozenTime::now('UTC');
        // Insert target via initial open-session discovery by keeping open until verifyEnforcement
        $tc1['sess']->acctstoptime = null;
        $radaccts->saveOrFail($tc1['sess']);
        $tc1Exec = new class($radaccts, $tc1['sess']) extends FakeEnforcementExecutor {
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
        $tc1Res = (new MduRevocationService($tc1Exec, null, $ppskSvc))->processOperation('rev-tc01', 'w-tc01');
        $this->assertSame('COMPLETED', $tc1Res['aggregateStatus']);
        $t1 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc01'])->firstOrFail();
        $this->assertSame('CONFIRMED', (string)$t1->status);
        $this->assertSame(0, (int)$t1->evidence_invalidated);
        $this->assertSame(0, (int)$t1->evidence_revision);

        // TC-02: Invalidation during initial verification -> outdated result rejected, same worker verifies fresh
        $tc2 = $seedRev('tc02');
        $tc2Inv = new MduRevocationService(null, null, $ppskSvc);
        $tc2Exec = new class($tc2Inv, $radaccts, $tc2['sess']) extends FakeEnforcementExecutor {
            private MduRevocationService $svc;
            private $radaccts;
            private $sess;
            public int $verifyCount = 0;
            public function __construct(MduRevocationService $svc, $r, $s) { $this->svc = $svc; $this->radaccts = $r; $this->sess = $s; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCount++;
                if ($this->verifyCount === 1) {
                    $this->sess->acctstoptime = FrozenTime::now('UTC');
                    $this->radaccts->saveOrFail($this->sess);
                    $this->svc->invalidateCoverageForNas('ap-tc02', '10.30.0.10', 'tc02_invalidated');
                }
                return parent::verifyEnforcement($target);
            }
        };
        $tc2Res = (new MduRevocationService($tc2Exec, null, $ppskSvc))->processOperation('rev-tc02', 'w-tc02');
        $this->assertSame(2, $tc2Exec->verifyCount);
        $this->assertSame('COMPLETED', $tc2Res['aggregateStatus']);
        $t2 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc02'])->firstOrFail();
        $this->assertSame('CONFIRMED', (string)$t2->status);
        $this->assertSame(1, (int)$t2->evidence_revision);
        $this->assertSame(0, (int)$t2->evidence_invalidated);

        // TC-03 & TC-04: Invalidation during dispatchDisconnect + session already closed -> ACK does not overwrite invalidation,
        // fresh verification confirms target WITHOUT sending a second disconnect!
        $tc4 = $seedRev('tc04');
        $tc4Inv = new MduRevocationService(null, null, $ppskSvc);
        $tc4Exec = new class($tc4Inv, $radaccts, $tc4['sess'], $targetsTable) extends FakeEnforcementExecutor {
            private MduRevocationService $svc;
            private $radaccts;
            private $sess;
            private $targets;
            public int $verifyCount = 0;
            public function __construct(MduRevocationService $svc, $r, $s, $t) { $this->svc = $svc; $this->radaccts = $r; $this->sess = $s; $this->targets = $t; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCount++;
                return parent::verifyEnforcement($target);
            }
            public function dispatchDisconnect(array $target, array $endpoint): array
            {
                $res = parent::dispatchDisconnect($target, $endpoint);
                // Session closed by AP AND invalidation occurred before worker processed ACK
                $this->sess->acctstoptime = FrozenTime::now('UTC');
                $this->radaccts->saveOrFail($this->sess);
                $this->svc->invalidateCoverageForNas('ap-tc04', '10.30.0.10', 'tc04_reconnect');
                return $res;
            }
        };
        $tc4Res = (new MduRevocationService($tc4Exec, null, $ppskSvc))->processOperation('rev-tc04', 'w-tc04');
        $this->assertSame('COMPLETED', $tc4Res['aggregateStatus']);
        $this->assertCount(1, $tc4Exec->dispatchedUsernames, 'Must not dispatch a second disconnect when fresh verification sees session closed.');
        $this->assertSame(2, $tc4Exec->verifyCount);
        $t4 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc04'])->firstOrFail();
        $this->assertSame('CONFIRMED', (string)$t4->status);
        $this->assertSame(1, (int)$t4->evidence_revision);
        $this->assertSame(0, (int)$t4->attempt_count, 'Outdated ACK must not overwrite target with DISCONNECT_SENT/attempt_count.');

        // TC-05: Invalidation during dispatchDisconnect while session stays OPEN -> fresh verification then retries disconnect
        $tc5 = $seedRev('tc05');
        $tc5Inv = new MduRevocationService(null, null, $ppskSvc);
        $tc5Exec = new class($tc5Inv, $radaccts, $tc5['sess']) extends FakeEnforcementExecutor {
            private MduRevocationService $svc;
            private $radaccts;
            private $sess;
            public int $dispatchCalls = 0;
            public int $verifyCalls = 0;
            public function __construct(MduRevocationService $svc, $r, $s) { $this->svc = $svc; $this->radaccts = $r; $this->sess = $s; }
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
                    $this->svc->invalidateCoverageForNas('ap-tc05', '10.30.0.10', 'tc05_reconnect');
                } else {
                    $this->sess->acctstoptime = FrozenTime::now('UTC');
                    $this->radaccts->saveOrFail($this->sess);
                }
                return $res;
            }
        };
        $tc5Res = (new MduRevocationService($tc5Exec, null, $ppskSvc))->processOperation('rev-tc05', 'w-tc05');
        $this->assertSame('COMPLETED', $tc5Res['aggregateStatus']);
        $this->assertSame(2, $tc5Exec->dispatchCalls);
        $this->assertSame(3, $tc5Exec->verifyCalls); // initial + post-mismatch fresh verify + post-2nd-ACK verify
        $this->assertSame(1, (int)$targetsTable->find()->where(['revocation_operation_id' => 'rev-tc05'])->firstOrFail()->evidence_revision);

        // TC-06: Repeated invalidation when evidence_invalidated=1 and evidence_revision=5 -> bumps to 6 & rejects outdated verify
        $tc6 = $seedRev('tc06');
        $tc6Inv = new MduRevocationService(null, null, $ppskSvc);
        $pdo6 = $newPdo();
        $tc6Exec = new class($tc6Inv, $radaccts, $tc6['sess'], $pdo6) extends FakeEnforcementExecutor {
            private MduRevocationService $svc;
            private $radaccts;
            private $sess;
            private \PDO $pdo;
            public int $verifyCalls = 0;
            public function __construct(MduRevocationService $svc, $r, $s, \PDO $pdo) { $this->svc = $svc; $this->radaccts = $r; $this->sess = $s; $this->pdo = $pdo; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                if ($this->verifyCalls === 1) {
                    // Seed pre-existing invalidated=1, revision=5 before triggering another invalidation
                    $this->pdo->exec("UPDATE mdu_revocation_targets SET evidence_invalidated = 1, evidence_revision = 5 WHERE revocation_operation_id = 'rev-tc06'");
                    $this->sess->acctstoptime = FrozenTime::now('UTC');
                    $this->radaccts->saveOrFail($this->sess);
                    $this->svc->invalidateCoverageForNas('ap-tc06', '10.30.0.10', 'tc06_repeat_inv');
                }
                return parent::verifyEnforcement($target);
            }
        };
        $tc6Res = (new MduRevocationService($tc6Exec, null, $ppskSvc))->processOperation('rev-tc06', 'w-tc06');
        $this->assertSame(2, $tc6Exec->verifyCalls);
        $this->assertSame('COMPLETED', $tc6Res['aggregateStatus']);
        $t6 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc06'])->firstOrFail();
        $this->assertSame(6, (int)$t6->evidence_revision);
        $this->assertSame(0, (int)$t6->evidence_invalidated);

        // TC-07: Reconciliation retry limit (default 3) -> stops at 3 retries, preserves invalidation, schedules WAITING, retry_count=0
        $tc7 = $seedRev('tc07');
        $tc7Inv = new MduRevocationService(null, null, $ppskSvc);
        $tc7Exec = new class($tc7Inv, $radaccts, $tc7['sess']) extends FakeEnforcementExecutor {
            private MduRevocationService $svc;
            private $radaccts;
            private $sess;
            public int $verifyCalls = 0;
            public function __construct(MduRevocationService $svc, $r, $s) { $this->svc = $svc; $this->radaccts = $r; $this->sess = $s; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                $this->sess->acctstoptime = FrozenTime::now('UTC');
                $this->radaccts->saveOrFail($this->sess);
                $this->svc->invalidateCoverageForNas('ap-tc07', '10.30.0.10', 'tc07_storm_' . $this->verifyCalls);
                return parent::verifyEnforcement($target);
            }
        };
        $tc7Res = (new MduRevocationService($tc7Exec, null, $ppskSvc))->processOperation('rev-tc07', 'w-tc07');
        $this->assertSame(4, $tc7Exec->verifyCalls); // 1 initial + 3 bounded reconciliation retries
        $this->assertSame('WAITING', $tc7Res['executionStatus']);
        $this->assertSame('PENDING', $tc7Res['aggregateStatus']);
        $op7 = $revTable->find()->where(['operation_id' => 'rev-tc07'])->firstOrFail();
        $this->assertSame(0, (int)$op7->retry_count, 'Revision mismatch alone must not consume enforcement failure retry budget.');
        $t7 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc07'])->firstOrFail();
        $this->assertSame(4, (int)$t7->evidence_revision);
        $this->assertSame(1, (int)$t7->evidence_invalidated);
        $this->assertNotSame('CONFIRMED', (string)$t7->status);

        // TC-08: Lease expires during reconciliation -> current worker stops, cannot renew, Worker 2 acquires & reconciles cleanly
        $tc8 = $seedRev('tc08');
        $tc8Inv = new MduRevocationService(null, null, $ppskSvc);
        $pdo8 = $newPdo();
        $tc8Exec = new class($tc8Inv, $radaccts, $tc8['sess'], $pdo8) extends FakeEnforcementExecutor {
            private MduRevocationService $svc;
            private $radaccts;
            private $sess;
            private \PDO $pdo;
            public int $verifyCalls = 0;
            public function __construct(MduRevocationService $svc, $r, $s, \PDO $pdo) { $this->svc = $svc; $this->radaccts = $r; $this->sess = $s; $this->pdo = $pdo; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                $this->sess->acctstoptime = FrozenTime::now('UTC');
                $this->radaccts->saveOrFail($this->sess);
                $this->svc->invalidateCoverageForNas('ap-tc08', '10.30.0.10', 'tc08_inv');
                $this->pdo->exec("UPDATE mdu_revocation_operations SET lease_expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 10 SECOND) WHERE operation_id = 'rev-tc08'");
                return parent::verifyEnforcement($target);
            }
        };
        $tc8Svc = new MduRevocationService($tc8Exec, null, $ppskSvc);
        $tc8Res = $tc8Svc->processOperation('rev-tc08', 'w-tc08-1');
        $this->assertSame('claim_lost', $tc8Res['status']);
        $this->assertSame(1, $tc8Exec->verifyCalls);
        $op8Stale = $revTable->find()->where(['operation_id' => 'rev-tc08'])->firstOrFail();
        $this->assertFalse($tc8Svc->renewWorkerLease('rev-tc08', 'w-tc08-1', (int)$op8Stale->claim_generation));
        // Worker 2 acquires & reconciles to completion
        $tc8W2 = (new MduRevocationService(new FakeEnforcementExecutor(), null, $ppskSvc))->processOperation('rev-tc08', 'w-tc08-2');
        $this->assertSame('COMPLETED', $tc8W2['aggregateStatus']);

        // TC-09: Worker takeover during reconciliation via real acquireClaim()
        $tc9 = $seedRev('tc09');
        $pdo9 = $newPdo();
        $workerBSvc = new MduRevocationService(new FakeEnforcementExecutor(), null, $ppskSvc);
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
                    $claimB = $this->workerBSvc->acquireClaim('rev-tc09', 'w-tc09-B');
                    $this->workerBGen = $claimB ? (int)$claimB->claim_generation : null;
                }
                return parent::verifyEnforcement($target);
            }
        };
        $tc9ResA = (new MduRevocationService($tc9Exec, null, $ppskSvc))->processOperation('rev-tc09', 'w-tc09-A');
        $this->assertNotNull($tc9Exec->workerBGen);
        $this->assertSame('claim_lost', $tc9ResA['status']);
        $t9 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc09'])->firstOrFail();
        $this->assertSame('PENDING', (string)$t9->status);
        $op9 = $revTable->find()->where(['operation_id' => 'rev-tc09'])->firstOrFail();
        $this->assertSame('w-tc09-B', (string)$op9->worker_id);
        $this->assertSame('REVOKING_SESSIONS', (string)$op9->phase);

        // TC-10: AP unreachable during fresh reconciliation -> WAITING_OFFLINE, latest revision preserved, op not completed
        $tc10 = $seedRev('tc10');
        $tc10Inv = new MduRevocationService(null, null, $ppskSvc);
        $tc10Exec = new class($tc10Inv) extends FakeEnforcementExecutor {
            private MduRevocationService $svc;
            public int $verifyCalls = 0;
            public function __construct(MduRevocationService $svc) { $this->svc = $svc; }
            public function verifyEnforcement(array $target): array
            {
                $this->verifyCalls++;
                if ($this->verifyCalls === 1) {
                    $this->reachable = false;
                    $this->svc->invalidateCoverageForNas('ap-tc10', '10.30.0.10', 'tc10_offline');
                    return ['confirmed' => true, 'sessionClosed' => true, 'isolationVerified' => false, 'evidenceInvalidated' => false, 'reason' => 'stale_ok'];
                }
                return ['confirmed' => false, 'sessionClosed' => false, 'isolationVerified' => false, 'evidenceInvalidated' => false, 'reason' => 'still_open'];
            }
        };
        $tc10Res = (new MduRevocationService($tc10Exec, null, $ppskSvc))->processOperation('rev-tc10', 'w-tc10');
        $this->assertSame('WAITING', $tc10Res['executionStatus']);
        $this->assertSame('PENDING', $tc10Res['aggregateStatus']);
        $t10 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc10'])->firstOrFail();
        $this->assertSame('WAITING_OFFLINE', (string)$t10->status);
        $this->assertSame(1, (int)$t10->evidence_revision);

        // TC-11: Invalidation during post-disconnect verification -> outdated confirmation rejected, fresh verify confirms
        $tc11 = $seedRev('tc11');
        $tc11Inv = new MduRevocationService(null, null, $ppskSvc);
        $tc11Exec = new class($tc11Inv, $radaccts, $tc11['sess']) extends FakeEnforcementExecutor {
            private MduRevocationService $svc;
            private $radaccts;
            private $sess;
            public int $verifyCalls = 0;
            public function __construct(MduRevocationService $svc, $r, $s) { $this->svc = $svc; $this->radaccts = $r; $this->sess = $s; }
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
                    $this->svc->invalidateCoverageForNas('ap-tc11', '10.30.0.10', 'tc11_post_ack_inv');
                }
                return parent::verifyEnforcement($target);
            }
        };
        $tc11Res = (new MduRevocationService($tc11Exec, null, $ppskSvc))->processOperation('rev-tc11', 'w-tc11');
        $this->assertSame(3, $tc11Exec->verifyCalls); // 1 pre-dispatch + 2 post-ACK (invalidated) + 3 fresh verify
        $this->assertCount(1, $tc11Exec->dispatchedUsernames);
        $this->assertSame('COMPLETED', $tc11Res['aggregateStatus']);
        $t11 = $targetsTable->find()->where(['revocation_operation_id' => 'rev-tc11'])->firstOrFail();
        $this->assertSame('CONFIRMED', (string)$t11->status);
        $this->assertSame(1, (int)$t11->evidence_revision);
        $this->assertSame(0, (int)$t11->evidence_invalidated);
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
}

class FakeEnforcementExecutor implements MduSessionEnforcementInterface
{
    public bool $reachable = true;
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
            'dispatched' => true,
            'ack' => $this->ackNext,
            'retryable' => !$this->ackNext,
            'error' => $this->ackNext ? null : 'disconnect_timeout',
        ];
    }

    public function verifyEnforcement(array $target): array
    {
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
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
