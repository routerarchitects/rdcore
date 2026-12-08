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
            $pdo = new \PDO(
                sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', getenv('DB_HOST') ?: '127.0.0.1', getenv('DB_NAME') ?: 'rd'),
                getenv('DB_USER') ?: 'rd',
                getenv('DB_PASS') ?: 'rd'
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

        // --- Part 4: Evidence invalidation races with worker confirmation -> invalidated evidence preserved ---
        $s4 = $seedRevOp('inv-race');
        $invSvc = new MduRevocationService(null, null, $ppskSvc);

        $invRaceExec = new class($invSvc, $radaccts, $s4['sess']) extends FakeEnforcementExecutor {
            private MduRevocationService $svc;
            private $radaccts;
            private $sess;
            public bool $triggered = false;

            public function __construct(MduRevocationService $svc, $radaccts, $sess)
            {
                $this->svc = $svc;
                $this->radaccts = $radaccts;
                $this->sess = $sess;
            }

            public function verifyEnforcement(array $target): array
            {
                if (!$this->triggered) {
                    $this->triggered = true;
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
        // Because evidence_invalidated flipped concurrently while verifyEnforcement ran, confirmation is rejected and op stays PENDING/WAITING!
        $this->assertSame('PENDING', $invOutcome['aggregateStatus']);
        $invTarget = $targetsTable->find()->where(['revocation_operation_id' => 'rev-inv-race'])->firstOrFail();
        $this->assertSame(1, (int)$invTarget->evidence_invalidated);
        $this->assertNotSame('CONFIRMED', (string)$invTarget->status);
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
