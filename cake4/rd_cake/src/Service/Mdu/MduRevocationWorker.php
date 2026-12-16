<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Core\Configure;
use Cake\Database\Connection;
use Cake\Datasource\ConnectionManager;
use Cake\I18n\FrozenTime;
use Cake\ORM\TableRegistry;
use Throwable;

/**
 * Worker claim fencing, lease renewal, and scheduled revocation/cleanup pass execution.
 *
 * Preserves canonical lock ordering (Occupancy Fence -> Revocation Operation -> Provisioning Operation -> Credential)
 * and authoritative database clock timestamps without introducing circular service dependencies.
 */
class MduRevocationWorker
{
    private MduDatabaseClock $clock;
    private MduOccupancyFenceManager $fenceManager;

    public function __construct(
        ?MduDatabaseClock $clock = null,
        ?MduOccupancyFenceManager $fenceManager = null
    ) {
        $this->clock = $clock ?? new MduDatabaseClock();
        $this->fenceManager = $fenceManager ?? new MduOccupancyFenceManager();
    }

    /**
     * Poll eligible unresolved mandatory revocations and independent best-effort cleanup passes.
     */
    public function processPendingOperations(
        string $workerId,
        int $limit,
        callable $processOperation,
        callable $processPendingCleanupOperation
    ): array {
        /** @var Connection $conn */
        $conn = ConnectionManager::get('default');
        $now = $this->clock->now($conn);
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');

        $candidates = $revTable->find()
            ->where([
                'OR' => [
                    ['execution_status' => 'PENDING'],
                    [
                        'execution_status IN' => ['RETRY_PENDING', 'WAITING'],
                        'OR' => [
                            ['next_retry_at IS' => null],
                            ['next_retry_at <=' => $now],
                        ],
                    ],
                    [
                        'execution_status' => 'RUNNING',
                        'lease_expires_at <' => $now,
                    ],
                ],
            ])
            ->order(['id' => 'ASC'])
            ->limit($limit)
            ->all();

        $results = [];
        foreach ($candidates as $candidate) {
            $opId = (string)$candidate->operation_id;
            try {
                $results[] = $processOperation($opId, $workerId);
            } catch (Throwable $e) {
                $results[] = [
                    'operationId' => $opId,
                    'claimed' => false,
                    'error' => substr(preg_replace('/\s+/', ' ', $e->getMessage()) ?? 'worker_error', 0, 255),
                ];
            }
        }

        $remainingBudget = max(0, $limit - count($results));
        if ($remainingBudget > 0) {
            $nowStr = $now->format('Y-m-d H:i:s.u');
            $cleanupOpIds = $conn->execute(
                "SELECT DISTINCT r.operation_id
                 FROM mdu_revocation_operations r
                 LEFT JOIN mdu_revocation_targets t ON t.revocation_operation_id = r.operation_id
                 WHERE r.phase = 'COMPLETED'
                   AND r.aggregate_status = 'COMPLETED'
                   AND (r.worker_id IS NULL OR r.lease_expires_at <= ?)
                   AND r.cleanup_status != 'FAILED'
                   AND (
                       (r.cleanup_status = 'RETRY_PENDING' AND (r.cleanup_next_retry_at IS NULL OR r.cleanup_next_retry_at <= ?))
                       OR (
                           r.cleanup_status IN ('PENDING', 'NOT_REQUIRED')
                           AND (
                               (r.cleanup_status = 'PENDING' AND (r.cleanup_next_retry_at IS NULL OR r.cleanup_next_retry_at <= ?))
                               OR (t.id IS NOT NULL AND t.status IN ('PENDING', 'WAITING_OFFLINE') AND (t.next_retry_at IS NULL OR t.next_retry_at <= ?))
                           )
                       )
                   )
                 ORDER BY r.id ASC
                 LIMIT " . (int)$remainingBudget,
                [$nowStr, $nowStr, $nowStr, $nowStr]
            )->fetchAll('assoc');

            foreach ($cleanupOpIds as $row) {
                $opId = (string)$row['operation_id'];
                try {
                    $results[] = $processPendingCleanupOperation($opId, $workerId);
                } catch (Throwable $e) {
                    $results[] = [
                        'operationId' => $opId,
                        'claimed' => false,
                        'error' => substr(preg_replace('/\s+/', ' ', $e->getMessage()) ?? 'cleanup_error', 0, 255),
                    ];
                }
            }
        }

        return $results;
    }

    /**
     * Execute an independent best-effort Wi-Fi cleanup pass for an already-completed
     * mandatory revocation without reopening its COMPLETED phase/aggregate_status.
     */
    public function processPendingCleanupOperation(
        string $operationId,
        string $workerId,
        MduRevocationTargetDiscovery $targetDiscovery,
        callable $reconcileSingleTarget
    ): array {
        /** @var Connection $conn */
        $conn = ConnectionManager::get('default');
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $leaseSeconds = max(5, (int)Configure::read('Mdu.revocation.leaseSeconds', 60));
        $now = $this->clock->now($conn);
        $leaseUntil = $now->addSeconds($leaseSeconds);

        $nowStr = $now->format('Y-m-d H:i:s.u');
        $affected = $conn->execute(
            "UPDATE mdu_revocation_operations
             SET worker_id = ?,
                 lease_expires_at = ?,
                 claim_generation = claim_generation + 1,
                 modified = ?
             WHERE operation_id = ?
               AND phase = 'COMPLETED'
               AND aggregate_status = 'COMPLETED'
               AND cleanup_status != 'FAILED'
               AND (
                   cleanup_status != 'RETRY_PENDING'
                   OR cleanup_next_retry_at IS NULL
                   OR cleanup_next_retry_at <= ?
               )
               AND (worker_id IS NULL OR lease_expires_at <= ?)",
            [
                $workerId,
                $leaseUntil->format('Y-m-d H:i:s.u'),
                $nowStr,
                $operationId,
                $nowStr,
                $nowStr,
            ]
        )->rowCount();

        if ($affected === 0) {
            return ['operationId' => $operationId, 'claimed' => false];
        }

        $claim = $revTable->find()->where(['operation_id' => $operationId, 'worker_id' => $workerId])->first();
        if (!$claim) {
            return ['operationId' => $operationId, 'claimed' => false];
        }
        $claimGen = (int)$claim->claim_generation;

        $maxRenewals = max(0, (int)Configure::read('Mdu.revocation.maxLeaseRenewals', 10));
        $minRemainingSeconds = max(1, (int)Configure::read('Mdu.revocation.minLeaseRemainingSeconds', min(10, intdiv($leaseSeconds, 2))));
        $maxPassSeconds = max(10, (int)Configure::read('Mdu.revocation.maxPassSeconds', $leaseSeconds * 4));
        $passStartedAt = time();
        $renewalsUsed = 0;

        try {
            $initRes = $this->executeWithValidClaim(
                $operationId,
                $workerId,
                $claimGen,
                function ($conn, $lockedOp, FrozenTime $now) use ($targetsTable, $targetDiscovery): array {
                    $targetDiscovery->discoverOpenSessionsForRevocationLocked($conn, $lockedOp);
                    $targetIds = $targetsTable->find()
                        ->select(['id'])
                        ->where([
                            'revocation_operation_id' => $lockedOp->operation_id,
                            'status IN' => [MduLifecycleStates::TARGET_PENDING, MduLifecycleStates::TARGET_WAITING_OFFLINE],
                            'OR' => [
                                ['next_retry_at IS' => null],
                                ['next_retry_at <=' => $now],
                            ],
                        ])
                        ->order(['id' => 'ASC'])
                        ->all()
                        ->extract('id')
                        ->toList();

                    return ['targetIds' => array_map('intval', $targetIds)];
                },
                'COMPLETED'
            );

            if (!$initRes['claimed']) {
                return ['operationId' => $operationId, 'claimed' => false];
            }

            foreach ($initRes['result']['targetIds'] as $targetId) {
                $outcome = $reconcileSingleTarget(
                    $operationId,
                    $workerId,
                    $claimGen,
                    $targetId,
                    $leaseSeconds,
                    $minRemainingSeconds,
                    $maxRenewals,
                    $maxPassSeconds,
                    $passStartedAt,
                    $renewalsUsed
                );
                if ($outcome['status'] === 'claim_lost') {
                    return ['operationId' => $operationId, 'claimed' => true, 'status' => 'claim_lost'];
                }
                if ($outcome['status'] === 'budget_exhausted') {
                    break;
                }
            }

            $this->executeWithValidClaim(
                $operationId,
                $workerId,
                $claimGen,
                function ($conn, $lockedOp) use ($revTable, $targetsTable): void {
                    $allTargets = $targetsTable->find()
                        ->where(['revocation_operation_id' => $lockedOp->operation_id])
                        ->epilog('FOR UPDATE')
                        ->all()
                        ->toList();
                    $confirmedTargets = 0;
                    $hasPendingTargets = false;
                    $minNextRetryAt = null;
                    foreach ($allTargets as $t) {
                        if ($t->status === 'CONFIRMED' && !(bool)$t->evidence_invalidated) {
                            $confirmedTargets++;
                        }
                        if (in_array((string)$t->status, [MduLifecycleStates::TARGET_PENDING, MduLifecycleStates::TARGET_WAITING_OFFLINE], true)) {
                            $hasPendingTargets = true;
                            if ($t->next_retry_at instanceof FrozenTime) {
                                if ($minNextRetryAt === null || $t->next_retry_at < $minNextRetryAt) {
                                    $minNextRetryAt = $t->next_retry_at;
                                }
                            }
                        }
                    }
                    $lockedOp->sessions_discovered_count = count($allTargets);
                    $lockedOp->sessions_confirmed_count = $confirmedTargets;
                    $lockedOp->cleanup_status = $hasPendingTargets ? 'PENDING' : 'COMPLETED';
                    $lockedOp->cleanup_next_retry_at = $hasPendingTargets ? $minNextRetryAt : null;
                    if (!$hasPendingTargets) {
                        $lockedOp->cleanup_last_error = null;
                    }
                    $lockedOp->worker_id = null;
                    $lockedOp->lease_expires_at = null;
                    $revTable->saveOrFail($lockedOp);
                },
                'COMPLETED'
            );
        } catch (Throwable $e) {
            $sanitized = substr(preg_replace('/\s+/', ' ', $e->getMessage()) ?? 'cleanup_failure', 0, 500);
            try {
                $this->executeWithValidClaim(
                    $operationId,
                    $workerId,
                    $claimGen,
                    function ($conn, $lockedOp, FrozenTime $now) use ($revTable, $sanitized): void {
                        $nextCount = (int)$lockedOp->cleanup_retry_count + 1;
                        $maxRetries = max(1, (int)$lockedOp->max_retries);
                        $schedule = (array)Configure::read('Mdu.revocation.retryBackoffSeconds', [5, 15, 30, 60, 120]);
                        $idx = min(max(0, $nextCount - 1), max(0, count($schedule) - 1));
                        $backoff = (int)($schedule[$idx] ?? 60);

                        $lockedOp->cleanup_retry_count = $nextCount;
                        $lockedOp->cleanup_last_error = $sanitized;
                        if ($nextCount >= $maxRetries) {
                            $lockedOp->cleanup_status = 'FAILED';
                            $lockedOp->cleanup_next_retry_at = null;
                        } else {
                            $lockedOp->cleanup_status = 'RETRY_PENDING';
                            $lockedOp->cleanup_next_retry_at = $now->addSeconds($backoff);
                        }
                        $lockedOp->worker_id = null;
                        $lockedOp->lease_expires_at = null;
                        $revTable->saveOrFail($lockedOp);
                    },
                    'COMPLETED'
                );
            } catch (Throwable $inner) {
                // Best-effort cleanup error persistence failed; leave claim to expire naturally.
            }

            return [
                'operationId' => $operationId,
                'claimed' => true,
                'cleanupError' => $sanitized,
            ];
        }

        $final = $revTable->find()->where(['operation_id' => $operationId])->first();

        return [
            'operationId' => $operationId,
            'claimed' => true,
            'phase' => $final ? $final->phase : null,
            'executionStatus' => $final ? $final->execution_status : null,
            'aggregateStatus' => $final ? $final->aggregate_status : null,
            'cleanupStatus' => $final ? $final->cleanup_status : null,
        ];
    }

    /**
     * Execute a fenced transactional step only while holding a valid, non-expired worker claim.
     *
     * @param string|array<int,string>|null $allowedPhases
     * @return array{claimed:bool,result?:mixed}
     */
    public function executeWithValidClaim(
        string $operationId,
        string $workerId,
        int $claimGen,
        callable $callback,
        $allowedPhases = null
    ): array {
        /** @var Connection $conn */
        $conn = ConnectionManager::get('default');
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');

        $revLookup = $revTable->find()
            ->select(['occupancy_id'])
            ->where(['operation_id' => $operationId])
            ->first();
        if (!$revLookup) {
            return ['claimed' => false];
        }

        $conn->begin();
        try {
            // Canonical lock order: Occupancy Fence -> Revocation Operation -> Provisioning Operation -> Credential.
            $this->fenceManager->ensureAndLock($conn, (string)$revLookup->occupancy_id);
            $conn->execute(
                'SELECT occupancy_id FROM mdu_occupancy_fences WHERE occupancy_id = ? FOR UPDATE',
                [(string)$revLookup->occupancy_id]
            )->fetch('assoc');

            $lockedOp = $revTable->find()
                ->where(['operation_id' => $operationId])
                ->epilog('FOR UPDATE')
                ->first();
            $now = $this->clock->now($conn);

            if (!$this->isClaimValid($lockedOp, $workerId, $claimGen, $now)) {
                $conn->rollback();

                return ['claimed' => false];
            }

            if ($allowedPhases !== null) {
                $phases = is_array($allowedPhases) ? $allowedPhases : [$allowedPhases];
                if (!in_array((string)$lockedOp->phase, $phases, true)) {
                    $conn->rollback();

                    return ['claimed' => false];
                }
            }

            $result = $callback($conn, $lockedOp, $now);
            $conn->commit();

            return ['claimed' => true, 'result' => $result];
        } catch (Throwable $e) {
            if ($conn->inTransaction()) {
                $conn->rollback();
            }
            throw $e;
        }
    }

    /**
     * Renew the worker lease on the already-locked operation when remaining duration
     * falls below the configured threshold, respecting per-pass renewal and duration limits.
     */
    public function renewLeaseIfRequiredLocked(
        $revTable,
        $lockedOp,
        FrozenTime $now,
        int $leaseSeconds,
        int $minRemainingSeconds,
        int &$renewalsUsed,
        int $maxRenewals,
        int $passStartedAt,
        int $maxPassSeconds
    ): bool {
        $remaining = $lockedOp->lease_expires_at->getTimestamp() - $now->getTimestamp();
        if ($remaining >= $minRemainingSeconds) {
            return true;
        }
        if ($renewalsUsed >= $maxRenewals || (time() - $passStartedAt) >= $maxPassSeconds) {
            return false;
        }
        $lockedOp->lease_expires_at = $now->addSeconds($leaseSeconds);
        $revTable->saveOrFail($lockedOp);
        $renewalsUsed++;

        return true;
    }

    /**
     * Acquire exclusive fenced claim on an operation; releases nothing unless claim succeeds.
     */
    public function acquireClaim(string $operationId, string $workerId)
    {
        /** @var Connection $conn */
        $conn = ConnectionManager::get('default');
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $leaseSeconds = max(5, (int)Configure::read('Mdu.revocation.leaseSeconds', 60));

        $now = $this->clock->now($conn);
        $leaseUntil = $now->addSeconds($leaseSeconds);

        $affected = $conn->execute(
            "UPDATE mdu_revocation_operations
             SET execution_status = 'RUNNING',
                 worker_id = ?,
                 lease_expires_at = ?,
                 claim_generation = claim_generation + 1,
                 modified = ?
             WHERE operation_id = ?
               AND phase != 'COMPLETED'
               AND (
                   execution_status = 'PENDING'
                   OR (execution_status IN ('RETRY_PENDING', 'WAITING') AND (next_retry_at IS NULL OR next_retry_at <= ?))
                   OR (execution_status = 'RUNNING' AND lease_expires_at <= ?)
               )",
            [
                $workerId,
                $leaseUntil->format('Y-m-d H:i:s.u'),
                $now->format('Y-m-d H:i:s.u'),
                $operationId,
                $now->format('Y-m-d H:i:s.u'),
                $now->format('Y-m-d H:i:s.u'),
            ]
        )->rowCount();

        if ($affected === 0) {
            return null;
        }

        return $revTable->find()
            ->where(['operation_id' => $operationId, 'worker_id' => $workerId])
            ->first();
    }

    public function isClaimValid($revOp, string $workerId, int $claimGen, FrozenTime $now): bool
    {
        if (!$revOp) {
            return false;
        }
        $validMandatoryRunning = $revOp->execution_status === MduLifecycleStates::REVOCATION_EXEC_RUNNING;
        $validPostCompletionCleanup = $revOp->phase === MduLifecycleStates::REVOCATION_PHASE_COMPLETED
            && $revOp->execution_status === MduLifecycleStates::REVOCATION_EXEC_SUCCEEDED;
        if (!$validMandatoryRunning && !$validPostCompletionCleanup) {
            return false;
        }
        if ($revOp->worker_id !== $workerId || (int)$revOp->claim_generation !== $claimGen) {
            return false;
        }
        if (!($revOp->lease_expires_at instanceof FrozenTime) || $revOp->lease_expires_at <= $now) {
            return false;
        }

        return true;
    }
}
