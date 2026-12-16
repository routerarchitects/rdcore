<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Core\Configure;
use Cake\Database\Connection;
use Cake\Datasource\ConnectionManager;
use Cake\I18n\FrozenTime;
use Cake\ORM\TableRegistry;
use DateTimeZone;
use Throwable;

/**
 * Sole RADIUSDesk owner of asynchronous Wi-Fi revocation (MDU-RAD-06, MDU-RAD-09):
 * - Durable occupancy fence installation & corrective credential scoping (Finding 27)
 * - Independent phase & executionStatus FSM with exclusive fenced worker claims (Finding 24)
 * - Session discovery, endpoint mapping, targeted disconnect, and actual confirmation (Findings 25, 26)
 */
class MduRevocationService
{
    private MduSecretCipher $cipher;
    private MduSessionEnforcementInterface $executor;
    private MduDatabaseClock $clock;
    private MduOccupancyFenceManager $fenceManager;
    private MduCredentialLifecycle $credentialLifecycle;
    private MduLifecycleStatusFormatter $statusFormatter;
    private MduLifecycleTransitions $transitions;

    public function __construct(
        ?MduSessionEnforcementInterface $executor = null,
        ?MduSecretCipher $cipher = null,
        ?MduDatabaseClock $clock = null,
        ?MduOccupancyFenceManager $fenceManager = null,
        ?MduCredentialLifecycle $credentialLifecycle = null,
        ?MduLifecycleStatusFormatter $statusFormatter = null,
        ?MduLifecycleTransitions $transitions = null
    ) {
        $this->cipher = $cipher ?? new MduSecretCipher();
        $this->executor = $executor ?? new RadiusDisconnectExecutor();
        $this->clock = $clock ?? new MduDatabaseClock();
        $this->fenceManager = $fenceManager ?? new MduOccupancyFenceManager();
        $this->credentialLifecycle = $credentialLifecycle ?? new MduCredentialLifecycle();
        $this->statusFormatter = $statusFormatter ?? new MduLifecycleStatusFormatter();
        $this->transitions = $transitions ?? new MduLifecycleTransitions();
    }

    /**
     * Initiate an idempotent asynchronous Wi-Fi revocation operation.
     *
     * @return array{status:int,body:array}
     */
    public function initiateRevocation(array $payload, ?array $clientContext = null, bool $deferFenceInstall = false): array
    {
        $parsed = $this->parseRevokePayload($payload);
        if (!$parsed['valid']) {
            return $this->errorResult(400, $parsed['errorCode'], $parsed['message']);
        }
        $input = $parsed['data'];

        /** @var Connection $conn */
        $conn = ConnectionManager::get('default');
        $locator = TableRegistry::getTableLocator();
        $revTable = $locator->get('MduRevocationOperations');
        $fencesTable = $locator->get('MduOccupancyFences');

        // Enforce historical tenant scope using persisted occupancy fence ownership.
        $existingFence = $fencesTable->find()->where(['occupancy_id' => $input['occupancyId']])->first();
        $scopeErr = $this->authorizeHistoricalFence($clientContext, $existingFence);
        if ($scopeErr !== null) {
            return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
        }

        $intentHash = $this->cipher->canonicalHash([
            'occupancyId' => $input['occupancyId'],
            'accessGeneration' => $input['accessGeneration'],
            'scope' => $input['scope'],
            'targetCredentialRef' => $input['targetCredentialRef'],
            'targetOperationId' => $input['targetOperationId'],
        ]);

        $conn->begin();
        try {
            $existing = $revTable->find()
                ->where(['operation_id' => $input['operationId']])
                ->contain(['MduRevocationTargets'])
                ->epilog('FOR UPDATE')
                ->first();

            if ($existing) {
                $fence = $fencesTable->find()->where(['occupancy_id' => $existing->occupancy_id])->first();
                $scopeErr = $this->authorizeHistoricalFence($clientContext, $fence);
                if ($scopeErr !== null) {
                    $conn->rollback();

                    return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                }
                if (!hash_equals((string)$existing->request_intent_hash, $intentHash)) {
                    $conn->rollback();

                    return $this->errorResult(
                        409,
                        'OPERATION_INTENT_MISMATCH',
                        'operationId was already used with a different revocation scope or target.'
                    );
                }
                $conn->commit();

                return [
                    'status' => $existing->aggregate_status === 'COMPLETED' ? 200 : 202,
                    'body' => $this->statusFormatter->formatRevocationStatusResponse($existing, $fence, false),
                ];
            }

            // Reject stale-generation terminal revocation against a newer nonterminal occupancy authorization.
            if ($input['scope'] === 'TERMINAL_OCCUPANCY') {
                $this->fenceManager->ensureAndLock($conn, $input['occupancyId']);
                $lockedFence = $fencesTable->find()
                    ->where(['occupancy_id' => $input['occupancyId']])
                    ->epilog('FOR UPDATE')
                    ->first();

                // Re-check operationId after acquiring fence lock in case a concurrent duplicate committed.
                $existingAfterLock = $revTable->find()
                    ->where(['operation_id' => $input['operationId']])
                    ->contain(['MduRevocationTargets'])
                    ->epilog('FOR UPDATE')
                    ->first();
                if ($existingAfterLock) {
                    $afterLockFence = ((string)$existingAfterLock->occupancy_id === (string)$lockedFence->occupancy_id)
                        ? $lockedFence
                        : $fencesTable->find()->where(['occupancy_id' => $existingAfterLock->occupancy_id])->first();
                    $scopeErr = $this->authorizeHistoricalFence($clientContext, $afterLockFence);
                    if ($scopeErr !== null) {
                        $conn->rollback();

                        return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                    }
                    if (!hash_equals((string)$existingAfterLock->request_intent_hash, $intentHash)) {
                        $conn->rollback();

                        return $this->errorResult(
                            409,
                            'OPERATION_INTENT_MISMATCH',
                            'operationId was already used with a different revocation scope or target.'
                        );
                    }
                    $conn->commit();

                    return [
                        'status' => $existingAfterLock->aggregate_status === 'COMPLETED' ? 200 : 202,
                        'body' => $this->statusFormatter->formatRevocationStatusResponse($existingAfterLock, $afterLockFence, false),
                    ];
                }

                $scopeErr = $this->authorizeHistoricalFence($clientContext, $lockedFence);
                if ($scopeErr !== null) {
                    $conn->rollback();

                    return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                }

                if ($lockedFence->authorization_state === 'AUTHORIZED'
                    && $input['accessGeneration'] < (int)$lockedFence->access_generation
                ) {
                    $conn->rollback();

                    return $this->errorResult(
                        409,
                        'STALE_GENERATION',
                        'Revocation accessGeneration is older than the current authorized occupancy generation.'
                    );
                }
            } else {
                $this->fenceManager->ensureAndLock($conn, $input['occupancyId']);
                $lockedFence = $fencesTable->find()
                    ->where(['occupancy_id' => $input['occupancyId']])
                    ->epilog('FOR UPDATE')
                    ->first();

                $existingAfterLock = $revTable->find()
                    ->where(['operation_id' => $input['operationId']])
                    ->contain(['MduRevocationTargets'])
                    ->epilog('FOR UPDATE')
                    ->first();
                if ($existingAfterLock) {
                    $afterLockFence = ((string)$existingAfterLock->occupancy_id === (string)$lockedFence->occupancy_id)
                        ? $lockedFence
                        : $fencesTable->find()->where(['occupancy_id' => $existingAfterLock->occupancy_id])->first();
                    $scopeErr = $this->authorizeHistoricalFence($clientContext, $afterLockFence);
                    if ($scopeErr !== null) {
                        $conn->rollback();

                        return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                    }
                    if (!hash_equals((string)$existingAfterLock->request_intent_hash, $intentHash)) {
                        $conn->rollback();

                        return $this->errorResult(
                            409,
                            'OPERATION_INTENT_MISMATCH',
                            'operationId was already used with a different revocation scope or target.'
                        );
                    }
                    $conn->commit();

                    return [
                        'status' => $existingAfterLock->aggregate_status === 'COMPLETED' ? 200 : 202,
                        'body' => $this->statusFormatter->formatRevocationStatusResponse($existingAfterLock, $afterLockFence, false),
                    ];
                }

                $scopeErr = $this->authorizeHistoricalFence($clientContext, $lockedFence);
                if ($scopeErr !== null) {
                    $conn->rollback();

                    return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                }

                $targetOwnershipErr = $this->validateCorrectiveTargetOwnership(
                    $locator,
                    $input['occupancyId'],
                    $input['targetOperationId'],
                    $input['targetCredentialRef'],
                    $lockedFence,
                    $clientContext
                );
                if ($targetOwnershipErr !== null) {
                    $conn->rollback();

                    return $targetOwnershipErr;
                }
            }

            $maxRetries = (int)Configure::read('Mdu.revocation.maxRetries', 5);
            $revOp = $revTable->newEntity([
                'operation_id' => $input['operationId'],
                'occupancy_id' => $input['occupancyId'],
                'access_generation' => $input['accessGeneration'],
                'revocation_scope' => $input['scope'],
                'target_credential_ref' => $input['targetCredentialRef'],
                'target_operation_id' => $input['targetOperationId'],
                'request_intent_hash' => $intentHash,
                'phase' => 'PENDING',
                'execution_status' => 'PENDING',
                'aggregate_status' => 'PENDING',
                'fence_confirmed' => 0,
                'credential_disabled' => 0,
                'credential_absent' => 0,
                'sessions_discovered_count' => 0,
                'sessions_confirmed_count' => 0,
                'evidence_valid' => 1,
                'retry_count' => 0,
                'max_retries' => $maxRetries,
                'claim_generation' => 0,
                'diagnostics_json' => json_encode(['reason' => $input['reason']]),
            ]);
            $revTable->saveOrFail($revOp);
            $conn->commit();
        } catch (Throwable $e) {
            if ($conn->inTransaction()) {
                $conn->rollback();
            }
            if (str_contains($e->getMessage(), '23000') && str_contains($e->getMessage(), 'uk_mdu_rev_op_id')) {
                $raced = $revTable->find()
                    ->where(['operation_id' => $input['operationId']])
                    ->contain(['MduRevocationTargets'])
                    ->first();
                if ($raced) {
                    $fence = $fencesTable->find()->where(['occupancy_id' => $raced->occupancy_id])->first();
                    $scopeErr = $this->authorizeHistoricalFence($clientContext, $fence);
                    if ($scopeErr !== null) {
                        return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                    }
                    if (!hash_equals((string)$raced->request_intent_hash, $intentHash)) {
                        return $this->errorResult(
                            409,
                            'OPERATION_INTENT_MISMATCH',
                            'operationId was already used with a different revocation scope or target.'
                        );
                    }

                    return [
                        'status' => $raced->aggregate_status === 'COMPLETED' ? 200 : 202,
                        'body' => $this->statusFormatter->formatRevocationStatusResponse($raced, $fence, false),
                    ];
                }
            }
            throw $e;
        }

        if (!$deferFenceInstall) {
            $workerId = 'api-fence-' . bin2hex(random_bytes(4));
            $this->runFenceInstallationStep($input['operationId'], $workerId);
        }

        $reloaded = $revTable->find()
            ->where(['operation_id' => $input['operationId']])
            ->contain(['MduRevocationTargets'])
            ->first();
        $fence = $fencesTable->find()->where(['occupancy_id' => $input['occupancyId']])->first();

        return [
            'status' => 202,
            'body' => $this->statusFormatter->formatRevocationStatusResponse($reloaded, $fence, false),
        ];
    }

    private function authorizeHistoricalFence(?array $clientContext, $fence): ?array
    {
        if ($clientContext === null) {
            return null;
        }

        return (new MduServiceAuth())->checkHistoricalTenantScope(
            $clientContext,
            ($fence && $fence->realm_id !== null) ? (int)$fence->realm_id : null,
            ($fence && $fence->cloud_id !== null) ? (int)$fence->cloud_id : null
        );
    }

    /**
     * Authorized manual retry of an unresolved/failed revocation operation.
     * Preserves original identity, scope, phase, confirmations, and error history; never clears fences.
     *
     * @return array{status:int,body:array}
     */
    public function retryRevocation(string $operationId, ?array $clientContext = null): array
    {
        $operationId = trim($operationId);
        if ($operationId === '') {
            return $this->errorResult(400, 'INVALID_REQUEST', 'operationId is required.');
        }

        /** @var Connection $conn */
        $conn = ConnectionManager::get('default');
        $locator = TableRegistry::getTableLocator();
        $revTable = $locator->get('MduRevocationOperations');
        $fencesTable = $locator->get('MduOccupancyFences');

        $conn->begin();
        try {
            $revOp = $revTable->find()
                ->where(['operation_id' => $operationId])
                ->epilog('FOR UPDATE')
                ->first();

            if (!$revOp) {
                $conn->rollback();

                return $this->errorResult(404, 'REVOCATION_NOT_FOUND', 'Revocation operation not found.');
            }

            $fence = $fencesTable->find()->where(['occupancy_id' => $revOp->occupancy_id])->first();
            $scopeErr = $this->authorizeHistoricalFence($clientContext, $fence);
            if ($scopeErr !== null) {
                $conn->rollback();

                return $this->errorResult(
                    $scopeErr['status'],
                    $scopeErr['errorCode'],
                    $scopeErr['message']
                );
            }

            if ($revOp->phase === 'COMPLETED' && $revOp->execution_status === 'SUCCEEDED' && (bool)$revOp->evidence_valid) {
                $conn->commit();

                return [
                    'status' => 200,
                    'body' => $this->statusFormatter->formatRevocationStatusResponse($revOp, $fence, false),
                ];
            }

            if ($revOp->execution_status === 'RUNNING') {
                $now = $this->clock->now($conn);
                if ($revOp->lease_expires_at instanceof FrozenTime && $revOp->lease_expires_at > $now) {
                    $conn->rollback();

                    return $this->errorResult(
                        409,
                        'REVOCATION_CURRENTLY_RUNNING',
                        'Revocation operation currently has an active worker lease.'
                    );
                }
            }

            // Re-schedule unresolved work while preserving phase, confirmations, fences, and history.
            $revOp->execution_status = 'PENDING';
            $revOp->aggregate_status = 'PENDING';
            $revOp->next_retry_at = null;
            $revOp->worker_id = null;
            $revOp->lease_expires_at = null;
            if ((int)$revOp->retry_count >= (int)$revOp->max_retries) {
                $revOp->max_retries = (int)$revOp->retry_count + 3;
            }
            $revTable->saveOrFail($revOp);
            $conn->commit();

            $reloaded = $revTable->find()
                ->where(['operation_id' => $operationId])
                ->contain(['MduRevocationTargets'])
                ->first();

            return [
                'status' => 202,
                'body' => $this->statusFormatter->formatRevocationStatusResponse($reloaded, $fence, false),
            ];
        } catch (Throwable $e) {
            if ($conn->inTransaction()) {
                $conn->rollback();
            }
            throw $e;
        }
    }

    /**
     * Sweep eligible pending/due/expired-lease revocation operations.
     *
     * @return array<int, array>
     */
    public function processPendingOperations(string $workerId, int $limit = 20): array
    {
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
            $results[] = $this->processOperation((string)$candidate->operation_id, $workerId);
        }

        $remainingBudget = max(0, $limit - count($results));
        if ($remainingBudget > 0) {
            $cleanupOpIds = $conn->execute(
                "SELECT DISTINCT r.operation_id
                 FROM mdu_revocation_operations r
                 INNER JOIN mdu_revocation_targets t ON t.revocation_operation_id = r.operation_id
                 WHERE r.phase = 'COMPLETED'
                   AND r.aggregate_status = 'COMPLETED'
                   AND (r.worker_id IS NULL OR r.lease_expires_at <= ?)
                   AND t.status IN ('PENDING', 'WAITING_OFFLINE')
                   AND (t.next_retry_at IS NULL OR t.next_retry_at <= ?)
                 ORDER BY r.id ASC
                 LIMIT " . (int)$remainingBudget,
                [$now->format('Y-m-d H:i:s.u'), $now->format('Y-m-d H:i:s.u')]
            )->fetchAll('assoc');

            foreach ($cleanupOpIds as $row) {
                $results[] = $this->processPendingCleanupOperation((string)$row['operation_id'], $workerId);
            }
        }

        return $results;
    }

    /**
     * Execute an independent best-effort Wi-Fi cleanup pass for an already-completed
     * mandatory revocation without reopening its COMPLETED phase/aggregate_status.
     */
    public function processPendingCleanupOperation(string $operationId, string $workerId): array
    {
        /** @var Connection $conn */
        $conn = ConnectionManager::get('default');
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $targetsTable = TableRegistry::getTableLocator()->get('MduRevocationTargets');
        $leaseSeconds = max(5, (int)Configure::read('Mdu.revocation.leaseSeconds', 60));
        $now = $this->clock->now($conn);
        $leaseUntil = $now->addSeconds($leaseSeconds);

        $affected = $conn->execute(
            "UPDATE mdu_revocation_operations
             SET worker_id = ?,
                 lease_expires_at = ?,
                 claim_generation = claim_generation + 1,
                 modified = ?
             WHERE operation_id = ?
               AND phase = 'COMPLETED'
               AND aggregate_status = 'COMPLETED'
               AND (worker_id IS NULL OR lease_expires_at <= ?)",
            [
                $workerId,
                $leaseUntil->format('Y-m-d H:i:s.u'),
                $now->format('Y-m-d H:i:s.u'),
                $operationId,
                $now->format('Y-m-d H:i:s.u'),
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

        $initRes = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            function ($conn, $lockedOp, FrozenTime $now) use ($targetsTable): array {
                $this->discoverOpenSessionsForRevocationLocked($conn, $lockedOp);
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
            $outcome = $this->reconcileSingleTarget(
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
                foreach ($allTargets as $t) {
                    if ($t->status === 'CONFIRMED' && !(bool)$t->evidence_invalidated) {
                        $confirmedTargets++;
                    }
                }
                $lockedOp->sessions_discovered_count = count($allTargets);
                $lockedOp->sessions_confirmed_count = $confirmedTargets;
                $lockedOp->worker_id = null;
                $lockedOp->lease_expires_at = null;
                $revTable->saveOrFail($lockedOp);
            },
            'COMPLETED'
        );

        $final = $revTable->find()->where(['operation_id' => $operationId])->first();

        return [
            'operationId' => $operationId,
            'claimed' => true,
            'phase' => $final ? $final->phase : null,
            'executionStatus' => $final ? $final->execution_status : null,
            'aggregateStatus' => $final ? $final->aggregate_status : null,
        ];
    }

    /**
     * Execute one full fenced worker pass for a single revocation operation.
     */
    public function processOperation(string $operationId, string $workerId): array
    {
        $claim = $this->acquireClaim($operationId, $workerId);
        if ($claim === null) {
            return ['operationId' => $operationId, 'claimed' => false];
        }

        $claimGen = (int)$claim->claim_generation;
        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');

        if ($claim->phase === 'PENDING' || $claim->phase === 'REVOKING_CREDENTIAL') {
            $fenceInstalled = $this->installFenceWithClaim($operationId, $workerId, $claimGen);
            if (!$fenceInstalled) {
                return ['operationId' => $operationId, 'claimed' => true, 'status' => 'fence_aborted_or_failed'];
            }
        }

        // Reload to check current phase/claim.
        $current = $revTable->find()->where(['operation_id' => $operationId])->first();
        if (!$current || $current->worker_id !== $workerId || (int)$current->claim_generation !== $claimGen) {
            return ['operationId' => $operationId, 'claimed' => true, 'status' => 'claim_lost'];
        }

        $claimLostMidPhase = false;
        if ($current->phase === 'REVOKING_SESSIONS') {
            $claimLostMidPhase = !$this->executeSessionRevocationPhase($current, $workerId, $claimGen);
        }

        $final = $revTable->find()->where(['operation_id' => $operationId])->first();
        if ($claimLostMidPhase) {
            return [
                'operationId' => $operationId,
                'claimed' => true,
                'status' => 'claim_lost',
                'phase' => $final ? $final->phase : null,
                'executionStatus' => $final ? $final->execution_status : null,
                'aggregateStatus' => $final ? $final->aggregate_status : null,
            ];
        }

        return [
            'operationId' => $operationId,
            'claimed' => true,
            'phase' => $final ? $final->phase : null,
            'executionStatus' => $final ? $final->execution_status : null,
            'aggregateStatus' => $final ? $final->aggregate_status : null,
        ];
    }

    /**
     * Atomically lock the parent revocation operation, validate active worker
     * ownership, claim generation, non-expired lease (strictly > authoritative UTC
     * time), and optional phase constraints, then execute the DB mutation callback.
     *
     * @param string|string[]|null $allowedPhases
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
    private function renewLeaseIfRequiredLocked(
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

    private function runFenceInstallationStep(string $operationId, string $workerId): void
    {
        $claim = $this->acquireClaim($operationId, $workerId);
        if ($claim === null) {
            return;
        }
        $claimGen = (int)$claim->claim_generation;
        if ($this->installFenceWithClaim($operationId, $workerId, $claimGen)) {
            // Release back to PENDING in REVOKING_SESSIONS for async session enforcement worker.
            /** @var Connection $conn */
            $conn = ConnectionManager::get('default');
            $now = $this->clock->now($conn);
            $conn->execute(
                "UPDATE mdu_revocation_operations
                 SET execution_status = 'PENDING',
                     worker_id = NULL,
                     lease_expires_at = NULL,
                     modified = ?
                 WHERE operation_id = ?
                   AND worker_id = ?
                   AND claim_generation = ?
                   AND phase = 'REVOKING_SESSIONS'",
                [$now->format('Y-m-d H:i:s.u'), $operationId, $workerId, $claimGen]
            );
        }
    }

    private function installFenceWithClaim(string $operationId, string $workerId, int $claimGen): bool
    {
        /** @var Connection $conn */
        $conn = ConnectionManager::get('default');
        $locator = TableRegistry::getTableLocator();
        $revTable = $locator->get('MduRevocationOperations');
        $fencesTable = $locator->get('MduOccupancyFences');
        $credsTable = $locator->get('MduCredentials');
        $opsTable = $locator->get('MduPpskOperations');

        $revLookup = $revTable->find()
            ->select(['occupancy_id'])
            ->where(['operation_id' => $operationId])
            ->first();
        if (!$revLookup) {
            return false;
        }

        $conn->begin();
        try {
            // Canonical lock order: Occupancy Fence -> Revocation Operation -> Target Op / Credential.
            $this->fenceManager->ensureAndLock($conn, (string)$revLookup->occupancy_id);
            $fence = $fencesTable->find()
                ->where(['occupancy_id' => $revLookup->occupancy_id])
                ->epilog('FOR UPDATE')
                ->first();

            $revOp = $revTable->find()
                ->where(['operation_id' => $operationId])
                ->epilog('FOR UPDATE')
                ->first();

            $now = $this->clock->now($conn);
            if (!$this->isClaimValid($revOp, $workerId, $claimGen, $now)) {
                $conn->rollback();

                return false;
            }

            if ($revOp->phase === 'REVOKING_SESSIONS' || $revOp->phase === 'COMPLETED') {
                $conn->commit();

                return true;
            }

            $revOp->phase = 'REVOKING_CREDENTIAL';
            $revTable->saveOrFail($revOp);

            $credDisabled = false;
            $credAbsent = false;

            $appendError = function ($op, string $err, FrozenTime $ts): void {
                $this->appendError($op, $err, $ts);
            };

            if ($revOp->revocation_scope === MduLifecycleStates::REVOCATION_SCOPE_TERMINAL) {
                if ($fence->authorization_state === MduLifecycleStates::OCCUPANCY_AUTHORIZED
                    && (int)$revOp->access_generation < (int)$fence->access_generation
                ) {
                    $this->transitions->transitionRevocationToFailed(
                        $revTable,
                        $revOp,
                        'STALE_GENERATION: revocation generation is older than authorized fence.',
                        $now,
                        $appendError
                    );
                    $conn->commit();

                    return false;
                }

                $this->transitions->revokeOccupancy($fence, (int)$revOp->access_generation, $revOp->operation_id, $now);
                $fencesTable->saveOrFail($fence);

                $creds = $credsTable->find()
                    ->where(['occupancy_id' => $revOp->occupancy_id, 'status !=' => 'REVOKED'])
                    ->all();
                foreach ($creds as $cred) {
                    $this->credentialLifecycle->disableCredential($locator, $cred, $revOp->operation_id, $now, 'terminated');
                    $credDisabled = true;
                }
                if (!$credDisabled) {
                    $existingAny = $credsTable->find()->where(['occupancy_id' => $revOp->occupancy_id])->count();
                    $credAbsent = $existingAny === 0;
                    $credDisabled = $existingAny > 0;
                }
            } else {
                // CORRECTIVE_CREDENTIAL: fence/revoke only invalid credential/operation while occupancy remains non-terminal.
                $targetOp = null;
                if (!empty($revOp->target_operation_id)) {
                    $targetOp = $opsTable->find()
                        ->where(['operation_id' => $revOp->target_operation_id])
                        ->epilog('FOR UPDATE')
                        ->first();
                    if ($targetOp !== null) {
                        if ((string)$targetOp->occupancy_id !== (string)$revOp->occupancy_id) {
                            $this->transitions->transitionRevocationToFailed(
                                $revTable,
                                $revOp,
                                'CROSS_OCCUPANCY_TARGET: target operation belongs to a different occupancy.',
                                $now,
                                $appendError
                            );
                            $conn->commit();

                            return false;
                        }
                        if ($fence->realm_id !== null && (int)$targetOp->realm_id !== (int)$fence->realm_id) {
                            $this->transitions->transitionRevocationToFailed(
                                $revTable,
                                $revOp,
                                'CROSS_TENANT_TARGET: target operation realm does not match occupancy fence.',
                                $now,
                                $appendError
                            );
                            $conn->commit();

                            return false;
                        }
                        if ($fence->cloud_id !== null
                            && $targetOp->cloud_id !== null
                            && (int)$targetOp->cloud_id !== (int)$fence->cloud_id
                        ) {
                            $this->transitions->transitionRevocationToFailed(
                                $revTable,
                                $revOp,
                                'CROSS_TENANT_TARGET: target operation cloud does not match occupancy fence.',
                                $now,
                                $appendError
                            );
                            $conn->commit();

                            return false;
                        }
                    }
                }

                $targetCreds = [];
                if (!empty($revOp->target_credential_ref)) {
                    $c = $credsTable->find()
                        ->where(['credential_ref' => $revOp->target_credential_ref])
                        ->epilog('FOR UPDATE')
                        ->first();
                    if ($c !== null) {
                        if ((string)$c->occupancy_id !== (string)$revOp->occupancy_id) {
                            $this->transitions->transitionRevocationToFailed(
                                $revTable,
                                $revOp,
                                'CROSS_OCCUPANCY_TARGET: target credential belongs to a different occupancy.',
                                $now,
                                $appendError
                            );
                            $conn->commit();

                            return false;
                        }
                        if ($fence->realm_id !== null && (int)$c->realm_id !== (int)$fence->realm_id) {
                            $this->transitions->transitionRevocationToFailed(
                                $revTable,
                                $revOp,
                                'CROSS_TENANT_TARGET: target credential realm does not match occupancy fence.',
                                $now,
                                $appendError
                            );
                            $conn->commit();

                            return false;
                        }
                        if (!empty($revOp->target_operation_id)
                            && (string)$c->created_operation_id !== (string)$revOp->target_operation_id
                        ) {
                            $this->transitions->transitionRevocationToFailed(
                                $revTable,
                                $revOp,
                                'TARGET_MISMATCH: targetCredentialRef does not belong to targetOperationId.',
                                $now,
                                $appendError
                            );
                            $conn->commit();

                            return false;
                        }
                        $targetCreds[] = $c;
                    }
                } elseif (!empty($revOp->target_operation_id)) {
                    $targetCreds = $credsTable->find()
                        ->where([
                            'occupancy_id' => $revOp->occupancy_id,
                            'created_operation_id' => $revOp->target_operation_id,
                        ])
                        ->epilog('FOR UPDATE')
                        ->all()
                        ->toList();
                    if ($targetCreds === [] && $targetOp !== null && $targetOp->credential_id !== null) {
                        $linkedCred = $credsTable->find()
                            ->where(['id' => (int)$targetOp->credential_id])
                            ->epilog('FOR UPDATE')
                            ->first();
                        if ($linkedCred !== null && (string)$linkedCred->occupancy_id === (string)$revOp->occupancy_id) {
                            $targetCreds[] = $linkedCred;
                        }
                    }
                }

                foreach ($targetCreds as $cred) {
                    if ($cred->status !== 'REVOKED') {
                        $this->credentialLifecycle->disableCredential($locator, $cred, $revOp->operation_id, $now, 'suspended');
                    }
                    $credDisabled = true;
                    if ((int)$fence->active_credential_id === (int)$cred->id) {
                        $fence->active_credential_id = null;
                        $fencesTable->saveOrFail($fence);
                    }
                }
                if (!$credDisabled) {
                    $credAbsent = true;
                }

                // Fence any PENDING_UNKNOWN target operation so it can never later resolve as usable.
                // Note: the mdu_revocation_operations record itself serves as the durable fence for
                // (occupancy_id, target_operation_id) even when no mdu_ppsk_operations row exists.
                if ($targetOp !== null && (string)$targetOp->logical_result === MduLifecycleStates::PPSK_RESULT_PENDING_UNKNOWN) {
                    $targetOp->logical_result = MduLifecycleStates::PPSK_RESULT_DEFINITIVE_FAILURE;
                    $targetOp->error_code = 'CORRECTIVELY_REVOKED';
                    $targetOp->error_message = 'Operation fenced by corrective revocation ' . $revOp->operation_id;
                    $opsTable->saveOrFail($targetOp);
                }
            }

            $this->transitions->transitionRevocationToSessionPhase(
                $revTable,
                $revOp,
                true,
                $now,
                $credDisabled,
                $credAbsent
            );

            $conn->commit();

            return true;
        } catch (Throwable $e) {
            if ($conn->inTransaction()) {
                $conn->rollback();
            }
            throw $e;
        }
    }

    private function executeSessionRevocationPhase($revOp, string $workerId, int $claimGen): bool
    {
        $operationId = (string)$revOp->operation_id;
        $locator = TableRegistry::getTableLocator();
        $revTable = $locator->get('MduRevocationOperations');
        $targetsTable = $locator->get('MduRevocationTargets');

        $leaseSeconds = max(5, (int)Configure::read('Mdu.revocation.leaseSeconds', 60));
        $maxRenewals = max(0, (int)Configure::read('Mdu.revocation.maxLeaseRenewals', 10));
        $minRemainingSeconds = max(1, (int)Configure::read('Mdu.revocation.minLeaseRemainingSeconds', min(10, intdiv($leaseSeconds, 2))));
        $maxPassSeconds = max(10, (int)Configure::read('Mdu.revocation.maxPassSeconds', $leaseSeconds * 4));
        $passStartedAt = time();
        $renewalsUsed = 0;

        // 1. Verify fence_confirmed + active claim and atomically discover any open radacct sessions.
        $initRes = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            function ($conn, $lockedOp) use ($targetsTable): array {
                if (!(bool)$lockedOp->fence_confirmed) {
                    return ['ready' => false, 'targetIds' => []];
                }
                $this->discoverOpenSessionsForRevocationLocked($conn, $lockedOp);
                $targetIds = $targetsTable->find()
                    ->select(['id'])
                    ->where(['revocation_operation_id' => $lockedOp->operation_id])
                    ->order(['id' => 'ASC'])
                    ->all()
                    ->extract('id')
                    ->toList();

                return ['ready' => true, 'targetIds' => array_map('intval', $targetIds)];
            },
            'REVOKING_SESSIONS'
        );

        if (!$initRes['claimed'] || empty($initRes['result']['ready'])) {
            return false;
        }

        $hadRetryableFailure = false;
        $hadPermanentFailure = false;
        $hadWaiting = false;
        $lastError = null;

        foreach ($initRes['result']['targetIds'] as $targetId) {
            $outcome = $this->reconcileSingleTarget(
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
                return false;
            }
            if ($outcome['status'] === 'budget_exhausted') {
                $hadWaiting = true;
                break;
            }
            if ($outcome['status'] === 'permanent_fail') {
                $hadPermanentFailure = true;
                $lastError = $outcome['error'] ?? $lastError;
            } elseif ($outcome['status'] === 'retryable_fail') {
                $hadRetryableFailure = true;
                $lastError = $outcome['error'] ?? $lastError;
            } elseif ($outcome['status'] === 'waiting') {
                $hadWaiting = true;
                $lastError = $outcome['error'] ?? $lastError;
            }
        }

        // Re-discover and compute final aggregate state atomically under parent lock + claim fencing.
        $finalRes = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            function ($conn, $lockedOp, FrozenTime $now) use (
                $revTable,
                $targetsTable,
                $hadPermanentFailure,
                $hadRetryableFailure,
                $hadWaiting,
                $lastError
            ): void {
                $newlyDiscovered = $this->discoverOpenSessionsForRevocationLocked($conn, $lockedOp);
                if ($newlyDiscovered > 0) {
                    $hadWaiting = true;
                }

                $allTargets = $targetsTable->find()
                    ->where(['revocation_operation_id' => $lockedOp->operation_id])
                    ->order(['id' => 'ASC'])
                    ->epilog('FOR UPDATE')
                    ->all()
                    ->toList();

                $totalTargets = count($allTargets);
                $confirmedTargets = 0;
                foreach ($allTargets as $t) {
                    if ($t->status === 'CONFIRMED' && !(bool)$t->evidence_invalidated) {
                        $confirmedTargets++;
                    }
                }

                $appendError = function ($op, string $err, FrozenTime $ts): void {
                    $this->appendError($op, $err, $ts);
                };

                $lockedOp->sessions_discovered_count = $totalTargets;
                $lockedOp->sessions_confirmed_count = $confirmedTargets;
                $lockedOp->worker_id = null;
                $lockedOp->lease_expires_at = null;

                // Mandatory revocation completion is decoupled from best-effort Wi-Fi disconnect/cleanup outcomes.
                // Zero-target corrective revocation still requires verified unused-credential or absence proof (Finding 28).
                $zeroTargetCorrective = $totalTargets === 0
                    && (string)$lockedOp->revocation_scope === MduLifecycleStates::REVOCATION_SCOPE_CORRECTIVE;
                $unusedProven = $zeroTargetCorrective
                    ? $this->isCorrectiveCredentialProvenUnusedLocked($conn, $lockedOp)
                    : false;
                $absenceProven = $zeroTargetCorrective && !$unusedProven
                    ? $this->isCorrectiveCredentialProvenAbsentLocked($conn, $lockedOp)
                    : false;
                $zeroTargetCompletionVerified = $unusedProven || $absenceProven;

                if ($zeroTargetCorrective && !$zeroTargetCompletionVerified) {
                    $waitSeconds = max(1, (int)Configure::read('Mdu.revocation.waitingReconcileSeconds', 15));
                    $effectiveError = $lastError ?? 'no_auth_or_accounting_records_unconfirmed_absence';
                    $this->transitions->transitionRevocationToWaiting(
                        $revTable,
                        $lockedOp,
                        $now->addSeconds($waitSeconds),
                        $effectiveError,
                        $now,
                        $appendError
                    );
                } else {
                    $this->transitions->completeRevocation(
                        $revTable,
                        $lockedOp,
                        $now,
                        $allTargets,
                        $unusedProven,
                        $absenceProven
                    );
                }
            },
            'REVOKING_SESSIONS'
        );

        return $finalRes['claimed'];
    }

    /**
     * Reconcile a single target with strict evidence_revision fencing and bounded
     * immediate reconciliation when concurrent invalidation occurs while external
     * verification or disconnect dispatch is in flight.
     *
     * @return array{status:string,error?:string}
     */
    private function reconcileSingleTarget(
        string $operationId,
        string $workerId,
        int $claimGen,
        int $targetId,
        int $leaseSeconds,
        int $minRemainingSeconds,
        int $maxRenewals,
        int $maxPassSeconds,
        int $passStartedAt,
        int &$renewalsUsed
    ): array {
        $locator = TableRegistry::getTableLocator();
        $revTable = $locator->get('MduRevocationOperations');
        $targetsTable = $locator->get('MduRevocationTargets');
        $maxReconcileRetries = max(0, (int)Configure::read('Mdu.revocation.maxEvidenceReconciliationRetries', 3));
        $reconcileAttempts = 0;

        while (true) {
            $prep = $this->prepareRevocationTarget(
                $operationId,
                $workerId,
                $claimGen,
                $targetId,
                $targetsTable,
                $revTable,
                $leaseSeconds,
                $minRemainingSeconds,
                $maxRenewals,
                $maxPassSeconds,
                $passStartedAt,
                $renewalsUsed
            );
            if ($prep['status'] !== 'proceed' && $prep['status'] !== 'verify_only') {
                return $prep;
            }

            $targetArr = $prep['target'];
            $expectedRevision = (int)$prep['expectedRevision'];
            $correlatedClosedSession = null;

            if ($prep['status'] === 'verify_only'
                && $targetArr['radacctid'] === null
                && (string)($targetArr['acctuniqueid'] ?? '') === ''
                && (string)($targetArr['acctsessionid'] ?? '') === ''
            ) {
                $correlatedClosedSession = $this->resolveVerifiedClosedSessionForVerifyOnly($targetArr);
                if ($correlatedClosedSession !== null) {
                    $targetArr['radacctid'] = $correlatedClosedSession['radacctid'];
                    $targetArr['acctuniqueid'] = $correlatedClosedSession['acctuniqueid'];
                    $targetArr['acctsessionid'] = $correlatedClosedSession['acctsessionid'];
                }
            }

            $verifyRes = $this->verifyCurrentEnforcement(
                $operationId,
                $workerId,
                $claimGen,
                $targetId,
                $targetsTable,
                $targetArr,
                $expectedRevision,
                $correlatedClosedSession
            );
            if ($verifyRes['status'] === 'evidence_revision_mismatch') {
                if ($reconcileAttempts >= $maxReconcileRetries) {
                    return ['status' => 'waiting'];
                }
                $reconcileAttempts++;
                continue;
            }
            if ($verifyRes['status'] !== 'unconfirmed') {
                return $verifyRes;
            }
            $verify = $verifyRes['verify'];

            if ($prep['status'] === 'verify_only') {
                $waitRes = $this->markTargetWaitingWithClaim(
                    $operationId,
                    $workerId,
                    $claimGen,
                    $targetId,
                    $targetsTable,
                    (string)($prep['error'] ?? 'mac_reauthenticated_with_replacement_credential_ambiguous_transport'),
                    $expectedRevision
                );
                if ($waitRes['status'] === 'evidence_revision_mismatch') {
                    if ($reconcileAttempts >= $maxReconcileRetries) {
                        return ['status' => 'waiting'];
                    }
                    $reconcileAttempts++;
                    continue;
                }

                return $waitRes;
            }

            if ($targetArr['status'] === MduLifecycleStates::TARGET_DISCONNECT_SENT
                && empty($targetArr['evidence_invalidated'])
            ) {
                return ['status' => 'ok'];
            }

            $endpointRes = $this->resolveTargetEndpoint(
                $operationId,
                $workerId,
                $claimGen,
                $targetId,
                $targetsTable,
                $targetArr,
                $expectedRevision
            );
            if ($endpointRes['status'] === 'evidence_revision_mismatch') {
                if ($reconcileAttempts >= $maxReconcileRetries) {
                    return ['status' => 'waiting', 'error' => $endpointRes['error'] ?? 'ap_offline_or_unreachable'];
                }
                $reconcileAttempts++;
                continue;
            }
            if ($endpointRes['status'] !== 'reachable') {
                return $endpointRes;
            }

            $endpoint = $endpointRes['endpoint'];
            $deliveryMethod = $endpointRes['deliveryMethod'];
            $enforcementEndpoint = $endpointRes['enforcementEndpoint'];

            $preDispatch = $this->prepareDisconnectDispatch(
                $operationId,
                $workerId,
                $claimGen,
                $targetId,
                $targetsTable,
                $revTable,
                $deliveryMethod,
                $enforcementEndpoint,
                $expectedRevision,
                $leaseSeconds,
                $minRemainingSeconds,
                $maxRenewals,
                $maxPassSeconds,
                $passStartedAt,
                $renewalsUsed
            );
            if ($preDispatch['status'] === 'evidence_revision_mismatch') {
                if ($reconcileAttempts >= $maxReconcileRetries) {
                    return ['status' => 'waiting'];
                }
                $reconcileAttempts++;
                continue;
            }
            if ($preDispatch['status'] === 'verify_only') {
                $waitRes = $this->markTargetWaitingWithClaim(
                    $operationId,
                    $workerId,
                    $claimGen,
                    $targetId,
                    $targetsTable,
                    (string)($preDispatch['error'] ?? 'mac_reauthenticated_with_replacement_credential_ambiguous_transport'),
                    $expectedRevision
                );
                if ($waitRes['status'] === 'evidence_revision_mismatch') {
                    if ($reconcileAttempts >= $maxReconcileRetries) {
                        return ['status' => 'waiting'];
                    }
                    $reconcileAttempts++;
                    continue;
                }

                return $waitRes;
            }
            if ($preDispatch['status'] !== 'dispatch') {
                return $preDispatch;
            }

            $dispatchTargetArr = $preDispatch['target'];
            $dispatchExpectedRevision = (int)$preDispatch['expectedRevision'];
            $expectedAttempts = (int)$preDispatch['expectedAttempts'];

            $dispatch = $this->executor->dispatchDisconnect($dispatchTargetArr, $endpoint);

            if (!empty($dispatch['dispatched'])) {
                $ackRes = $this->handleDisconnectAcknowledgement(
                    $operationId,
                    $workerId,
                    $claimGen,
                    $targetId,
                    $targetsTable,
                    $deliveryMethod,
                    $enforcementEndpoint,
                    $dispatch,
                    $dispatchExpectedRevision,
                    $expectedAttempts
                );
                if ($ackRes['status'] === 'evidence_revision_mismatch') {
                    if ($reconcileAttempts >= $maxReconcileRetries) {
                        return ['status' => 'waiting'];
                    }
                    $reconcileAttempts++;
                    continue;
                }

                return $ackRes;
            }

            $failRes = $this->handleDisconnectFailure(
                $operationId,
                $workerId,
                $claimGen,
                $targetId,
                $targetsTable,
                $dispatchTargetArr,
                $dispatch,
                $deliveryMethod,
                $enforcementEndpoint,
                $dispatchExpectedRevision,
                $expectedAttempts
            );
            if ($failRes['status'] === 'evidence_revision_mismatch') {
                if ($reconcileAttempts >= $maxReconcileRetries) {
                    return ['status' => 'waiting'];
                }
                $reconcileAttempts++;
                continue;
            }

            return $failRes;
        }
    }

    /**
     * Validate target eligibility and replacement-credential safety under parent + target locks.
     *
     * @return array{action:string,error?:string}|null Null when target is eligible to proceed.
     */
    private function validateTargetSafetyLocked(Connection $conn, $lockedOp, $targetsTable, $freshTarget): ?array
    {
        if ($this->isUsernameCurrentlyActiveCredential((string)$freshTarget->username)) {
            $this->transitions->markTargetFailed(
                $targetsTable,
                $freshTarget,
                'Safety abort: username belongs to an active replacement credential.'
            );

            return ['action' => 'permanent_fail', 'error' => (string)$freshTarget->last_error];
        }

        // Do not blindly disconnect an auth-only MAC target (no Acct-Session-Id) if the MAC
        // already authenticated using an active replacement credential for this occupancy.
        // Allow read-only accounting verification (verify_only) while prohibiting ambiguous disconnect.
        if ($freshTarget->radacctid === null
            && $this->isTargetMacUsingNewerReplacementCredential($conn, $lockedOp, $freshTarget)
        ) {
            return [
                'action' => 'verify_only',
                'target' => $freshTarget->toArray(),
                'expectedRevision' => (int)$freshTarget->evidence_revision,
                'error' => 'mac_reauthenticated_with_replacement_credential_ambiguous_transport',
            ];
        }

        return null;
    }

    private function prepareRevocationTarget(
        string $operationId,
        string $workerId,
        int $claimGen,
        int $targetId,
        $targetsTable,
        $revTable,
        int $leaseSeconds,
        int $minRemainingSeconds,
        int $maxRenewals,
        int $maxPassSeconds,
        int $passStartedAt,
        int &$renewalsUsed
    ): array {
        $prep = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            function ($conn, $lockedOp, FrozenTime $now) use (
                $targetsTable,
                $revTable,
                $targetId,
                $leaseSeconds,
                $minRemainingSeconds,
                $maxRenewals,
                $maxPassSeconds,
                $passStartedAt,
                &$renewalsUsed
            ): array {
                $freshTarget = $targetsTable->find()
                    ->where(['id' => $targetId, 'revocation_operation_id' => $lockedOp->operation_id])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$freshTarget || ($freshTarget->status === MduLifecycleStates::TARGET_CONFIRMED && !(bool)$freshTarget->evidence_invalidated)) {
                    return ['action' => 'skip'];
                }

                $safety = $this->validateTargetSafetyLocked($conn, $lockedOp, $targetsTable, $freshTarget);
                if ($safety !== null && $safety['action'] !== 'verify_only') {
                    return $safety;
                }

                if (!$this->renewLeaseIfRequiredLocked(
                    $revTable,
                    $lockedOp,
                    $now,
                    $leaseSeconds,
                    $minRemainingSeconds,
                    $renewalsUsed,
                    $maxRenewals,
                    $passStartedAt,
                    $maxPassSeconds
                )) {
                    return ['action' => 'budget_exhausted'];
                }

                if ($safety !== null && $safety['action'] === 'verify_only') {
                    return $safety;
                }

                return [
                    'action' => 'proceed',
                    'target' => $freshTarget->toArray(),
                    'expectedRevision' => (int)$freshTarget->evidence_revision,
                ];
            },
            [MduLifecycleStates::REVOCATION_PHASE_SESSIONS, MduLifecycleStates::REVOCATION_PHASE_COMPLETED]
        );

        if (!$prep['claimed']) {
            return ['status' => 'claim_lost'];
        }
        $action = $prep['result']['action'];
        if ($action === 'skip') {
            return ['status' => 'ok'];
        }
        if ($action === 'permanent_fail') {
            return ['status' => 'permanent_fail', 'error' => $prep['result']['error']];
        }
        if ($action === 'budget_exhausted') {
            return ['status' => 'budget_exhausted'];
        }
        if ($action === 'verify_only') {
            return [
                'status' => 'verify_only',
                'target' => $prep['result']['target'],
                'expectedRevision' => (int)$prep['result']['expectedRevision'],
                'error' => $prep['result']['error'],
            ];
        }

        return [
            'status' => 'proceed',
            'target' => $prep['result']['target'],
            'expectedRevision' => (int)$prep['result']['expectedRevision'],
        ];
    }

    private function verifyCurrentEnforcement(
        string $operationId,
        string $workerId,
        int $claimGen,
        int $targetId,
        $targetsTable,
        array $targetArr,
        int $expectedRevision,
        ?array $correlatedClosedSession = null
    ): array {
        $verify = $this->executor->verifyEnforcement($targetArr);
        if (empty($verify['confirmed'])) {
            return ['status' => 'unconfirmed', 'verify' => $verify];
        }

        $confirmRes = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            function ($conn, $lockedOp, FrozenTime $now) use ($targetsTable, $targetId, $verify, $expectedRevision, $correlatedClosedSession): string {
                $freshTarget = $targetsTable->find()
                    ->where(['id' => $targetId, 'revocation_operation_id' => $lockedOp->operation_id])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$freshTarget) {
                    return 'skipped';
                }
                if ($this->isUsernameCurrentlyActiveCredential((string)$freshTarget->username)) {
                    $this->transitions->markTargetFailed(
                        $targetsTable,
                        $freshTarget,
                        'Safety abort: username belongs to an active replacement credential.'
                    );

                    return 'permanent_fail';
                }
                if ((int)$freshTarget->evidence_revision !== $expectedRevision) {
                    return 'evidence_revision_mismatch';
                }
                if ($correlatedClosedSession !== null && $freshTarget->radacctid === null) {
                    $freshTarget->radacctid = $correlatedClosedSession['radacctid'];
                    $freshTarget->acctuniqueid = $correlatedClosedSession['acctuniqueid'];
                    $freshTarget->acctsessionid = $correlatedClosedSession['acctsessionid'];
                }
                $enrichedVerify = $verify;
                if (!empty($freshTarget->evidence_json)) {
                    $prevEvidence = json_decode((string)$freshTarget->evidence_json, true);
                    if (is_array($prevEvidence) && isset($prevEvidence['authEventId'])) {
                        $enrichedVerify['authEventId'] = $prevEvidence['authEventId'];
                        $enrichedVerify['authDate'] = $prevEvidence['authDate'] ?? null;
                    }
                }
                $this->transitions->markTargetConfirmed($targetsTable, $freshTarget, $enrichedVerify, $now);

                return 'confirmed';
            },
            [MduLifecycleStates::REVOCATION_PHASE_SESSIONS, MduLifecycleStates::REVOCATION_PHASE_COMPLETED]
        );

        if (!$confirmRes['claimed']) {
            return ['status' => 'claim_lost'];
        }
        if ($confirmRes['result'] === 'evidence_revision_mismatch') {
            return ['status' => 'evidence_revision_mismatch'];
        }
        if ($confirmRes['result'] === 'permanent_fail') {
            return ['status' => 'permanent_fail', 'error' => 'Safety abort: username belongs to an active replacement credential.'];
        }

        return ['status' => 'ok'];
    }

    private function markTargetWaitingWithClaim(
        string $operationId,
        string $workerId,
        int $claimGen,
        int $targetId,
        $targetsTable,
        string $reason,
        int $expectedRevision
    ): array {
        $waitSave = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            function ($conn, $lockedOp, FrozenTime $now) use ($targetsTable, $targetId, $reason, $expectedRevision): string {
                $freshTarget = $targetsTable->find()
                    ->where(['id' => $targetId, 'revocation_operation_id' => $lockedOp->operation_id])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$freshTarget || ($freshTarget->status === MduLifecycleStates::TARGET_CONFIRMED && !(bool)$freshTarget->evidence_invalidated)) {
                    return 'skipped';
                }
                if ((int)$freshTarget->evidence_revision !== $expectedRevision) {
                    return 'evidence_revision_mismatch';
                }

                $newAttempts = (int)$freshTarget->attempt_count + 1;
                $maxCleanupRetries = max(1, (int)Configure::read('Mdu.revocation.maxCleanupRetries', max(1, (int)$lockedOp->max_retries)));
                if ($newAttempts >= $maxCleanupRetries) {
                    $this->transitions->markTargetFailed(
                        $targetsTable,
                        $freshTarget,
                        'skipped_ambiguous_replacement: ' . $reason,
                        $newAttempts
                    );

                    return 'permanent_fail';
                }

                $this->transitions->markTargetWaiting(
                    $targetsTable,
                    $freshTarget,
                    $reason,
                    null,
                    null,
                    $now->addSeconds($this->computeBackoffSeconds($newAttempts)),
                    $newAttempts
                );

                return 'waiting';
            },
            [MduLifecycleStates::REVOCATION_PHASE_SESSIONS, MduLifecycleStates::REVOCATION_PHASE_COMPLETED]
        );
        if (!$waitSave['claimed']) {
            return ['status' => 'claim_lost'];
        }
        if ($waitSave['result'] === 'evidence_revision_mismatch') {
            return ['status' => 'evidence_revision_mismatch'];
        }
        if ($waitSave['result'] === 'permanent_fail') {
            return ['status' => 'permanent_fail', 'error' => 'skipped_ambiguous_replacement: ' . $reason];
        }

        return $waitSave['result'] === 'waiting'
            ? ['status' => 'waiting', 'error' => $reason]
            : ['status' => 'ok'];
    }

    private function handleAcknowledgedTarget(
        string $operationId,
        string $workerId,
        int $claimGen,
        int $targetId,
        $targetsTable,
        string $reason,
        int $expectedRevision
    ): array {
        $waitSave = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            static function ($conn, $lockedOp) use ($targetsTable, $targetId, $reason, $expectedRevision): string {
                $freshTarget = $targetsTable->find()
                    ->where(['id' => $targetId, 'revocation_operation_id' => $lockedOp->operation_id])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$freshTarget) {
                    return 'skipped';
                }
                if ((int)$freshTarget->evidence_revision !== $expectedRevision) {
                    return 'evidence_revision_mismatch';
                }
                if ($freshTarget->status === MduLifecycleStates::TARGET_DISCONNECT_SENT && !(bool)$freshTarget->evidence_invalidated) {
                    $freshTarget->last_error = $reason;
                    $targetsTable->saveOrFail($freshTarget);
                }

                return 'waiting';
            },
            MduLifecycleStates::REVOCATION_PHASE_SESSIONS
        );
        if (!$waitSave['claimed']) {
            return ['status' => 'claim_lost'];
        }
        if ($waitSave['result'] === 'evidence_revision_mismatch') {
            return ['status' => 'evidence_revision_mismatch'];
        }

        return ['status' => 'waiting'];
    }

    private function resolveTargetEndpoint(
        string $operationId,
        string $workerId,
        int $claimGen,
        int $targetId,
        $targetsTable,
        array $targetArr,
        int $expectedRevision
    ): array {
        $endpoint = $this->executor->resolveEndpoint($targetArr);
        $deliveryMethod = (string)($endpoint['deliveryMethod'] ?? $targetArr['delivery_method']);
        $enforcementEndpoint = (string)($endpoint['endpoint'] ?? $targetArr['enforcement_endpoint']);

        if (!empty($endpoint['reachable'])) {
            return [
                'status' => 'reachable',
                'endpoint' => $endpoint,
                'deliveryMethod' => $deliveryMethod,
                'enforcementEndpoint' => $enforcementEndpoint,
            ];
        }

        $offlineReason = (string)($endpoint['reason'] ?? 'ap_offline_or_unreachable');
        $isPermanentUnmapped = ($deliveryMethod === 'UNMAPPED')
            || ($offlineReason === 'no_reachable_enforcement_endpoint')
            || str_starts_with($offlineReason, 'unsupported_delivery_method_');

        $offlineSave = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            function ($conn, $lockedOp, FrozenTime $now) use (
                $targetsTable,
                $targetId,
                $deliveryMethod,
                $enforcementEndpoint,
                $offlineReason,
                $isPermanentUnmapped,
                $expectedRevision
            ): string {
                $freshTarget = $targetsTable->find()
                    ->where(['id' => $targetId, 'revocation_operation_id' => $lockedOp->operation_id])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$freshTarget || ($freshTarget->status === MduLifecycleStates::TARGET_CONFIRMED && !(bool)$freshTarget->evidence_invalidated)) {
                    return 'skipped';
                }
                if ((int)$freshTarget->evidence_revision !== $expectedRevision) {
                    return 'evidence_revision_mismatch';
                }

                $newAttempts = (int)$freshTarget->attempt_count + 1;
                $maxCleanupRetries = max(1, (int)Configure::read('Mdu.revocation.maxCleanupRetries', max(1, (int)$lockedOp->max_retries)));
                if ($isPermanentUnmapped || $newAttempts >= $maxCleanupRetries) {
                    $this->transitions->markTargetFailed(
                        $targetsTable,
                        $freshTarget,
                        $offlineReason,
                        $newAttempts,
                        $deliveryMethod,
                        $enforcementEndpoint,
                        [
                            'outcome' => $isPermanentUnmapped ? 'unmapped_endpoint' : 'offline_retries_exhausted',
                            'reason' => $offlineReason,
                        ]
                    );

                    return 'permanent_fail';
                }

                $this->transitions->markTargetWaiting(
                    $targetsTable,
                    $freshTarget,
                    $offlineReason,
                    $deliveryMethod,
                    $enforcementEndpoint,
                    $now->addSeconds($this->computeBackoffSeconds($newAttempts)),
                    $newAttempts
                );

                return 'waiting';
            },
            [MduLifecycleStates::REVOCATION_PHASE_SESSIONS, MduLifecycleStates::REVOCATION_PHASE_COMPLETED]
        );
        if (!$offlineSave['claimed']) {
            return ['status' => 'claim_lost'];
        }
        if ($offlineSave['result'] === 'evidence_revision_mismatch') {
            return ['status' => 'evidence_revision_mismatch', 'error' => $offlineReason];
        }
        if ($offlineSave['result'] === 'permanent_fail') {
            return ['status' => 'permanent_fail', 'error' => $offlineReason];
        }

        return $offlineSave['result'] === 'waiting'
            ? ['status' => 'waiting', 'error' => $offlineReason]
            : ['status' => 'ok'];
    }

    private function prepareDisconnectDispatch(
        string $operationId,
        string $workerId,
        int $claimGen,
        int $targetId,
        $targetsTable,
        $revTable,
        string $deliveryMethod,
        string $enforcementEndpoint,
        int $expectedRevision,
        int $leaseSeconds,
        int $minRemainingSeconds,
        int $maxRenewals,
        int $maxPassSeconds,
        int $passStartedAt,
        int &$renewalsUsed
    ): array {
        $preDispatch = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            function ($conn, $lockedOp, FrozenTime $now) use (
                $targetsTable,
                $revTable,
                $targetId,
                $deliveryMethod,
                $enforcementEndpoint,
                $expectedRevision,
                $leaseSeconds,
                $minRemainingSeconds,
                $maxRenewals,
                $maxPassSeconds,
                $passStartedAt,
                &$renewalsUsed
            ): array {
                $freshTarget = $targetsTable->find()
                    ->where(['id' => $targetId, 'revocation_operation_id' => $lockedOp->operation_id])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$freshTarget || ($freshTarget->status === MduLifecycleStates::TARGET_CONFIRMED && !(bool)$freshTarget->evidence_invalidated)) {
                    return ['action' => 'skip'];
                }
                if ((int)$freshTarget->evidence_revision !== $expectedRevision) {
                    return ['action' => 'evidence_revision_mismatch'];
                }

                $safety = $this->validateTargetSafetyLocked($conn, $lockedOp, $targetsTable, $freshTarget);
                if ($safety !== null) {
                    return $safety;
                }

                if (!$this->renewLeaseIfRequiredLocked(
                    $revTable,
                    $lockedOp,
                    $now,
                    $leaseSeconds,
                    $minRemainingSeconds,
                    $renewalsUsed,
                    $maxRenewals,
                    $passStartedAt,
                    $maxPassSeconds
                )) {
                    return ['action' => 'budget_exhausted'];
                }

                $freshTarget->delivery_method = $deliveryMethod;
                $freshTarget->enforcement_endpoint = $enforcementEndpoint;
                $targetsTable->saveOrFail($freshTarget);

                return [
                    'action' => 'dispatch',
                    'target' => $freshTarget->toArray(),
                    'expectedRevision' => (int)$freshTarget->evidence_revision,
                    'expectedAttempts' => (int)$freshTarget->attempt_count,
                ];
            },
            [MduLifecycleStates::REVOCATION_PHASE_SESSIONS, MduLifecycleStates::REVOCATION_PHASE_COMPLETED]
        );

        if (!$preDispatch['claimed']) {
            return ['status' => 'claim_lost'];
        }
        $preAction = $preDispatch['result']['action'];
        if ($preAction === 'skip') {
            return ['status' => 'ok'];
        }
        if ($preAction === 'permanent_fail') {
            return ['status' => 'permanent_fail', 'error' => $preDispatch['result']['error']];
        }
        if ($preAction === 'budget_exhausted') {
            return ['status' => 'budget_exhausted'];
        }
        if ($preAction === 'verify_only') {
            return [
                'status' => 'verify_only',
                'error' => $preDispatch['result']['error'],
            ];
        }
        if ($preAction === 'evidence_revision_mismatch') {
            return ['status' => 'evidence_revision_mismatch'];
        }

        return [
            'status' => 'dispatch',
            'target' => $preDispatch['result']['target'],
            'expectedRevision' => (int)$preDispatch['result']['expectedRevision'],
            'expectedAttempts' => (int)$preDispatch['result']['expectedAttempts'],
        ];
    }

    private function handleDisconnectAcknowledgement(
        string $operationId,
        string $workerId,
        int $claimGen,
        int $targetId,
        $targetsTable,
        string $deliveryMethod,
        string $enforcementEndpoint,
        array $dispatch,
        int $dispatchExpectedRevision,
        int $expectedAttempts
    ): array {
        $ackSave = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            function ($conn, $lockedOp) use (
                $targetsTable,
                $targetId,
                $deliveryMethod,
                $enforcementEndpoint,
                $dispatch,
                $dispatchExpectedRevision,
                $expectedAttempts
            ): array {
                $freshTarget = $targetsTable->find()
                    ->where(['id' => $targetId, 'revocation_operation_id' => $lockedOp->operation_id])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$freshTarget || ($freshTarget->status === MduLifecycleStates::TARGET_CONFIRMED && !(bool)$freshTarget->evidence_invalidated)) {
                    return ['status' => 'skipped'];
                }
                if ((int)$freshTarget->evidence_revision !== $dispatchExpectedRevision) {
                    return ['status' => 'evidence_revision_mismatch'];
                }
                if ((int)$freshTarget->attempt_count !== $expectedAttempts) {
                    return ['status' => 'skipped'];
                }
                $this->transitions->markTargetDisconnectSent(
                    $targetsTable,
                    $freshTarget,
                    $expectedAttempts + 1,
                    $deliveryMethod,
                    $enforcementEndpoint,
                    $dispatch
                );

                return [
                    'status' => 'saved',
                    'target' => $freshTarget->toArray(),
                    'expectedRevision' => (int)$freshTarget->evidence_revision,
                ];
            },
            [MduLifecycleStates::REVOCATION_PHASE_SESSIONS, MduLifecycleStates::REVOCATION_PHASE_COMPLETED]
        );

        if (!$ackSave['claimed']) {
            return ['status' => 'claim_lost'];
        }
        if ($ackSave['result']['status'] === 'evidence_revision_mismatch') {
            return ['status' => 'evidence_revision_mismatch'];
        }
        if ($ackSave['result']['status'] !== 'saved') {
            return ['status' => 'ok'];
        }

        // Post-dispatch verification OUTSIDE DB locks (only when AP acknowledged or verifier is available).
        // Business-level completion does not block waiting for AP response or Accounting-Stop.
        if (!empty($dispatch['ack'])) {
            $postVerifyTarget = $ackSave['result']['target'];
            $postExpectedRevision = (int)$ackSave['result']['expectedRevision'];
            $postVerify = $this->executor->verifyEnforcement($postVerifyTarget);
            if (!empty($postVerify['confirmed'])) {
                $postConfirm = $this->executeWithValidClaim(
                    $operationId,
                    $workerId,
                    $claimGen,
                    function ($conn, $lockedOp, FrozenTime $now) use (
                        $targetsTable,
                        $targetId,
                        $postVerify,
                        $postExpectedRevision
                    ): string {
                        $freshTarget = $targetsTable->find()
                            ->where(['id' => $targetId, 'revocation_operation_id' => $lockedOp->operation_id])
                            ->epilog('FOR UPDATE')
                            ->first();
                        if (!$freshTarget) {
                            return 'skipped';
                        }
                        if ((int)$freshTarget->evidence_revision !== $postExpectedRevision) {
                            return 'evidence_revision_mismatch';
                        }
                        $this->transitions->markTargetConfirmed($targetsTable, $freshTarget, $postVerify, $now);

                        return 'confirmed';
                    },
                    [MduLifecycleStates::REVOCATION_PHASE_SESSIONS, MduLifecycleStates::REVOCATION_PHASE_COMPLETED]
                );
                if (!$postConfirm['claimed']) {
                    return ['status' => 'claim_lost'];
                }
                if ($postConfirm['result'] === 'evidence_revision_mismatch') {
                    return ['status' => 'evidence_revision_mismatch'];
                }
            }
        }

        return ['status' => 'ok'];
    }

    private function handleDisconnectFailure(
        string $operationId,
        string $workerId,
        int $claimGen,
        int $targetId,
        $targetsTable,
        array $dispatchTargetArr,
        array $dispatch,
        string $deliveryMethod,
        string $enforcementEndpoint,
        int $dispatchExpectedRevision,
        int $expectedAttempts
    ): array {
        $reconcile = $this->executor->verifyEnforcement($dispatchTargetArr);
        $err = (string)($dispatch['error'] ?? 'disconnect_failed');

        $failOrReconcileSave = $this->executeWithValidClaim(
            $operationId,
            $workerId,
            $claimGen,
            function ($conn, $lockedOp, FrozenTime $now) use (
                $targetsTable,
                $targetId,
                $reconcile,
                $dispatch,
                $err,
                $deliveryMethod,
                $enforcementEndpoint,
                $dispatchExpectedRevision,
                $expectedAttempts
            ): string {
                $freshTarget = $targetsTable->find()
                    ->where(['id' => $targetId, 'revocation_operation_id' => $lockedOp->operation_id])
                    ->epilog('FOR UPDATE')
                    ->first();
                if (!$freshTarget || ($freshTarget->status === MduLifecycleStates::TARGET_CONFIRMED && !(bool)$freshTarget->evidence_invalidated)) {
                    return 'skipped';
                }
                if ((int)$freshTarget->evidence_revision !== $dispatchExpectedRevision) {
                    return 'evidence_revision_mismatch';
                }
                if ((int)$freshTarget->attempt_count !== $expectedAttempts) {
                    return 'skipped';
                }

                if (!empty($reconcile['confirmed'])) {
                    $freshTarget->attempt_count = $expectedAttempts + 1;
                    $this->transitions->markTargetConfirmed($targetsTable, $freshTarget, $reconcile, $now);

                    return 'confirmed';
                }

                $newAttempts = $expectedAttempts + 1;
                $maxCleanupRetries = max(1, (int)Configure::read('Mdu.revocation.maxCleanupRetries', max(1, (int)$lockedOp->max_retries)));

                if (empty($dispatch['retryable']) || $newAttempts >= $maxCleanupRetries) {
                    $terminalDispatch = $dispatch;
                    if (!empty($dispatch['retryable']) && $newAttempts >= $maxCleanupRetries) {
                        $terminalDispatch['outcome'] = 'disconnect_retries_exhausted';
                    }
                    $this->transitions->markTargetFailed(
                        $targetsTable,
                        $freshTarget,
                        $err,
                        $newAttempts,
                        $deliveryMethod,
                        $enforcementEndpoint,
                        $terminalDispatch
                    );

                    return 'permanent_fail';
                }

                $freshTarget->attempt_count = $newAttempts;
                $freshTarget->delivery_method = $deliveryMethod;
                $freshTarget->enforcement_endpoint = $enforcementEndpoint;
                $freshTarget->evidence_invalidated = 0;
                $freshTarget->last_error = $err;
                $freshTarget->evidence_json = json_encode($dispatch);
                $freshTarget->next_retry_at = $now->addSeconds($this->computeBackoffSeconds($newAttempts));
                $freshTarget->status = MduLifecycleStates::TARGET_PENDING;
                $targetsTable->saveOrFail($freshTarget);

                return 'retryable_fail';
            },
            [MduLifecycleStates::REVOCATION_PHASE_SESSIONS, MduLifecycleStates::REVOCATION_PHASE_COMPLETED]
        );

        if (!$failOrReconcileSave['claimed']) {
            return ['status' => 'claim_lost'];
        }
        if ($failOrReconcileSave['result'] === 'evidence_revision_mismatch') {
            return ['status' => 'evidence_revision_mismatch'];
        }
        if ($failOrReconcileSave['result'] === 'permanent_fail') {
            return ['status' => 'permanent_fail', 'error' => $err];
        }
        if ($failOrReconcileSave['result'] === 'retryable_fail') {
            return ['status' => 'retryable_fail', 'error' => $err];
        }

        return ['status' => 'ok'];
    }

    /**
     * Determine whether a zero-target CORRECTIVE_CREDENTIAL revocation is reliably
     * proven to be for a credential that has never authenticated.
     * Must be called inside executeWithValidClaim() holding the parent operation lock.
     */
    private function isCorrectiveCredentialProvenUnusedLocked(Connection $conn, $lockedOp): bool
    {
        if (!(bool)Configure::read('Mdu.revocation.mandatoryAuthTrackingEnabled', true)) {
            return false;
        }
        if (!(bool)$lockedOp->credential_disabled) {
            return false;
        }

        $targetCredRef = (string)($lockedOp->target_credential_ref ?? '');
        $targetOpId = (string)($lockedOp->target_operation_id ?? '');
        if ($targetCredRef === '' && $targetOpId === '') {
            return false;
        }

        // Lock occupancy fence -> credential -> permanent_user in canonical order
        // so any concurrent FreeRADIUS authentication either already committed its
        // mdu_ppsk_auth_events row or will observe the disabled credential and reject.
        $fenceRow = $conn->execute(
            'SELECT occupancy_id, active_credential_id FROM mdu_occupancy_fences WHERE occupancy_id = ? FOR UPDATE',
            [(string)$lockedOp->occupancy_id]
        )->fetch('assoc');

        if ($targetCredRef !== '') {
            $credRow = $conn->execute(
                'SELECT id, credential_ref, occupancy_id, permanent_user_id, username, status FROM mdu_credentials WHERE occupancy_id = ? AND credential_ref = ? FOR UPDATE',
                [(string)$lockedOp->occupancy_id, $targetCredRef]
            )->fetch('assoc');
        } else {
            $targetOpRow = $conn->execute(
                'SELECT credential_id, credential_ref FROM mdu_ppsk_operations WHERE operation_id = ? AND occupancy_id = ? FOR UPDATE',
                [$targetOpId, (string)$lockedOp->occupancy_id]
            )->fetch('assoc');

            $credRow = $conn->execute(
                'SELECT id, credential_ref, occupancy_id, permanent_user_id, username, status FROM mdu_credentials WHERE occupancy_id = ? AND created_operation_id = ? FOR UPDATE',
                [(string)$lockedOp->occupancy_id, $targetOpId]
            )->fetch('assoc');

            if (!$credRow && $targetOpRow && $targetOpRow['credential_id'] !== null) {
                $credRow = $conn->execute(
                    'SELECT id, credential_ref, occupancy_id, permanent_user_id, username, status FROM mdu_credentials WHERE id = ? AND occupancy_id = ? FOR UPDATE',
                    [(int)$targetOpRow['credential_id'], (string)$lockedOp->occupancy_id]
                )->fetch('assoc');
            }
        }

        if (!$credRow || (string)$credRow['status'] === 'ACTIVE') {
            return false;
        }
        if ($fenceRow && isset($fenceRow['active_credential_id']) && (int)$fenceRow['active_credential_id'] === (int)$credRow['id']) {
            return false;
        }

        $puId = $credRow['permanent_user_id'] ?? null;
        if ($puId !== null) {
            $puRow = $conn->execute(
                'SELECT id, active FROM permanent_users WHERE id = ? FOR UPDATE',
                [(int)$puId]
            )->fetch('assoc');
            if ($puRow && (int)$puRow['active'] !== 0) {
                return false;
            }
        }

        $credRef = (string)$credRow['credential_ref'];
        $username = (string)$credRow['username'];

        $authCountRow = $conn->execute(
            'SELECT COUNT(*) AS cnt FROM mdu_ppsk_auth_events WHERE credential_ref = ?',
            [$credRef]
        )->fetch('assoc');
        if (!$authCountRow || (int)$authCountRow['cnt'] > 0) {
            return false;
        }

        // Check both open and closed radacct rows for contradictory accounting evidence.
        $acctCountRow = $conn->execute(
            'SELECT COUNT(*) AS cnt FROM radacct WHERE username = ?',
            [$username]
        )->fetch('assoc');
        if (!$acctCountRow || (int)$acctCountRow['cnt'] > 0) {
            return false;
        }

        $targetCountRow = $conn->execute(
            'SELECT COUNT(*) AS cnt FROM mdu_revocation_targets WHERE revocation_operation_id = ?',
            [(string)$lockedOp->operation_id]
        )->fetch('assoc');
        if (!$targetCountRow || (int)$targetCountRow['cnt'] > 0) {
            return false;
        }

        return true;
    }

    /**
     * Determine whether a zero-target CORRECTIVE_CREDENTIAL revocation is reliably
     * proven to target a provisioning operation that never created a credential,
     * with its original intent durably fenced and no unresolved or contradictory evidence.
     * Must be called inside executeWithValidClaim() holding the parent operation lock.
     */
    private function isCorrectiveCredentialProvenAbsentLocked(Connection $conn, $lockedOp): bool
    {
        if ((string)$lockedOp->revocation_scope !== MduLifecycleStates::REVOCATION_SCOPE_CORRECTIVE) {
            return false;
        }
        if (!(bool)$lockedOp->fence_confirmed || !(bool)$lockedOp->credential_absent || (bool)$lockedOp->credential_disabled) {
            return false;
        }

        $targetOpId = trim((string)($lockedOp->target_operation_id ?? ''));
        $targetCredRef = trim((string)($lockedOp->target_credential_ref ?? ''));
        if ($targetOpId === '') {
            return false;
        }

        $occupancyId = (string)$lockedOp->occupancy_id;

        $fenceRow = $conn->execute(
            'SELECT occupancy_id, realm_id, cloud_id, active_credential_id FROM mdu_occupancy_fences WHERE occupancy_id = ? FOR UPDATE',
            [$occupancyId]
        )->fetch('assoc');
        if (!$fenceRow) {
            return false;
        }

        $targetOpRow = $conn->execute(
            'SELECT id, operation_id, occupancy_id, realm_id, cloud_id, logical_result, credential_id, credential_ref, evidence_json FROM mdu_ppsk_operations WHERE operation_id = ? FOR UPDATE',
            [$targetOpId]
        )->fetch('assoc');
        $targetOpUsername = null;
        if ($targetOpRow) {
            if ((string)$targetOpRow['occupancy_id'] !== $occupancyId) {
                return false;
            }
            if ($fenceRow['realm_id'] !== null && (int)$targetOpRow['realm_id'] !== (int)$fenceRow['realm_id']) {
                return false;
            }
            if ($fenceRow['cloud_id'] !== null
                && $targetOpRow['cloud_id'] !== null
                && (int)$targetOpRow['cloud_id'] !== (int)$fenceRow['cloud_id']
            ) {
                return false;
            }
            $result = (string)$targetOpRow['logical_result'];
            if ($result === MduLifecycleStates::PPSK_RESULT_PENDING_UNKNOWN
                || $result === MduLifecycleStates::PPSK_RESULT_SUCCEEDED
            ) {
                return false;
            }
            if ($targetOpRow['credential_id'] !== null
                || ($targetOpRow['credential_ref'] !== null && (string)$targetOpRow['credential_ref'] !== '')
            ) {
                return false;
            }
            if (!empty($targetOpRow['evidence_json'])) {
                $ev = json_decode((string)$targetOpRow['evidence_json'], true);
                if (is_array($ev) && !empty($ev['username'])) {
                    $targetOpUsername = (string)$ev['username'];
                }
            }
        }

        $pendingUnknownRow = $conn->execute(
            "SELECT COUNT(*) AS cnt FROM mdu_ppsk_operations WHERE occupancy_id = ? AND logical_result = 'PENDING_UNKNOWN' FOR UPDATE",
            [$occupancyId]
        )->fetch('assoc');
        if (!$pendingUnknownRow || (int)$pendingUnknownRow['cnt'] > 0) {
            return false;
        }

        $credByOpRow = $conn->execute(
            'SELECT COUNT(*) AS cnt FROM mdu_credentials WHERE created_operation_id = ? FOR UPDATE',
            [$targetOpId]
        )->fetch('assoc');
        if (!$credByOpRow || (int)$credByOpRow['cnt'] > 0) {
            return false;
        }

        if ($targetCredRef !== '') {
            $credByRefRow = $conn->execute(
                'SELECT COUNT(*) AS cnt FROM mdu_credentials WHERE credential_ref = ? FOR UPDATE',
                [$targetCredRef]
            )->fetch('assoc');
            if (!$credByRefRow || (int)$credByRefRow['cnt'] > 0) {
                return false;
            }

            $authCountRow = $conn->execute(
                'SELECT COUNT(*) AS cnt FROM mdu_ppsk_auth_events WHERE credential_ref = ?',
                [$targetCredRef]
            )->fetch('assoc');
            if (!$authCountRow || (int)$authCountRow['cnt'] > 0) {
                return false;
            }
        }

        // Even when targetCredentialRef is unavailable, fail closed if any authentication event
        // on this occupancy cannot be reliably attributed to an unrelated existing credential.
        $unattributedAuthRow = $conn->execute(
            'SELECT COUNT(*) AS cnt
             FROM mdu_ppsk_auth_events AS ae
             LEFT JOIN mdu_credentials AS c ON c.credential_ref = ae.credential_ref
             WHERE ae.occupancy_id = ?
               AND (c.id IS NULL OR c.occupancy_id != ? OR c.created_operation_id = ?)',
            [$occupancyId, $occupancyId, $targetOpId]
        )->fetch('assoc');
        if (!$unattributedAuthRow || (int)$unattributedAuthRow['cnt'] > 0) {
            return false;
        }

        if ($targetOpUsername !== null) {
            $userAuthRow = $conn->execute(
                'SELECT COUNT(*) AS cnt FROM mdu_ppsk_auth_events WHERE username = ?',
                [$targetOpUsername]
            )->fetch('assoc');
            if (!$userAuthRow || (int)$userAuthRow['cnt'] > 0) {
                return false;
            }
            $userAcctRow = $conn->execute(
                'SELECT COUNT(*) AS cnt FROM radacct WHERE username = ?',
                [$targetOpUsername]
            )->fetch('assoc');
            if (!$userAcctRow || (int)$userAcctRow['cnt'] > 0) {
                return false;
            }
        }

        $targetCountRow = $conn->execute(
            'SELECT COUNT(*) AS cnt FROM mdu_revocation_targets WHERE revocation_operation_id = ?',
            [(string)$lockedOp->operation_id]
        )->fetch('assoc');
        if (!$targetCountRow || (int)$targetCountRow['cnt'] > 0) {
            return false;
        }

        return true;
    }

    /**
     * Validate that any existing corrective target operation/credential belongs to the
     * requested occupancy and authorized tenant scope.
     */
    private function validateCorrectiveTargetOwnership(
        $locator,
        string $occupancyId,
        ?string $targetOperationId,
        ?string $targetCredentialRef,
        $lockedFence,
        ?array $clientContext
    ): ?array {
        $opsTable = $locator->get('MduPpskOperations');
        $credsTable = $locator->get('MduCredentials');
        $realmsTable = $locator->get('Realms');

        if ($targetOperationId !== null && $targetOperationId !== '') {
            $targetOp = $opsTable->find()
                ->where(['operation_id' => $targetOperationId])
                ->epilog('FOR UPDATE')
                ->first();
            if ($targetOp !== null) {
                if ($clientContext !== null) {
                    $scopeErr = (new MduServiceAuth())->checkHistoricalTenantScope(
                        $clientContext,
                        (int)$targetOp->realm_id,
                        $targetOp->cloud_id !== null ? (int)$targetOp->cloud_id : null
                    );
                    if ($scopeErr !== null) {
                        return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                    }
                }
                if ((string)$targetOp->occupancy_id !== $occupancyId) {
                    return $this->errorResult(
                        409,
                        'CROSS_OCCUPANCY_TARGET',
                        'targetOperationId belongs to a different occupancy.'
                    );
                }
                if ($lockedFence && $lockedFence->realm_id !== null && (int)$targetOp->realm_id !== (int)$lockedFence->realm_id) {
                    return $this->errorResult(
                        409,
                        'CROSS_TENANT_TARGET',
                        'targetOperationId realm does not match occupancy ownership.'
                    );
                }
                if ($lockedFence
                    && $lockedFence->cloud_id !== null
                    && $targetOp->cloud_id !== null
                    && (int)$targetOp->cloud_id !== (int)$lockedFence->cloud_id
                ) {
                    return $this->errorResult(
                        409,
                        'CROSS_TENANT_TARGET',
                        'targetOperationId cloud does not match occupancy ownership.'
                    );
                }
            }
        }

        if ($targetCredentialRef !== null && $targetCredentialRef !== '') {
            $targetCred = $credsTable->find()
                ->where(['credential_ref' => $targetCredentialRef])
                ->epilog('FOR UPDATE')
                ->first();
            if ($targetCred !== null) {
                if ($clientContext !== null) {
                    $credRealm = $realmsTable->find()->select(['id', 'cloud_id'])->where(['id' => (int)$targetCred->realm_id])->first();
                    $scopeErr = (new MduServiceAuth())->checkHistoricalTenantScope(
                        $clientContext,
                        (int)$targetCred->realm_id,
                        $credRealm && $credRealm->cloud_id !== null ? (int)$credRealm->cloud_id : null
                    );
                    if ($scopeErr !== null) {
                        return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                    }
                }
                if ((string)$targetCred->occupancy_id !== $occupancyId) {
                    return $this->errorResult(
                        409,
                        'CROSS_OCCUPANCY_TARGET',
                        'targetCredentialRef belongs to a different occupancy.'
                    );
                }
                if ($lockedFence && $lockedFence->realm_id !== null && (int)$targetCred->realm_id !== (int)$lockedFence->realm_id) {
                    return $this->errorResult(
                        409,
                        'CROSS_TENANT_TARGET',
                        'targetCredentialRef realm does not match occupancy ownership.'
                    );
                }
                if ($targetOperationId !== null
                    && $targetOperationId !== ''
                    && (string)$targetCred->created_operation_id !== $targetOperationId
                ) {
                    return $this->errorResult(
                        409,
                        'TARGET_MISMATCH',
                        'targetCredentialRef does not belong to targetOperationId.'
                    );
                }
            }
        }

        return null;
    }

    /**
     * Discover affected clients from BOTH primary successful PPSK authentication
     * events (`mdu_ppsk_auth_events`) and supplementary open `radacct` sessions
     * while holding parent `mdu_revocation_operations` FOR UPDATE lock.
     */
    private function discoverOpenSessionsForRevocationLocked(Connection $conn, $lockedOp): int
    {
        $locator = TableRegistry::getTableLocator();
        $credsTable = $locator->get('MduCredentials');
        $radaccts = $locator->get('Radaccts');
        $targetsTable = $locator->get('MduRevocationTargets');

        if ($lockedOp->revocation_scope === 'CORRECTIVE_CREDENTIAL') {
            if (!empty($lockedOp->target_credential_ref)) {
                $creds = $credsTable->find()
                    ->where([
                        'occupancy_id' => $lockedOp->occupancy_id,
                        'credential_ref' => $lockedOp->target_credential_ref,
                    ])
                    ->all()
                    ->toList();
            } elseif (!empty($lockedOp->target_operation_id)) {
                $opsTable = $locator->get('MduPpskOperations');
                $targetOp = $opsTable->find()
                    ->where([
                        'operation_id' => $lockedOp->target_operation_id,
                        'occupancy_id' => $lockedOp->occupancy_id,
                    ])
                    ->first();
                $creds = $credsTable->find()
                    ->where([
                        'occupancy_id' => $lockedOp->occupancy_id,
                        'created_operation_id' => $lockedOp->target_operation_id,
                    ])
                    ->all()
                    ->toList();
                if ($creds === [] && $targetOp !== null && $targetOp->credential_id !== null) {
                    $linkedCred = $credsTable->find()
                        ->where([
                            'id' => (int)$targetOp->credential_id,
                            'occupancy_id' => $lockedOp->occupancy_id,
                        ])
                        ->first();
                    if ($linkedCred !== null) {
                        $creds[] = $linkedCred;
                    }
                }
            } else {
                return 0;
            }
        } else {
            $creds = $credsTable->find()
                ->where(['occupancy_id' => $lockedOp->occupancy_id])
                ->all()
                ->toList();
        }
        if ($creds === []) {
            return 0;
        }

        $usernamesToCredRef = [];
        $credRefs = [];
        foreach ($creds as $cred) {
            if ($cred->status === 'ACTIVE') {
                continue;
            }
            $usernamesToCredRef[$cred->username] = $cred->credential_ref;
            $credRefs[] = (string)$cred->credential_ref;
        }
        if ($usernamesToCredRef === []) {
            return 0;
        }

        $insertedOrEnriched = 0;

        $existingTargets = $targetsTable->find()
            ->where(['revocation_operation_id' => $lockedOp->operation_id])
            ->epilog('FOR UPDATE')
            ->all()
            ->toList();

        // 1. Primary source: successful PPSK authentication events (`mdu_ppsk_auth_events`).
        $placeholders = implode(', ', array_fill(0, count($credRefs), '?'));
        $authStmt = $conn->prepare(
            "SELECT id, credential_ref, username, callingstationid, nasidentifier, nasipaddress, calledstationid, authdate
             FROM mdu_ppsk_auth_events
             WHERE credential_ref IN ($placeholders)
               AND occupancy_id = ?
             ORDER BY id ASC"
        );
        $authStmt->execute(array_merge($credRefs, [(string)$lockedOp->occupancy_id]));
        $authRows = $authStmt->fetchAll('assoc');

        foreach ($authRows as $authRow) {
            $credRef = (string)$authRow['credential_ref'];
            $uname = (string)$authRow['username'];
            $normMac = $this->normalizeMacAddress((string)$authRow['callingstationid']);
            $nasIdent = (string)$authRow['nasidentifier'];
            $nasIp = (string)$authRow['nasipaddress'];
            $called = (string)$authRow['calledstationid'];

            $alreadyCovered = false;
            foreach ($existingTargets as $et) {
                if ((string)$et->username === $uname
                    && $this->normalizeMacAddress((string)$et->callingstationid) === $normMac
                    && (string)$et->nasidentifier === $nasIdent
                    && (string)$et->nasipaddress === $nasIp
                ) {
                    $alreadyCovered = true;
                    break;
                }
            }
            if ($alreadyCovered) {
                continue;
            }

            $authCorrelation = 'auth:' . sha1($credRef . '|' . $normMac . '|' . $nasIdent . '|' . $nasIp);
            $authEvidence = json_encode([
                'source' => 'mdu_ppsk_auth_events',
                'authEventId' => (int)$authRow['id'],
                'authDate' => (string)$authRow['authdate'],
            ]);
            $insAuth = $conn->prepare(
                "INSERT IGNORE INTO mdu_revocation_targets
                 (revocation_operation_id, target_correlation, occupancy_id, credential_ref, radacctid,
                  username, acctsessionid, acctuniqueid, callingstationid, calledstationid,
                  nasidentifier, nasipaddress, operator_name, delivery_method, enforcement_endpoint,
                  status, evidence_json, created, modified)
                 VALUES (?, ?, ?, ?, NULL, ?, '', '', ?, ?, ?, ?, '', 'RADIUS_COA', '', 'PENDING', ?, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))"
            );
            $insAuth->execute([
                $lockedOp->operation_id,
                $authCorrelation,
                $lockedOp->occupancy_id,
                $credRef,
                $uname,
                $normMac,
                $called,
                $nasIdent,
                $nasIp,
                $authEvidence,
            ]);
            if ($insAuth->rowCount() > 0) {
                $insertedOrEnriched++;
                $existingTargets[] = (object)[
                    'radacctid' => null,
                    'username' => $uname,
                    'callingstationid' => $normMac,
                    'nasidentifier' => $nasIdent,
                    'nasipaddress' => $nasIp,
                ];
            }
        }

        // 2. Optional supplementary accounting enrichment: attach radacct identifiers if an open session exists.
        $openSessions = $radaccts->find()
            ->where([
                'Radaccts.username IN' => array_keys($usernamesToCredRef),
                'Radaccts.acctstoptime IS' => null,
            ])
            ->all();

        $existingTargets = $targetsTable->find()
            ->where(['revocation_operation_id' => $lockedOp->operation_id])
            ->epilog('FOR UPDATE')
            ->all()
            ->toList();

        foreach ($openSessions as $session) {
            $normMac = $this->normalizeMacAddress((string)$session->callingstationid);
            $nasIdent = (string)$session->nasidentifier;
            $nasIp = (string)$session->nasipaddress;
            $uname = (string)$session->username;

            $alreadyTrackedRadacct = false;
            $matchedAuthTarget = null;
            foreach ($existingTargets as $et) {
                if ($et->radacctid !== null && (int)$et->radacctid === (int)$session->radacctid) {
                    $alreadyTrackedRadacct = true;
                    break;
                }
                if ($et->radacctid === null
                    && (string)$et->username === $uname
                    && $this->normalizeMacAddress((string)$et->callingstationid) === $normMac
                    && (string)$et->nasidentifier === $nasIdent
                    && (string)$et->nasipaddress === $nasIp
                ) {
                    $matchedAuthTarget = $et;
                    break;
                }
            }
            if ($alreadyTrackedRadacct) {
                continue;
            }

            if ($matchedAuthTarget !== null) {
                $matchedAuthTarget->radacctid = (int)$session->radacctid;
                $matchedAuthTarget->acctsessionid = (string)$session->acctsessionid;
                $matchedAuthTarget->acctuniqueid = (string)$session->acctuniqueid;
                $matchedAuthTarget->operator_name = (string)($session->operator_name ?? '');
                if ($matchedAuthTarget->status === 'CONFIRMED' || $matchedAuthTarget->status === 'WAITING_OFFLINE') {
                    $matchedAuthTarget->status = 'PENDING';
                    $matchedAuthTarget->evidence_invalidated = 1;
                    $matchedAuthTarget->evidence_revision = (int)$matchedAuthTarget->evidence_revision + 1;
                }
                $targetsTable->saveOrFail($matchedAuthTarget);
                $insertedOrEnriched++;
                continue;
            }

            $correlation = sprintf('radacct:%d:%s', (int)$session->radacctid, (string)$session->acctsessionid);
            $stmt = $conn->prepare(
                "INSERT IGNORE INTO mdu_revocation_targets
                 (revocation_operation_id, target_correlation, occupancy_id, credential_ref, radacctid,
                  username, acctsessionid, acctuniqueid, callingstationid, calledstationid,
                  nasidentifier, nasipaddress, operator_name, delivery_method, enforcement_endpoint,
                  status, created, modified)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'RADIUS_COA', '', 'PENDING', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))"
            );
            $stmt->execute([
                $lockedOp->operation_id,
                $correlation,
                $lockedOp->occupancy_id,
                $usernamesToCredRef[$uname] ?? null,
                (int)$session->radacctid,
                $uname,
                (string)$session->acctsessionid,
                (string)$session->acctuniqueid,
                $normMac,
                (string)$session->calledstationid,
                $nasIdent,
                $nasIp,
                (string)($session->operator_name ?? ''),
            ]);
            if ($stmt->rowCount() > 0) {
                $insertedOrEnriched++;
            }
        }

        return $insertedOrEnriched;
    }

    /**
     * Read-only accounting correlation for an auth-derived verify_only target.
     * Matches exact revoked username, MAC, and NAS identity, rejects sessions
     * that ended before authDate, and requires a single unambiguous closed session.
     *
     * @return array{radacctid:int,acctuniqueid:string,acctsessionid:string}|null
     */
    private function resolveVerifiedClosedSessionForVerifyOnly(array $targetArr): ?array
    {
        $username = (string)($targetArr['username'] ?? '');
        $normMac = $this->normalizeMacAddress((string)($targetArr['callingstationid'] ?? ''));
        $nasIdent = (string)($targetArr['nasidentifier'] ?? '');
        $nasIp = (string)($targetArr['nasipaddress'] ?? '');
        if ($username === '' || $normMac === '' || ($nasIdent === '' && $nasIp === '')) {
            return null;
        }

        $evidence = !empty($targetArr['evidence_json']) ? json_decode((string)$targetArr['evidence_json'], true) : null;
        $authDateStr = is_array($evidence) && !empty($evidence['authDate']) ? (string)$evidence['authDate'] : '';
        if ($authDateStr === '') {
            return null;
        }
        try {
            $authTime = new FrozenTime($authDateStr, new DateTimeZone('UTC'));
        } catch (Throwable $e) {
            return null;
        }

        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
        $rows = $radaccts->find()
            ->where(['Radaccts.username' => $username])
            ->all();

        $candidates = [];
        foreach ($rows as $row) {
            if ($this->normalizeMacAddress((string)$row->callingstationid) !== $normMac) {
                continue;
            }
            if ($nasIdent !== '' && (string)$row->nasidentifier !== $nasIdent) {
                continue;
            }
            if ($nasIp !== '' && (string)$row->nasipaddress !== $nasIp) {
                continue;
            }
            if ($row->acctstoptime === null) {
                // Any open session for this (username, MAC, AP) makes closed-session proof invalid/ambiguous.
                return null;
            }
            $stopTime = $row->acctstoptime instanceof FrozenTime
                ? $row->acctstoptime
                : new FrozenTime((string)$row->acctstoptime, new DateTimeZone('UTC'));
            if ($stopTime < $authTime) {
                continue;
            }
            if ($row->acctstarttime !== null) {
                $startTime = $row->acctstarttime instanceof FrozenTime
                    ? $row->acctstarttime
                    : new FrozenTime((string)$row->acctstarttime, new DateTimeZone('UTC'));
                if ($startTime < $authTime->subSeconds(5)) {
                    continue;
                }
            }
            $candidates[] = $row;
        }

        if (count($candidates) !== 1) {
            return null;
        }

        $match = $candidates[0];

        return [
            'radacctid' => (int)$match->radacctid,
            'acctuniqueid' => (string)$match->acctuniqueid,
            'acctsessionid' => (string)$match->acctsessionid,
        ];
    }

    private function isTargetMacUsingNewerReplacementCredential(Connection $conn, $lockedOp, $target): bool
    {
        $mac = $this->normalizeMacAddress((string)$target->callingstationid);
        if ($mac === '') {
            return false;
        }

        $stmt = $conn->prepare(
            "SELECT e.id
             FROM mdu_ppsk_auth_events e
             INNER JOIN mdu_credentials c ON c.credential_ref = e.credential_ref
             WHERE e.occupancy_id = ?
               AND e.callingstationid = ?
               AND e.credential_ref != ?
               AND c.status = 'ACTIVE'
             ORDER BY e.authdate DESC
             LIMIT 1"
        );
        $stmt->execute([
            (string)$lockedOp->occupancy_id,
            $mac,
            (string)($target->credential_ref ?? ''),
        ]);

        return $stmt->fetch('assoc') !== false;
    }

    private function normalizeMacAddress(string $mac): string
    {
        $upper = strtoupper(trim($mac));
        if (preg_match('/([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})/', $upper, $m) === 1) {
            return sprintf('%s-%s-%s-%s-%s-%s', $m[1], $m[2], $m[3], $m[4], $m[5], $m[6]);
        }

        return $upper;
    }

    private function isUsernameCurrentlyActiveCredential(string $username): bool
    {
        if ($username === '') {
            return false;
        }
        $count = TableRegistry::getTableLocator()->get('MduCredentials')->find()
            ->where(['username' => $username, 'status' => 'ACTIVE'])
            ->count();

        return $count > 0;
    }

    private function isClaimValid($revOp, string $workerId, int $claimGen, FrozenTime $now): bool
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

    private function appendError($revOp, string $error, FrozenTime $now): void
    {
        $revOp->last_error = $error;
        $history = [];
        if (!empty($revOp->error_history_json)) {
            $decoded = json_decode((string)$revOp->error_history_json, true);
            if (is_array($decoded)) {
                $history = $decoded;
            }
        }
        $history[] = [
            'at' => $now->setTimezone('UTC')->format('Y-m-d\TH:i:s.u\Z'),
            'phase' => $revOp->phase,
            'error' => $error,
        ];
        if (count($history) > 50) {
            $history = array_slice($history, -50);
        }
        $revOp->error_history_json = json_encode($history);
    }

    private function computeBackoffSeconds(int $retryCount): int
    {
        $table = Configure::read('Mdu.revocation.retryBackoffSeconds', [5, 15, 30, 60, 120]);
        if (!is_array($table) || $table === []) {
            return 15;
        }
        $idx = min(max(0, $retryCount - 1), count($table) - 1);

        return max(1, (int)$table[$idx]);
    }

    private function parseRevokePayload(array $payload): array
    {
        $operationId = trim((string)($payload['operationId'] ?? ''));
        $occupancyId = trim((string)($payload['occupancyId'] ?? ''));
        $accessGeneration = $payload['accessGeneration'] ?? null;
        $scope = strtoupper(trim((string)($payload['scope'] ?? 'TERMINAL_OCCUPANCY')));
        $targetCredentialRef = isset($payload['targetCredentialRef']) ? trim((string)$payload['targetCredentialRef']) : null;
        $targetOperationId = isset($payload['targetOperationId']) ? trim((string)$payload['targetOperationId']) : null;
        $reason = trim((string)($payload['reason'] ?? ''));

        if ($operationId === '' || strlen($operationId) > 128) {
            return ['valid' => false, 'errorCode' => 'INVALID_OPERATION_ID', 'message' => 'operationId is required (max 128 chars).'];
        }
        if ($occupancyId === '' || strlen($occupancyId) > 128) {
            return ['valid' => false, 'errorCode' => 'INVALID_OCCUPANCY_ID', 'message' => 'occupancyId is required (max 128 chars).'];
        }
        if (!is_numeric($accessGeneration) || (int)$accessGeneration < 1) {
            return ['valid' => false, 'errorCode' => 'INVALID_ACCESS_GENERATION', 'message' => 'accessGeneration must be a positive integer.'];
        }
        if (!in_array($scope, ['TERMINAL_OCCUPANCY', 'CORRECTIVE_CREDENTIAL'], true)) {
            return ['valid' => false, 'errorCode' => 'INVALID_REVOCATION_SCOPE', 'message' => 'scope must be TERMINAL_OCCUPANCY or CORRECTIVE_CREDENTIAL.'];
        }
        if ($scope === 'CORRECTIVE_CREDENTIAL' && ($targetCredentialRef === null || $targetCredentialRef === '') && ($targetOperationId === null || $targetOperationId === '')) {
            return [
                'valid' => false,
                'errorCode' => 'MISSING_CORRECTIVE_TARGET',
                'message' => 'CORRECTIVE_CREDENTIAL revocation requires targetCredentialRef or targetOperationId.',
            ];
        }

        return [
            'valid' => true,
            'data' => [
                'operationId' => $operationId,
                'occupancyId' => $occupancyId,
                'accessGeneration' => (int)$accessGeneration,
                'scope' => $scope,
                'targetCredentialRef' => $targetCredentialRef !== '' ? $targetCredentialRef : null,
                'targetOperationId' => $targetOperationId !== '' ? $targetOperationId : null,
                'reason' => $reason,
            ],
        ];
    }

    private function errorResult(int $status, string $errorCode, string $message): array
    {
        return [
            'status' => $status,
            'body' => [
                'success' => false,
                'logicalResult' => $status === 409 ? 'CONFLICT' : 'REJECTED',
                'errorCode' => $errorCode,
                'message' => $message,
            ],
        ];
    }
}
