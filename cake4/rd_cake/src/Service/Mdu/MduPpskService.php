<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Core\Configure;
use Cake\Database\Connection;
use Cake\Datasource\ConnectionManager;
use Cake\I18n\FrozenTime;
use Cake\ORM\TableRegistry;
use Cake\Utility\Text;
use DateTimeZone;
use Throwable;

/**
 * Core domain service for MDU occupancy-scoped PPSK lifecycle:
 * - Idempotent atomic create/ensure-active (MDU-RAD-01..05, 09)
 * - Authorized replacement (MDU-RAD-02, 06)
 * - Read-only operation reconciliation/status (MDU-RAD-07)
 * - Active-only secret retrieval (MDU-RAD-08)
 */
class MduPpskService
{
    private MduSecretCipher $cipher;
    private MduDatabaseClock $clock;
    private MduOccupancyFenceManager $fenceManager;
    private MduCredentialLifecycle $credentialLifecycle;
    private MduLifecycleStatusFormatter $statusFormatter;
    private MduLifecycleTransitions $transitions;

    public function __construct(
        ?MduSecretCipher $cipher = null,
        ?callable $clockProvider = null,
        ?MduDatabaseClock $clock = null,
        ?MduOccupancyFenceManager $fenceManager = null,
        ?MduCredentialLifecycle $credentialLifecycle = null,
        ?MduLifecycleStatusFormatter $statusFormatter = null,
        ?MduLifecycleTransitions $transitions = null
    ) {
        $this->cipher = $cipher ?? new MduSecretCipher();
        $this->clock = $clock ?? new MduDatabaseClock($clockProvider);
        $this->fenceManager = $fenceManager ?? new MduOccupancyFenceManager();
        $this->credentialLifecycle = $credentialLifecycle ?? new MduCredentialLifecycle();
        $this->statusFormatter = $statusFormatter ?? new MduLifecycleStatusFormatter();
        $this->transitions = $transitions ?? new MduLifecycleTransitions();
    }

    /**
     * Atomically create or confirm an active occupancy PPSK credential.
     *
     * @return array{status:int,body:array}
     */
    public function ensureActive(array $payload, ?array $clientContext = null): array
    {
        return $this->executeCredentialMutation('ENSURE_ACTIVE', $payload, $clientContext);
    }

    /**
     * Atomically replace an active credential for a non-revoked eligible occupancy.
     *
     * @return array{status:int,body:array}
     */
    public function replace(array $payload, ?array $clientContext = null): array
    {
        return $this->executeCredentialMutation('REPLACE', $payload, $clientContext);
    }

    /**
     * Read-only lookup of operation outcome/evidence and separate current credential/fence status.
     * Never creates, reactivates, or mutates credentials and never discloses plaintext PPSKs.
     *
     * @return array{status:int,body:array}
     */
    public function getOperationStatus(string $operationId, array $options = [], ?array $clientContext = null): array
    {
        $operationId = trim($operationId);
        if ($operationId === '') {
            return $this->errorResult(400, 'INVALID_REQUEST', 'operationId is required.');
        }

        $locator = TableRegistry::getTableLocator();
        $opsTable = $locator->get('MduPpskOperations');
        $revTable = $locator->get('MduRevocationOperations');
        $auth = new MduServiceAuth();

        $op = $opsTable->find()->where(['MduPpskOperations.operation_id' => $operationId])->first();
        if ($op) {
            if ($clientContext !== null) {
                $scopeErr = $auth->checkHistoricalTenantScope(
                    $clientContext,
                    (int)$op->realm_id,
                    $op->cloud_id !== null ? (int)$op->cloud_id : null
                );
                if ($scopeErr !== null) {
                    return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                }
            }

            return [
                'status' => 200,
                'body' => $this->formatPpskOperationResponse($op),
            ];
        }

        $revOp = $revTable->find()
            ->where(['MduRevocationOperations.operation_id' => $operationId])
            ->contain(['MduRevocationTargets'])
            ->first();
        if ($revOp) {
            $includeDiagnostics = !empty($options['diagnostics']);
            $fence = $locator->get('MduOccupancyFences')->find()
                ->where(['occupancy_id' => $revOp->occupancy_id])
                ->first();
            if ($clientContext !== null) {
                $scopeErr = $auth->checkHistoricalTenantScope(
                    $clientContext,
                    ($fence && $fence->realm_id !== null) ? (int)$fence->realm_id : null,
                    ($fence && $fence->cloud_id !== null) ? (int)$fence->cloud_id : null
                );
                if ($scopeErr !== null) {
                    return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                }
            }

            return [
                'status' => 200,
                'body' => $this->statusFormatter->formatRevocationStatusResponse($revOp, $fence, $includeDiagnostics),
            ];
        }

        // Missing record is not proof of absence or success (MDU-RAD-07).
        $body = [
            'success' => false,
            'operationId' => $operationId,
            'operationFound' => false,
            'logicalResult' => 'NOT_FOUND_UNCONFIRMED',
            'authoritativeAbsence' => false,
            'message' => 'Operation record not found; missing evidence is not proof of absence or success.',
        ];

        $occupancyId = trim((string)($options['occupancyId'] ?? ''));
        if ($occupancyId !== '') {
            $fence = $locator->get('MduOccupancyFences')->find()
                ->where(['occupancy_id' => $occupancyId])
                ->first();

            if ($clientContext !== null) {
                $scopeErr = $auth->checkHistoricalTenantScope(
                    $clientContext,
                    ($fence && $fence->realm_id !== null) ? (int)$fence->realm_id : null,
                    ($fence && $fence->cloud_id !== null) ? (int)$fence->cloud_id : null
                );
                if ($scopeErr !== null) {
                    return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
                }
            }

            $body['currentStatus'] = $this->readCurrentOccupancyStatus($occupancyId, $fence);
        }

        return [
            'status' => 404,
            'body' => $body,
        ];
    }

    /**
     * Retrieve plaintext PPSK only when the credential and occupancy fence are currently active/authorized.
     *
     * @return array{status:int,body:array}
     */
    public function getCredentialSecret(string $credentialRef, ?array $clientContext = null): array
    {
        $credentialRef = trim($credentialRef);
        if ($credentialRef === '') {
            return $this->errorResult(400, 'INVALID_REQUEST', 'credentialRef is required.');
        }

        $locator = TableRegistry::getTableLocator();
        $cred = $locator->get('MduCredentials')->find()
            ->where(['MduCredentials.credential_ref' => $credentialRef])
            ->contain(['PermanentUsers', 'Realms'])
            ->first();

        if (!$cred) {
            return $this->errorResult(404, 'CREDENTIAL_NOT_FOUND', 'Credential reference was not found.');
        }

        if ($clientContext !== null) {
            $scopeErr = (new MduServiceAuth())->checkTenantScope(
                $clientContext,
                (int)$cred->realm_id,
                $cred->realm ? (int)$cred->realm->cloud_id : null
            );
            if ($scopeErr !== null) {
                return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
            }
        }

        $fence = $locator->get('MduOccupancyFences')->find()
            ->where(['occupancy_id' => $cred->occupancy_id])
            ->first();

        $puActive = $cred->permanent_user && (int)$cred->permanent_user->active === 1;
        $fenceAuthorized = $fence && $fence->authorization_state === 'AUTHORIZED';

        if ($cred->status !== 'ACTIVE' || !$puActive || !$fenceAuthorized || $cred->ppsk_ciphertext === '') {
            return $this->errorResult(
                409,
                'CREDENTIAL_NOT_ACTIVE',
                'Credential is disabled or revoked and its secret cannot be disclosed.'
            );
        }

        $aad = $cred->credential_ref . '|' . $cred->occupancy_id;
        $ppsk = $this->cipher->decrypt($cred->ppsk_ciphertext, $cred->ppsk_iv, $cred->ppsk_tag, $aad);

        return [
            'status' => 200,
            'body' => [
                'success' => true,
                'credentialRef' => $cred->credential_ref,
                'occupancyId' => $cred->occupancy_id,
                'accessGeneration' => (int)$cred->access_generation,
                'realmId' => (int)$cred->realm_id,
                'vlan' => (int)$cred->vlan,
                'ppsk' => $ppsk,
            ],
        ];
    }

    public function readCurrentOccupancyStatus(string $occupancyId, $fence = null): array
    {
        return $this->statusFormatter->readCurrentOccupancyStatus($occupancyId, $fence);
    }

    /**
     * Orchestrate occupancy-scoped PPSK provisioning or replacement within a bounded
     * retryable transaction, keeping all transaction ownership explicit in one place.
     *
     * @return array{status:int,body:array}
     */
    private function executeCredentialMutation(string $operationType, array $payload, ?array $clientContext): array
    {
        $prep = $this->prepareCredentialMutation($operationType, $payload, $clientContext);
        if (!$prep['ok']) {
            return $prep['response'];
        }

        $input = $prep['input'];
        $realm = $prep['realm'];
        $realmVlan = $prep['realmVlan'];
        $intentHash = $prep['intentHash'];

        /** @var Connection $conn */
        $conn = ConnectionManager::get('default');
        $locator = TableRegistry::getTableLocator();
        $opsTable = $locator->get('MduPpskOperations');
        $fencesTable = $locator->get('MduOccupancyFences');
        $credsTable = $locator->get('MduCredentials');

        for ($attempt = 1; $attempt <= 3; $attempt++) {
            $conn->begin();
            try {
                $locked = $this->lockMutationResources($conn, $locator, $input, $realm);
                if ($locked['outcome'] === 'ROLLBACK_AND_RESPOND') {
                    $conn->rollback();

                    return $locked['response'];
                }
                if ($locked['outcome'] === 'HANDLE_EXISTING_OPERATION') {
                    return $this->handleExistingOperation($conn, $locked['existingOp'], $intentHash, $clientContext);
                }
                $realm = $locked['realm'];
                $realmVlan = $locked['realmVlan'];
                $fence = $locked['fence'];

                $authoritativeNow = $this->authoritativeNow($conn);

                $guardOutcome = $this->validateLockedLifecycleGuards(
                    $locator,
                    $input,
                    $realm,
                    $fence,
                    $authoritativeNow,
                    $clientContext
                );
                if ($guardOutcome['outcome'] === 'ROLLBACK_AND_RESPOND') {
                    $conn->rollback();

                    return $guardOutcome['response'];
                }
                if ($guardOutcome['outcome'] === 'RECORD_FAILURE_AND_COMMIT') {
                    return $this->recordFailureAndCommit(
                        $conn,
                        $opsTable,
                        $operationType,
                        $input,
                        $realm,
                        $realmVlan,
                        $intentHash,
                        $authoritativeNow,
                        $guardOutcome['logicalResult'],
                        $guardOutcome['httpStatus'],
                        $guardOutcome['errorCode'],
                        $guardOutcome['errorMessage']
                    );
                }

                $activeResult = $this->handleExistingActiveCredential(
                    $locator,
                    $operationType,
                    $input,
                    $realm,
                    $realmVlan,
                    $fence,
                    $intentHash,
                    $authoritativeNow
                );
                if ($activeResult['outcome'] === 'COMMIT_EXISTING_CREDENTIAL') {
                    $conn->commit();
                    $body = $this->formatPpskOperationResponse($activeResult['op'], $fence, $activeResult['credEntity']);
                    $body['existingCredential'] = true;

                    return ['status' => 200, 'body' => $body];
                }
                if ($activeResult['outcome'] === 'RECORD_FAILURE_AND_COMMIT') {
                    return $this->recordFailureAndCommit(
                        $conn,
                        $opsTable,
                        $operationType,
                        $input,
                        $realm,
                        $realmVlan,
                        $intentHash,
                        $authoritativeNow,
                        $activeResult['logicalResult'],
                        $activeResult['httpStatus'],
                        $activeResult['errorCode'],
                        $activeResult['errorMessage']
                    );
                }
                $existingActiveCred = $activeResult['existingActiveCred'];

                $uniquenessOutcome = $this->validateCredentialUniqueness($locator, $input, $realm);
                if ($uniquenessOutcome !== null) {
                    return $this->recordFailureAndCommit(
                        $conn,
                        $opsTable,
                        $operationType,
                        $input,
                        $realm,
                        $realmVlan,
                        $intentHash,
                        $authoritativeNow,
                        $uniquenessOutcome['logicalResult'],
                        $uniquenessOutcome['httpStatus'],
                        $uniquenessOutcome['errorCode'],
                        $uniquenessOutcome['errorMessage']
                    );
                }

                $replacement = $this->prepareCredentialReplacement(
                    $locator,
                    $operationType,
                    $input,
                    $fence,
                    $existingActiveCred,
                    $authoritativeNow
                );

                $persisted = $this->persistNewCredential(
                    $locator,
                    $operationType,
                    $input,
                    $realm,
                    $realmVlan,
                    $fence,
                    $intentHash,
                    $authoritativeNow,
                    $replacement['replacedCredRef']
                );

                $finalized = $this->finalizeCredentialMutation(
                    $conn,
                    $opsTable,
                    $input,
                    $persisted['op'],
                    $persisted['credEntity'],
                    $replacement['replacedCredRef'],
                    $replacement['cleanupRevocationOpId']
                );
                if ($finalized['outcome'] === 'DEADLINE_FAILURE') {
                    $conn->rollback();

                    return $this->recordDeadlineFailureSeparateTx(
                        $conn,
                        $opsTable,
                        $fencesTable,
                        $operationType,
                        $input,
                        $realm,
                        $realmVlan,
                        $intentHash,
                        $finalized['finalNow'],
                        $finalized['message']
                    );
                }

                $op = $finalized['op'];
                $finalNow = $finalized['finalNow'];
                $conn->commit();

                $postCommitVerifier = Configure::read('Mdu.ppsk.postCommitVerifier');
                if (is_callable($postCommitVerifier) && !$postCommitVerifier($input['operationId'], $input, $conn)) {
                    return $this->reconcileUncertainCommit(
                        $conn,
                        $locator,
                        $opsTable,
                        $fencesTable,
                        $credsTable,
                        $input['operationId'],
                        $input['occupancyId'],
                        (int)$persisted['credEntity']->id,
                        $finalNow
                    );
                }

                $body = $this->formatPpskOperationResponse($op, $persisted['fence'], $persisted['credEntity']);
                if ($replacement['cleanupRevocationOpId'] !== null) {
                    $body['priorCredentialCleanupOperationId'] = $replacement['cleanupRevocationOpId'];
                }

                return ['status' => 201, 'body' => $body];
            } catch (Throwable $e) {
                if ($conn->inTransaction()) {
                    $conn->rollback();
                }
                if ($e->getMessage() === 'AUTHORITATIVE_TIME_UNAVAILABLE') {
                    return $this->errorResult(
                        503,
                        'AUTHORITATIVE_TIME_UNAVAILABLE',
                        'Authoritative database UTC time could not be obtained; failing closed.'
                    );
                }
                if ($this->isUniqueConstraintViolation($e, 'uk_mdu_op_id')) {
                    $raced = $opsTable->find()->where(['operation_id' => $input['operationId']])->first();
                    if ($raced) {
                        return $this->handleExistingOperation(null, $raced, $intentHash, $clientContext);
                    }
                }
                if ($attempt < 3 && $this->isTransientSerializationException($e)) {
                    continue;
                }
                if (str_contains(strtolower($e->getMessage()), 'commit')) {
                    return $this->reconcileUncertainCommit(
                        $conn,
                        $locator,
                        $opsTable,
                        $fencesTable,
                        $credsTable,
                        $input['operationId'],
                        $input['occupancyId'],
                        null,
                        null
                    );
                }
                throw $e;
            }
        }

        throw new \LogicException('Unreachable PPSK mutation retry state.');
    }

    /**
     * Parse payload, resolve initial Realm/VLAN, verify tenant scope, and compute intent hash.
     */
    private function prepareCredentialMutation(string $operationType, array $payload, ?array $clientContext): array
    {
        $parsed = $this->parseMutationPayload($operationType, $payload);
        if (!$parsed['valid']) {
            return ['ok' => false, 'response' => $this->errorResult(400, $parsed['errorCode'], $parsed['message'])];
        }
        $input = $parsed['data'];

        $locator = TableRegistry::getTableLocator();
        $realm = $this->resolveRealm($locator->get('Realms'), $input['realmId'], $input['realmName']);
        if (!$realm) {
            return ['ok' => false, 'response' => $this->errorResult(422, 'REALM_NOT_FOUND', 'Target realm does not exist.')];
        }

        if ($clientContext !== null) {
            $scopeErr = (new MduServiceAuth())->checkTenantScope(
                $clientContext,
                (int)$realm->id,
                $realm->cloud_id !== null ? (int)$realm->cloud_id : null
            );
            if ($scopeErr !== null) {
                return ['ok' => false, 'response' => $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message'])];
            }
        }

        $realmVlan = $this->resolveRealmVlan($locator->get('RealmVlans'), (int)$realm->id, $input['realmVlanId'], $input['vlan']);
        if (!$realmVlan) {
            return ['ok' => false, 'response' => $this->errorResult(422, 'VLAN_NOT_FOUND', 'Target apartment VLAN does not exist in realm.')];
        }

        $intentHash = $this->buildIntentHash($operationType, $input, (int)$realm->id, (int)$realmVlan->id, (int)$realmVlan->vlan);

        return [
            'ok' => true,
            'input' => $input,
            'realm' => $realm,
            'realmVlan' => $realmVlan,
            'intentHash' => $intentHash,
        ];
    }

    /**
     * Acquire Cloud -> Realm -> Operation -> Occupancy Fence locks in canonical order
     * and handle idempotent operation replays before or after fence acquisition.
     */
    private function lockMutationResources(Connection $conn, $locator, array $input, $realm): array
    {
        $realmsTable = $locator->get('Realms');
        $realmVlansTable = $locator->get('RealmVlans');
        $opsTable = $locator->get('MduPpskOperations');
        $fencesTable = $locator->get('MduOccupancyFences');

        if ($realm->cloud_id !== null) {
            $lockedCloud = $locator->get('Clouds')->find()
                ->where(['Clouds.id' => (int)$realm->cloud_id])
                ->epilog('FOR UPDATE')
                ->first();
            if (!$lockedCloud) {
                return ['outcome' => 'ROLLBACK_AND_RESPOND', 'response' => $this->errorResult(422, 'REALM_NOT_FOUND', 'Target realm parent cloud no longer exists.')];
            }
        }

        $lockedRealm = $realmsTable->find()
            ->where(['Realms.id' => (int)$realm->id])
            ->epilog('FOR UPDATE')
            ->first();
        if (!$lockedRealm) {
            return ['outcome' => 'ROLLBACK_AND_RESPOND', 'response' => $this->errorResult(422, 'REALM_NOT_FOUND', 'Target realm does not exist.')];
        }

        $lockedVlan = $this->resolveRealmVlan($realmVlansTable, (int)$lockedRealm->id, $input['realmVlanId'], $input['vlan']);
        if (!$lockedVlan) {
            return ['outcome' => 'ROLLBACK_AND_RESPOND', 'response' => $this->errorResult(422, 'VLAN_NOT_FOUND', 'Target apartment VLAN does not exist in realm.')];
        }

        $this->acquireOccupancyFenceLock($conn, $input['occupancyId']);
        $fence = $fencesTable->find()
            ->where(['occupancy_id' => $input['occupancyId']])
            ->epilog('FOR UPDATE')
            ->first();

        // Canonical lock order: Occupancy Fence -> Revocation Operation -> Provisioning Operation.
        $this->findCorrectiveFenceForOperation(
            $locator->get('MduRevocationOperations'),
            $input['occupancyId'],
            $input['operationId']
        );

        $existingOpAfterLock = $this->findOperationForUpdate($opsTable, $input['operationId']);
        if ($existingOpAfterLock !== null) {
            return ['outcome' => 'HANDLE_EXISTING_OPERATION', 'existingOp' => $existingOpAfterLock];
        }

        return [
            'outcome' => 'CONTINUE',
            'realm' => $lockedRealm,
            'realmVlan' => $lockedVlan,
            'fence' => $fence,
        ];
    }

    /**
     * Validate occupancy ownership, terminal revocation, generation/version fencing,
     * gateway policy evidence, creation deadline, and unresolved operations under lock.
     */
    private function validateLockedLifecycleGuards(
        $locator,
        array $input,
        $realm,
        $fence,
        FrozenTime $authoritativeNow,
        ?array $clientContext
    ): array {
        $opsTable = $locator->get('MduPpskOperations');
        $revTable = $locator->get('MduRevocationOperations');

        if ($fence->realm_id !== null || $fence->cloud_id !== null) {
            if ($clientContext !== null) {
                $scopeErr = (new MduServiceAuth())->checkHistoricalTenantScope(
                    $clientContext,
                    $fence->realm_id !== null ? (int)$fence->realm_id : null,
                    $fence->cloud_id !== null ? (int)$fence->cloud_id : null
                );
                if ($scopeErr !== null) {
                    return [
                        'outcome' => 'ROLLBACK_AND_RESPOND',
                        'response' => $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']),
                    ];
                }
            }

            if ($fence->cloud_id !== null
                && ($realm->cloud_id === null || (int)$fence->cloud_id !== (int)$realm->cloud_id)
            ) {
                return [
                    'outcome' => 'ROLLBACK_AND_RESPOND',
                    'response' => $this->errorResult(
                        409,
                        'OCCUPANCY_CLOUD_CONFLICT',
                        'Requested cloud does not match the existing occupancy ownership.'
                    ),
                ];
            }

            if ($fence->realm_id !== null && (int)$fence->realm_id !== (int)$realm->id) {
                return [
                    'outcome' => 'ROLLBACK_AND_RESPOND',
                    'response' => $this->errorResult(
                        409,
                        'OCCUPANCY_REALM_CONFLICT',
                        'Requested realm does not match the existing occupancy ownership.'
                    ),
                ];
            }
        }

        if ($fence->authorization_state === MduLifecycleStates::OCCUPANCY_REVOKED) {
            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 409,
                'errorCode' => 'OCCUPANCY_REVOKED',
                'errorMessage' => 'Occupancy authorization has been terminally revoked.',
            ];
        }

        if ($fence->authorization_state === MduLifecycleStates::OCCUPANCY_AUTHORIZED
            && $input['accessGeneration'] < (int)$fence->access_generation
        ) {
            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 409,
                'errorCode' => 'STALE_GENERATION',
                'errorMessage' => 'Incoming accessGeneration is older than the current occupancy fence generation.',
            ];
        }

        if ($fence->latest_resource_version !== null && $input['billingResourceVersion'] < (int)$fence->latest_resource_version) {
            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 409,
                'errorCode' => 'SUPERSEDED_AUTHORIZATION',
                'errorMessage' => 'Billing resourceVersion has been superseded by a newer effective authorization.',
            ];
        }
        if ($input['knownSupersedingResourceVersion'] !== null
            && $input['billingResourceVersion'] < $input['knownSupersedingResourceVersion']
        ) {
            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 409,
                'errorCode' => 'SUPERSEDED_AUTHORIZATION',
                'errorMessage' => 'Billing resourceVersion is superseded by knownSupersedingResourceVersion.',
            ];
        }

        $correctiveFence = $this->findCorrectiveFenceForOperation(
            $revTable,
            $input['occupancyId'],
            $input['operationId']
        );
        if ($correctiveFence !== null) {
            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 409,
                'errorCode' => 'CORRECTIVELY_REVOKED',
                'errorMessage' => 'Operation was fenced by corrective revocation ' . $correctiveFence->operation_id . '.',
            ];
        }

        if (!$input['gatewayApplied'] || !$input['isolationVerified']) {
            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 422,
                'errorCode' => 'GATEWAY_POLICY_UNCONFIRMED',
                'errorMessage' => 'Confirmed applied gateway policy and verified isolation evidence are required before PPSK creation.',
            ];
        }

        if ($input['accessValidUntil'] === null) {
            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_DEFINITIVE_FAILURE,
                'httpStatus' => 422,
                'errorCode' => 'INVALID_DEADLINE',
                'errorMessage' => 'accessValidUntil timestamp is invalid.',
            ];
        }
        if ($authoritativeNow >= $input['accessValidUntil']) {
            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_DEFINITIVE_FAILURE,
                'httpStatus' => 422,
                'errorCode' => 'CREATION_DEADLINE_EXPIRED',
                'errorMessage' => 'Initial credential creation authorization deadline (accessValidUntil) has expired.',
            ];
        }

        $pendingUnknown = $opsTable->find()
            ->where([
                'occupancy_id' => $input['occupancyId'],
                'logical_result' => MduLifecycleStates::PPSK_RESULT_PENDING_UNKNOWN,
                'operation_id !=' => $input['operationId'],
            ])
            ->epilog('LOCK IN SHARE MODE')
            ->first();
        if ($pendingUnknown) {
            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 409,
                'errorCode' => 'PENDING_OPERATION_IN_FLIGHT',
                'errorMessage' => 'Cannot start a new credential operation while an uncertain operation exists for this occupancy.',
            ];
        }

        $unresolvedRevocation = $revTable->find()
            ->where([
                'occupancy_id' => $input['occupancyId'],
                'aggregate_status !=' => MduLifecycleStates::REVOCATION_AGG_COMPLETED,
            ])
            ->epilog('LOCK IN SHARE MODE')
            ->first();
        if ($unresolvedRevocation) {
            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 409,
                'errorCode' => 'REVOCATION_UNRESOLVED',
                'errorMessage' => 'Unresolved revocation/corrective enforcement must complete before provisioning.',
            ];
        }

        return ['outcome' => 'CONTINUE'];
    }

    /**
     * Lock and evaluate any existing active credential for ENSURE_ACTIVE compatibility or REPLACE.
     */
    private function handleExistingActiveCredential(
        $locator,
        string $operationType,
        array $input,
        $realm,
        $realmVlan,
        $fence,
        string $intentHash,
        FrozenTime $authoritativeNow
    ): array {
        $opsTable = $locator->get('MduPpskOperations');
        $fencesTable = $locator->get('MduOccupancyFences');
        $credsTable = $locator->get('MduCredentials');

        $existingActiveCred = $credsTable->find()
            ->where(['occupancy_id' => $input['occupancyId'], 'status' => MduLifecycleStates::CREDENTIAL_ACTIVE])
            ->epilog('FOR UPDATE')
            ->first();

        if ($operationType === 'ENSURE_ACTIVE' && $existingActiveCred) {
            $suppliedPpskHmac = $this->cipher->hmac($input['ppsk']);
            $origOp = $opsTable->find()
                ->where(['operation_id' => $existingActiveCred->created_operation_id])
                ->first();
            $compatibleBinding = (int)$existingActiveCred->realm_id === (int)$realm->id
                && (int)$existingActiveCred->realm_vlan_id === (int)$realmVlan->id
                && (string)$existingActiveCred->username === $input['username']
                && hash_equals((string)$existingActiveCred->ppsk_hmac, $suppliedPpskHmac)
                && $origOp !== null
                && $origOp->logical_result === MduLifecycleStates::PPSK_RESULT_SUCCEEDED;

            if ($compatibleBinding) {
                $op = $this->persistOperationRecord($opsTable, [
                    'operation_id' => $input['operationId'],
                    'operation_type' => $operationType,
                    'occupancy_id' => $input['occupancyId'],
                    'access_generation' => $input['accessGeneration'],
                    'cloud_id' => $realm->cloud_id !== null ? (int)$realm->cloud_id : null,
                    'realm_id' => (int)$realm->id,
                    'realm_vlan_id' => (int)$realmVlan->id,
                    'vlan' => (int)$realmVlan->vlan,
                    'billing_resource_version' => $input['billingResourceVersion'],
                    'access_valid_until' => $input['accessValidUntil'],
                    'gateway_policy_ref' => $input['gatewayPolicyRef'],
                    'gateway_applied_at' => $input['gatewayAppliedAt'],
                    'gateway_evidence_hash' => $input['gatewayEvidenceHash'],
                    'request_intent_hash' => $intentHash,
                    'logical_result' => MduLifecycleStates::PPSK_RESULT_SUCCEEDED,
                    'http_status' => 200,
                    'credential_id' => (int)$existingActiveCred->id,
                    'credential_ref' => $existingActiveCred->credential_ref,
                    'committed_at' => $authoritativeNow,
                    'evidence_json' => json_encode([
                        'existingCredentialReturned' => true,
                        'originalCreationOperationId' => $existingActiveCred->created_operation_id,
                        'username' => $existingActiveCred->username,
                        'authoritativeCommitTime' => $this->formatTime($authoritativeNow),
                        'gatewayPolicyRef' => $input['gatewayPolicyRef'],
                        'gatewayAppliedAt' => $this->formatTime($input['gatewayAppliedAt']),
                        'isolationVerified' => true,
                    ]),
                ]);

                $this->transitions->updateAuthorizedOccupancy(
                    $fence,
                    $input['accessGeneration'],
                    $input['billingResourceVersion']
                );
                $fencesTable->saveOrFail($fence);

                return [
                    'outcome' => 'COMMIT_EXISTING_CREDENTIAL',
                    'op' => $op,
                    'credEntity' => $existingActiveCred,
                ];
            }

            return [
                'outcome' => 'RECORD_FAILURE_AND_COMMIT',
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 409,
                'errorCode' => 'CREDENTIAL_ALREADY_EXISTS_CONFLICT',
                'errorMessage' => 'An active credential with a different binding or credential identity already exists for this occupancy.',
            ];
        }

        return ['outcome' => 'CONTINUE', 'existingActiveCred' => $existingActiveCred];
    }

    /**
     * Validate username non-reuse, realm PPSK uniqueness, and absence of default-key collisions.
     */
    private function validateCredentialUniqueness($locator, array $input, $realm): ?array
    {
        $credsTable = $locator->get('MduCredentials');
        $puTable = $locator->get('PermanentUsers');

        $existingCredUsername = $credsTable->find()
            ->where(['username' => $input['username']])
            ->epilog('FOR UPDATE')
            ->first();
        $existingPuUsername = $puTable->find()
            ->where(['PermanentUsers.username' => $input['username']])
            ->epilog('FOR UPDATE')
            ->first();
        if ($existingCredUsername || $existingPuUsername) {
            return [
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 409,
                'errorCode' => 'USERNAME_CONFLICT',
                'errorMessage' => 'Supplied username is already in use or was previously bound to another credential; supply a unique username per credential.',
            ];
        }

        $ppskConflict = $puTable->find()
            ->where([
                'PermanentUsers.realm_id' => (int)$realm->id,
                'PermanentUsers.ppsk' => $input['ppsk'],
            ])
            ->epilog('FOR UPDATE')
            ->first();
        if ($ppskConflict) {
            return [
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 409,
                'errorCode' => 'PPSK_CONFLICT',
                'errorMessage' => 'Supplied PPSK collides with an existing credential in this realm.',
            ];
        }

        if ($this->collidesWithRealmDefaultKey($locator, (int)$realm->id, $input['ppsk'])) {
            return [
                'logicalResult' => MduLifecycleStates::PPSK_RESULT_REJECTED,
                'httpStatus' => 422,
                'errorCode' => 'INVALID_PPSK',
                'errorMessage' => 'Supplied PPSK cannot match a dynamic client default fallback key.',
            ];
        }

        return null;
    }

    /**
     * Disable the prior active credential on REPLACE and create its scoped corrective revocation.
     *
     * @return array{replacedCredRef:?string,cleanupRevocationOpId:?string}
     */
    private function prepareCredentialReplacement(
        $locator,
        string $operationType,
        array $input,
        $fence,
        $existingActiveCred,
        FrozenTime $authoritativeNow
    ): array {
        if ($operationType !== 'REPLACE' || !$existingActiveCred) {
            return ['replacedCredRef' => null, 'cleanupRevocationOpId' => null];
        }

        $fencesTable = $locator->get('MduOccupancyFences');
        $revTable = $locator->get('MduRevocationOperations');

        $this->disableCredentialEntity($locator, $existingActiveCred, $input['operationId'], $authoritativeNow, 'terminated');
        $fence->active_credential_id = null;
        $fencesTable->saveOrFail($fence);

        $cleanupOpId = 'replace-cleanup:' . $input['operationId'];
        $cleanupIntentHash = $this->cipher->canonicalHash([
            'occupancyId' => $input['occupancyId'],
            'accessGeneration' => $input['accessGeneration'],
            'scope' => MduLifecycleStates::REVOCATION_SCOPE_CORRECTIVE,
            'targetCredentialRef' => $existingActiveCred->credential_ref,
            'targetOperationId' => null,
        ]);
        $revOpEntity = $revTable->newEntity([
            'operation_id' => $cleanupOpId,
            'occupancy_id' => $input['occupancyId'],
            'access_generation' => $input['accessGeneration'],
            'revocation_scope' => MduLifecycleStates::REVOCATION_SCOPE_CORRECTIVE,
            'target_credential_ref' => $existingActiveCred->credential_ref,
            'target_operation_id' => null,
            'request_intent_hash' => $cleanupIntentHash,
            'phase' => MduLifecycleStates::REVOCATION_PHASE_SESSIONS,
            'execution_status' => MduLifecycleStates::REVOCATION_EXEC_PENDING,
            'aggregate_status' => MduLifecycleStates::REVOCATION_AGG_PENDING,
            'fence_confirmed' => 1,
            'fence_confirmed_at' => $authoritativeNow,
            'credential_disabled' => 1,
            'credential_absent' => 0,
            'sessions_discovered_count' => 0,
            'sessions_confirmed_count' => 0,
            'evidence_valid' => 1,
            'retry_count' => 0,
            'max_retries' => (int)Configure::read('Mdu.revocation.maxRetries', 5),
            'claim_generation' => 0,
            'diagnostics_json' => json_encode(['reason' => 'Disconnect sessions for replaced credential']),
        ]);
        $revTable->saveOrFail($revOpEntity);

        return [
            'replacedCredRef' => (string)$existingActiveCred->credential_ref,
            'cleanupRevocationOpId' => $cleanupOpId,
        ];
    }

    /**
     * Persist PermanentUser, encrypted MduCredential, updated OccupancyFence, and PPSK operation record.
     */
    private function persistNewCredential(
        $locator,
        string $operationType,
        array $input,
        $realm,
        $realmVlan,
        $fence,
        string $intentHash,
        FrozenTime $authoritativeNow,
        ?string $replacedCredRef
    ): array {
        $puTable = $locator->get('PermanentUsers');
        $credsTable = $locator->get('MduCredentials');
        $fencesTable = $locator->get('MduOccupancyFences');
        $opsTable = $locator->get('MduPpskOperations');

        $profile = $this->resolveProfile($locator, $realm, $input['profileId'], $input['profileName']);
        $ppskPlain = $input['ppsk'];
        $username = $input['username'];
        $credRef = 'cred_' . Text::uuid();
        $randomPassword = $this->cipher->generatePassword();

        $puEntity = $puTable->newEntity([
            'username' => $username,
            'password' => $randomPassword,
            'token' => '',
            'name' => 'MDU',
            'surname' => substr($input['occupancyId'], 0, 50),
            'address' => '',
            'phone' => '',
            'email' => '',
            'auth_type' => 'sql',
            'active' => 1,
            'admin_state' => 'active',
            'realm_id' => (int)$realm->id,
            'realm' => (string)$realm->name,
            'profile_id' => $profile ? (int)$profile->id : null,
            'profile' => $profile ? (string)$profile->name : '',
            'realm_vlan_id' => (int)$realmVlan->id,
            'cloud_id' => $realm->cloud_id !== null ? (int)$realm->cloud_id : null,
            'ppsk' => $ppskPlain,
            'session_limit' => $input['sessionLimit'],
            'track_auth' => 0,
            'track_acct' => 1,
        ]);
        $puTable->saveOrFail($puEntity);

        $encrypted = $this->cipher->encrypt($ppskPlain, $credRef . '|' . $input['occupancyId']);
        $credEntity = $credsTable->newEntity([
            'credential_ref' => $credRef,
            'occupancy_id' => $input['occupancyId'],
            'active_occupancy_guard' => $input['occupancyId'],
            'access_generation' => $input['accessGeneration'],
            'realm_id' => (int)$realm->id,
            'realm_vlan_id' => (int)$realmVlan->id,
            'vlan' => (int)$realmVlan->vlan,
            'permanent_user_id' => (int)$puEntity->id,
            'username' => $username,
            'status' => MduLifecycleStates::CREDENTIAL_ACTIVE,
            'ppsk_ciphertext' => $encrypted['ciphertext'],
            'ppsk_iv' => $encrypted['iv'],
            'ppsk_tag' => $encrypted['tag'],
            'ppsk_hmac' => $encrypted['hmac'],
            'created_operation_id' => $input['operationId'],
        ]);
        $credsTable->saveOrFail($credEntity);

        $this->transitions->authorizeOccupancy(
            $fence,
            $input['accessGeneration'],
            (int)$realm->id,
            $realm->cloud_id !== null ? (int)$realm->cloud_id : null,
            (int)$realmVlan->id,
            (int)$realmVlan->vlan,
            $input['billingResourceVersion'],
            (int)$credEntity->id
        );
        $fencesTable->saveOrFail($fence);

        $op = $this->persistOperationRecord($opsTable, [
            'operation_id' => $input['operationId'],
            'operation_type' => $operationType,
            'occupancy_id' => $input['occupancyId'],
            'access_generation' => $input['accessGeneration'],
            'cloud_id' => $realm->cloud_id !== null ? (int)$realm->cloud_id : null,
            'realm_id' => (int)$realm->id,
            'realm_vlan_id' => (int)$realmVlan->id,
            'vlan' => (int)$realmVlan->vlan,
            'billing_resource_version' => $input['billingResourceVersion'],
            'access_valid_until' => $input['accessValidUntil'],
            'gateway_policy_ref' => $input['gatewayPolicyRef'],
            'gateway_applied_at' => $input['gatewayAppliedAt'],
            'gateway_evidence_hash' => $input['gatewayEvidenceHash'],
            'request_intent_hash' => $intentHash,
            'logical_result' => MduLifecycleStates::PPSK_RESULT_SUCCEEDED,
            'http_status' => 201,
            'credential_id' => (int)$credEntity->id,
            'credential_ref' => $credRef,
            'committed_at' => $authoritativeNow,
            'evidence_json' => json_encode([
                'username' => $username,
                'authoritativeCommitTime' => $this->formatTime($authoritativeNow),
                'gatewayPolicyRef' => $input['gatewayPolicyRef'],
                'gatewayAppliedAt' => $this->formatTime($input['gatewayAppliedAt']),
                'isolationVerified' => true,
                'replacedCredentialRef' => $replacedCredRef,
            ]),
        ]);

        return [
            'op' => $op,
            'credEntity' => $credEntity,
            'fence' => $fence,
        ];
    }

    /**
     * Revalidate the creation deadline and commit safety margin immediately before COMMIT,
     * stamp the final authoritative commit-boundary timestamp, commit, and run post-commit verification.
     */
    private function finalizeCredentialMutation(
        Connection $conn,
        $opsTable,
        array $input,
        $op,
        $credEntity,
        ?string $replacedCredRef,
        ?string $cleanupRevocationOpId
    ): array {
        $finalNow = $this->authoritativeNow($conn);
        $marginSeconds = max(0.0, (float)Configure::read('Mdu.ppsk.commitSafetyMarginSeconds', 1.0));
        $marginUs = (int)round($marginSeconds * 1000000);
        $finalDeadlineCutoff = $marginUs > 0 ? $finalNow->modify(sprintf('+%d microseconds', $marginUs)) : $finalNow;
        if ($finalNow >= $input['accessValidUntil'] || $finalDeadlineCutoff >= $input['accessValidUntil']) {
            return [
                'outcome' => 'DEADLINE_FAILURE',
                'finalNow' => $finalNow,
                'message' => $finalNow >= $input['accessValidUntil']
                    ? 'Credential creation authorization deadline (accessValidUntil) expired before commit.'
                    : 'Insufficient authorization time remaining before accessValidUntil commit safety margin.',
            ];
        }

        $op->committed_at = $finalNow;
        $op->evidence_json = json_encode([
            'username' => $credEntity->username,
            'authoritativeCommitTime' => $this->formatTime($finalNow),
            'gatewayPolicyRef' => $input['gatewayPolicyRef'],
            'gatewayAppliedAt' => $this->formatTime($input['gatewayAppliedAt']),
            'isolationVerified' => true,
            'replacedCredentialRef' => $replacedCredRef,
            'priorCredentialCleanupOperationId' => $cleanupRevocationOpId,
        ]);
        $opsTable->saveOrFail($op);

        return [
            'outcome' => 'COMMIT_SUCCESS',
            'op' => $op,
            'finalNow' => $finalNow,
        ];
    }

    /**
     * Disable a credential and its underlying PermanentUser + PMKs cleanly inside an active transaction.
     */
    private function disableCredentialEntity($locator, $cred, string $revocationOpId, FrozenTime $now, string $adminState = 'terminated'): void
    {
        $this->credentialLifecycle->disableCredential($locator, $cred, $revocationOpId, $now, $adminState);
    }

    private function acquireOccupancyFenceLock(Connection $conn, string $occupancyId): void
    {
        $this->fenceManager->ensureAndLock($conn, $occupancyId);
    }

    private function authoritativeNow(Connection $conn): FrozenTime
    {
        return $this->clock->now($conn);
    }

    /**
     * Persist durable CREATION_DEADLINE_EXPIRED failure in a separate locked
     * transaction after rolling back all credential/fence/PMK mutations.
     */
    private function recordDeadlineFailureSeparateTx(
        Connection $conn,
        $opsTable,
        $fencesTable,
        string $operationType,
        array $input,
        $realm,
        $realmVlan,
        string $intentHash,
        FrozenTime $evaluatedAt,
        string $errorMessage
    ): array {
        $conn->begin();
        try {
            $this->acquireOccupancyFenceLock($conn, $input['occupancyId']);
            $fencesTable->find()->where(['occupancy_id' => $input['occupancyId']])->epilog('FOR UPDATE')->first();

            // Canonical lock order: Occupancy Fence -> Revocation Operation -> Provisioning Operation.
            $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
            $correctiveFence = $this->findCorrectiveFenceForOperation(
                $revTable,
                $input['occupancyId'],
                $input['operationId']
            );

            $existing = $this->findOperationForUpdate($opsTable, $input['operationId']);
            if ($existing !== null) {
                return $this->handleExistingOperation($conn, $existing, $intentHash);
            }

            if ($correctiveFence !== null) {
                return $this->recordFailureAndCommit(
                    $conn,
                    $opsTable,
                    $operationType,
                    $input,
                    $realm,
                    $realmVlan,
                    $intentHash,
                    $evaluatedAt,
                    MduLifecycleStates::PPSK_RESULT_REJECTED,
                    409,
                    'CORRECTIVELY_REVOKED',
                    'Operation was fenced by corrective revocation ' . $correctiveFence->operation_id . '.'
                );
            }

            return $this->recordFailureAndCommit(
                $conn,
                $opsTable,
                $operationType,
                $input,
                $realm,
                $realmVlan,
                $intentHash,
                $evaluatedAt,
                'DEFINITIVE_FAILURE',
                422,
                'CREATION_DEADLINE_EXPIRED',
                $errorMessage
            );
        } catch (Throwable $e) {
            if ($conn->inTransaction()) {
                $conn->rollback();
            }
            throw $e;
        }
    }

    /**
     * Fail-closed reconciliation when commit completion or commit timing is uncertain.
     * Disables any newly committed credential without terminally revoking the occupancy.
     */
    private function reconcileUncertainCommit(
        Connection $conn,
        $locator,
        $opsTable,
        $fencesTable,
        $credsTable,
        string $operationId,
        string $occupancyId,
        ?int $credentialId,
        ?FrozenTime $now
    ): array {
        $conn->begin();
        try {
            $this->acquireOccupancyFenceLock($conn, $occupancyId);
            $fence = $fencesTable->find()->where(['occupancy_id' => $occupancyId])->epilog('FOR UPDATE')->first();
            $revTable = $locator->get('MduRevocationOperations');
            $correctiveFence = $this->findCorrectiveFenceForOperation($revTable, $occupancyId, $operationId);
            $op = $this->findOperationForUpdate($opsTable, $operationId);

            if (!$op) {
                $conn->rollback();

                if ($correctiveFence !== null) {
                    return $this->errorResult(
                        409,
                        'CORRECTIVELY_REVOKED',
                        'Operation was fenced by corrective revocation ' . $correctiveFence->operation_id . '.'
                    );
                }

                return $this->errorResult(
                    503,
                    'PROVISIONING_UNCERTAIN',
                    'Provisioning commit outcome is uncertain; no confirmed credential was established.'
                );
            }

            $effNow = $now ?? $this->authoritativeNow($conn);
            $targetCred = $credentialId !== null
                ? $credsTable->find()->where(['id' => $credentialId])->epilog('FOR UPDATE')->first()
                : ($op->credential_id !== null
                    ? $credsTable->find()->where(['id' => $op->credential_id])->epilog('FOR UPDATE')->first()
                    : null);

            if ($targetCred && (string)$targetCred->status === 'ACTIVE') {
                $cleanupOpId = $correctiveFence !== null
                    ? (string)$correctiveFence->operation_id
                    : ('uncertain-cleanup:' . $operationId);
                $this->disableCredentialEntity($locator, $targetCred, $cleanupOpId, $effNow, 'terminated');
                if ($fence && (int)$fence->active_credential_id === (int)$targetCred->id) {
                    $fence->active_credential_id = null;
                    if ($fence->authorization_state === 'AUTHORIZED') {
                        $fence->authorization_state = 'ABSENT';
                    }
                    $fencesTable->saveOrFail($fence);
                }
            }

            if ($correctiveFence !== null) {
                $op->logical_result = MduLifecycleStates::PPSK_RESULT_DEFINITIVE_FAILURE;
                $op->http_status = 409;
                $op->committed_at = null;
                $op->error_code = 'CORRECTIVELY_REVOKED';
                $op->error_message = 'Operation fenced by corrective revocation ' . $correctiveFence->operation_id . '.';
                $opsTable->saveOrFail($op);
                $conn->commit();

                return $this->errorResult(
                    409,
                    'CORRECTIVELY_REVOKED',
                    'Operation was fenced by corrective revocation ' . $correctiveFence->operation_id . '.'
                );
            }

            $op->logical_result = 'DEFINITIVE_FAILURE';
            $op->http_status = 422;
            $op->committed_at = null;
            $op->error_code = 'CREATION_DEADLINE_EXPIRED';
            $op->error_message = 'Credential commit timing exceeded authorization deadline; credential disabled fail-closed.';
            $opsTable->saveOrFail($op);

            $conn->commit();

            return [
                'status' => 422,
                'body' => $this->formatPpskOperationResponse($op, $fence),
            ];
        } catch (Throwable $e) {
            if ($conn->inTransaction()) {
                $conn->rollback();
            }

            return $this->errorResult(
                503,
                'PROVISIONING_UNCERTAIN',
                'Provisioning commit outcome is uncertain and fail-closed reconciliation is pending.'
            );
        }
    }

    private function formatPpskOperationResponse($op, $fence = null, $cred = null): array
    {
        return $this->statusFormatter->formatPpskOperationResponse($op, $fence, $cred);
    }

    private function recordFailureAndCommit(
        Connection $conn,
        $opsTable,
        string $operationType,
        array $input,
        $realm,
        $realmVlan,
        string $intentHash,
        FrozenTime $authoritativeNow,
        string $logicalResult,
        int $httpStatus,
        string $errorCode,
        string $errorMessage
    ): array {
        $op = $this->persistOperationRecord($opsTable, [
            'operation_id' => $input['operationId'],
            'operation_type' => $operationType,
            'occupancy_id' => $input['occupancyId'],
            'access_generation' => $input['accessGeneration'],
            'cloud_id' => $realm->cloud_id !== null ? (int)$realm->cloud_id : null,
            'realm_id' => (int)$realm->id,
            'realm_vlan_id' => (int)$realmVlan->id,
            'vlan' => (int)$realmVlan->vlan,
            'billing_resource_version' => $input['billingResourceVersion'],
            'access_valid_until' => $input['accessValidUntil'] ?? $authoritativeNow,
            'gateway_policy_ref' => $input['gatewayPolicyRef'],
            'gateway_applied_at' => $input['gatewayAppliedAt'],
            'gateway_evidence_hash' => $input['gatewayEvidenceHash'],
            'request_intent_hash' => $intentHash,
            'logical_result' => $logicalResult,
            'http_status' => $httpStatus,
            'credential_id' => null,
            'credential_ref' => null,
            'committed_at' => null,
            'error_code' => $errorCode,
            'error_message' => $errorMessage,
            'evidence_json' => json_encode([
                'evaluatedAt' => $this->formatTime($authoritativeNow),
                'gatewayApplied' => $input['gatewayApplied'],
                'isolationVerified' => $input['isolationVerified'],
            ]),
        ]);

        $conn->commit();

        return [
            'status' => $httpStatus,
            'body' => $this->formatPpskOperationResponse($op),
        ];
    }

    private function persistOperationRecord($opsTable, array $data)
    {
        $entity = $opsTable->newEntity($data);
        $opsTable->saveOrFail($entity);

        return $entity;
    }

    private function parseMutationPayload(string $operationType, array $payload): array
    {
        $operationId = trim((string)($payload['operationId'] ?? ''));
        $occupancyId = trim((string)($payload['occupancyId'] ?? ''));
        $accessGeneration = $payload['accessGeneration'] ?? null;
        $realmId = isset($payload['realmId']) ? (int)$payload['realmId'] : null;
        $realmName = isset($payload['realm']) ? trim((string)$payload['realm']) : null;
        $realmVlanId = isset($payload['realmVlanId']) ? (int)$payload['realmVlanId'] : null;
        $vlan = isset($payload['vlan']) ? (int)$payload['vlan'] : null;
        $billingVersion = $payload['billingResourceVersion'] ?? null;
        $accessValidUntilRaw = $payload['accessValidUntil'] ?? null;
        $gw = is_array($payload['gatewayPolicyEvidence'] ?? null) ? $payload['gatewayPolicyEvidence'] : [];

        if ($operationId === '' || strlen($operationId) > 128) {
            return ['valid' => false, 'errorCode' => 'INVALID_OPERATION_ID', 'message' => 'operationId is required (max 128 chars).'];
        }
        if ($occupancyId === '' || strlen($occupancyId) > 128) {
            return ['valid' => false, 'errorCode' => 'INVALID_OCCUPANCY_ID', 'message' => 'occupancyId is required (max 128 chars).'];
        }
        if (!is_numeric($accessGeneration) || (int)$accessGeneration < 1) {
            return ['valid' => false, 'errorCode' => 'INVALID_ACCESS_GENERATION', 'message' => 'accessGeneration must be a positive integer.'];
        }
        if (($realmId === null || $realmId <= 0) && ($realmName === null || $realmName === '')) {
            return ['valid' => false, 'errorCode' => 'INVALID_REALM', 'message' => 'realmId or realm is required.'];
        }
        if (($realmVlanId === null || $realmVlanId <= 0) && ($vlan === null || $vlan <= 0)) {
            return ['valid' => false, 'errorCode' => 'INVALID_VLAN', 'message' => 'vlan or realmVlanId is required.'];
        }
        if (!is_numeric($billingVersion) || (int)$billingVersion < 0) {
            return ['valid' => false, 'errorCode' => 'INVALID_RESOURCE_VERSION', 'message' => 'billingResourceVersion must be a non-negative integer.'];
        }

        $gatewayPolicyRef = trim((string)($gw['policyRef'] ?? ($payload['gatewayPolicyRef'] ?? '')));
        if ($gatewayPolicyRef === '') {
            return ['valid' => false, 'errorCode' => 'MISSING_GATEWAY_POLICY_REF', 'message' => 'gatewayPolicyEvidence.policyRef is required.'];
        }

        $accessValidUntil = $this->parseUtcTime($accessValidUntilRaw);
        $gatewayAppliedAt = $this->parseUtcTime($gw['appliedAt'] ?? null);
        $gatewayApplied = ($gw['applied'] ?? false) === true;
        $isolationVerified = ($gw['isolationVerified'] ?? false) === true;

        $knownSuperseding = isset($payload['knownSupersedingResourceVersion']) && is_numeric($payload['knownSupersedingResourceVersion'])
            ? (int)$payload['knownSupersedingResourceVersion']
            : null;

        $usernameRaw = $payload['username'] ?? null;
        if (!is_string($usernameRaw) || $usernameRaw === '') {
            return ['valid' => false, 'errorCode' => 'MISSING_USERNAME', 'message' => 'username is required.'];
        }
        if (strlen($usernameRaw) > 64 || preg_match('/^[A-Za-z0-9._@+\-]+$/', $usernameRaw) !== 1) {
            return [
                'valid' => false,
                'errorCode' => 'INVALID_USERNAME',
                'message' => 'username must be 1-64 characters using [A-Za-z0-9._@+-] with no whitespace.',
            ];
        }

        $ppskRaw = $payload['ppsk'] ?? null;
        if (!is_string($ppskRaw) || $ppskRaw === '') {
            return ['valid' => false, 'errorCode' => 'MISSING_PPSK', 'message' => 'ppsk is required.'];
        }
        if (strlen($ppskRaw) < 8 || strlen($ppskRaw) > 63 || preg_match('/^[\x20-\x7E]{8,63}$/', $ppskRaw) !== 1) {
            return [
                'valid' => false,
                'errorCode' => 'INVALID_PPSK',
                'message' => 'ppsk must be 8-63 printable ASCII characters.',
            ];
        }

        return [
            'valid' => true,
            'data' => [
                'operationType' => $operationType,
                'operationId' => $operationId,
                'occupancyId' => $occupancyId,
                'accessGeneration' => (int)$accessGeneration,
                'username' => $usernameRaw,
                'ppsk' => $ppskRaw,
                'realmId' => $realmId,
                'realmName' => $realmName,
                'realmVlanId' => $realmVlanId,
                'vlan' => $vlan,
                'billingResourceVersion' => (int)$billingVersion,
                'knownSupersedingResourceVersion' => $knownSuperseding,
                'accessValidUntil' => $accessValidUntil,
                'accessValidUntilRaw' => (string)$accessValidUntilRaw,
                'gatewayPolicyRef' => $gatewayPolicyRef,
                'gatewayAppliedAt' => $gatewayAppliedAt,
                'gatewayApplied' => $gatewayApplied,
                'isolationVerified' => $isolationVerified,
                'gatewayEvidenceHash' => $this->cipher->canonicalHash($gw),
                'profileId' => isset($payload['profileId']) ? (int)$payload['profileId'] : null,
                'profileName' => isset($payload['profile']) ? trim((string)$payload['profile']) : null,
                'sessionLimit' => isset($payload['sessionLimit']) ? max(0, (int)$payload['sessionLimit']) : 0,
            ],
        ];
    }

    private function buildIntentHash(string $operationType, array $input, int $realmId, int $realmVlanId, int $vlan): string
    {
        return $this->cipher->canonicalHash([
            'operationType' => $operationType,
            'occupancyId' => $input['occupancyId'],
            'accessGeneration' => $input['accessGeneration'],
            'username' => $input['username'],
            'ppskHmac' => $this->cipher->hmac($input['ppsk']),
            'realmId' => $realmId,
            'realmVlanId' => $realmVlanId,
            'vlan' => $vlan,
            'billingResourceVersion' => $input['billingResourceVersion'],
            'accessValidUntil' => $input['accessValidUntil'] ? $this->formatTime($input['accessValidUntil']) : $input['accessValidUntilRaw'],
            'gatewayPolicyRef' => $input['gatewayPolicyRef'],
            'gatewayEvidenceHash' => $input['gatewayEvidenceHash'],
        ]);
    }

    private function resolveRealm($realmsTable, ?int $realmId, ?string $realmName)
    {
        if ($realmId !== null && $realmId > 0) {
            return $realmsTable->find()->where(['Realms.id' => $realmId])->first();
        }
        if ($realmName !== null && $realmName !== '') {
            return $realmsTable->find()->where(['Realms.name' => $realmName])->first();
        }

        return null;
    }

    private function resolveRealmVlan($realmVlansTable, int $realmId, ?int $realmVlanId, ?int $vlan)
    {
        $conditions = ['RealmVlans.realm_id' => $realmId];
        if ($realmVlanId !== null && $realmVlanId > 0) {
            $conditions['RealmVlans.id'] = $realmVlanId;
        } else {
            $conditions['RealmVlans.vlan'] = $vlan;
        }

        return $realmVlansTable->find()->where($conditions)->first();
    }

    private function resolveProfile($locator, $realm, ?int $profileId, ?string $profileName)
    {
        $profiles = $locator->get('Profiles');
        if ($profileId !== null && $profileId > 0) {
            return $profiles->find()->where(['Profiles.id' => $profileId])->first();
        }
        if ($profileName !== null && $profileName !== '') {
            return $profiles->find()->where(['Profiles.name' => $profileName])->first();
        }

        $cfgId = Configure::read('Mdu.defaultProfileId');
        if ($cfgId !== null && (int)$cfgId > 0) {
            $found = $profiles->find()->where(['Profiles.id' => (int)$cfgId])->first();
            if ($found) {
                return $found;
            }
        }

        $cfgName = Configure::read('Mdu.defaultProfileName');
        if (is_string($cfgName) && $cfgName !== '') {
            $found = $profiles->find()->where(['Profiles.name' => $cfgName])->first();
            if ($found) {
                return $found;
            }
        }

        if ($realm->cloud_id !== null) {
            return $profiles->find()->where(['Profiles.cloud_id' => $realm->cloud_id])->order(['Profiles.id' => 'ASC'])->first();
        }

        return null;
    }

    private function findCorrectiveFenceForOperation(
        $revTable,
        string $occupancyId,
        string $operationId
    ) {
        return $revTable->find()
            ->where([
                'occupancy_id' => $occupancyId,
                'revocation_scope' => MduLifecycleStates::REVOCATION_SCOPE_CORRECTIVE,
                'target_operation_id' => $operationId,
                'aggregate_status !=' => MduLifecycleStates::REVOCATION_AGG_FAILED,
            ])
            ->epilog('LOCK IN SHARE MODE')
            ->first();
    }

    private function findOperationForUpdate($opsTable, string $operationId)
    {
        return $opsTable->find()
            ->where(['operation_id' => $operationId])
            ->epilog('FOR UPDATE')
            ->first();
    }

    private function handleExistingOperation(?Connection $conn, $existingOp, string $intentHash, ?array $clientContext = null): array
    {
        if ($clientContext !== null) {
            $scopeErr = (new MduServiceAuth())->checkHistoricalTenantScope(
                $clientContext,
                (int)$existingOp->realm_id,
                $existingOp->cloud_id !== null ? (int)$existingOp->cloud_id : null
            );
            if ($scopeErr !== null) {
                if ($conn !== null && $conn->inTransaction()) {
                    $conn->rollback();
                }

                return $this->errorResult($scopeErr['status'], $scopeErr['errorCode'], $scopeErr['message']);
            }
        }

        if (!hash_equals((string)$existingOp->request_intent_hash, $intentHash)) {
            if ($conn !== null && $conn->inTransaction()) {
                $conn->rollback();
            }

            return $this->errorResult(
                409,
                'OPERATION_INTENT_MISMATCH',
                'operationId was already used with a different immutable authorization/request intent.'
            );
        }

        $revTable = TableRegistry::getTableLocator()->get('MduRevocationOperations');
        $correctiveFence = $this->findCorrectiveFenceForOperation(
            $revTable,
            (string)$existingOp->occupancy_id,
            (string)$existingOp->operation_id
        );
        if ($correctiveFence !== null || (string)$existingOp->error_code === 'CORRECTIVELY_REVOKED') {
            if ($conn !== null && $conn->inTransaction()) {
                $conn->rollback();
            }

            $revOpId = $correctiveFence ? (string)$correctiveFence->operation_id : 'unknown';

            return $this->errorResult(
                409,
                'CORRECTIVELY_REVOKED',
                'Operation was fenced by corrective revocation ' . $revOpId . '.'
            );
        }

        $response = $this->formatPpskOperationResponse($existingOp);
        $status = (int)$existingOp->http_status;
        if ($status === 201) {
            $status = 200;
        }
        if ($conn !== null && $conn->inTransaction()) {
            $conn->commit();
        }

        return ['status' => $status, 'body' => $response];
    }

    private function collidesWithRealmDefaultKey($locator, int $realmId, string $ppsk): bool
    {
        $dcRealms = $locator->get('DynamicClientRealms')->find()
            ->select(['dynamic_client_id'])
            ->where(['realm_id' => $realmId])
            ->all()
            ->extract('dynamic_client_id')
            ->toList();

        if ($dcRealms === []) {
            return false;
        }

        $matches = $locator->get('DynamicClientSettings')->find()
            ->where([
                'dynamic_client_id IN' => $dcRealms,
                'name' => 'ppsk_default_key',
                'value' => $ppsk,
            ])
            ->count();

        return $matches > 0;
    }

    private function isUniqueConstraintViolation(Throwable $e, string $indexName): bool
    {
        $msg = $e->getMessage();

        return str_contains($msg, '23000') && str_contains($msg, $indexName);
    }

    private function isTransientSerializationException(Throwable $e): bool
    {
        return MduTransactionRetry::isRetryableTransactionException($e);
    }

    private function parseUtcTime($value): ?FrozenTime
    {
        if ($value === null || $value === '') {
            return null;
        }
        try {
            $dt = new FrozenTime((string)$value, new DateTimeZone('UTC'));

            return $dt->setTimezone('UTC');
        } catch (Throwable $e) {
            return null;
        }
    }

    private function formatTime($value): ?string
    {
        if ($value === null) {
            return null;
        }
        if ($value instanceof FrozenTime) {
            return $value->setTimezone('UTC')->format('Y-m-d\TH:i:s.u\Z');
        }

        return (string)$value;
    }

    private function decodeJson(?string $raw): ?array
    {
        if ($raw === null || $raw === '') {
            return null;
        }
        $decoded = json_decode($raw, true);

        return is_array($decoded) ? $decoded : null;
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
