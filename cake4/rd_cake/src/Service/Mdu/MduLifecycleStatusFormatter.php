<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\I18n\FrozenTime;
use Cake\ORM\TableRegistry;
use DateTimeInterface;
use DateTimeZone;

/**
 * Shared read-only response formatting for MDU PPSK and revocation operations.
 */
final class MduLifecycleStatusFormatter
{
    public function formatRevocationStatusResponse($revOp, $fence = null, bool $includeDiagnostics = false): array
    {
        $locator = TableRegistry::getTableLocator();
        if ($fence === null) {
            $fence = $locator->get('MduOccupancyFences')->find()
                ->where(['occupancy_id' => $revOp->occupancy_id])
                ->first();
        }

        $targets = $revOp->mdu_revocation_targets ?? $locator->get('MduRevocationTargets')->find()
            ->where(['revocation_operation_id' => $revOp->operation_id])
            ->all()
            ->toArray();

        $counts = [
            'total' => 0,
            'confirmed' => 0,
            'waitingOffline' => 0,
            'disconnectSent' => 0,
            'pending' => 0,
            'failed' => 0,
        ];
        $diagTargets = [];
        foreach ($targets as $t) {
            $counts['total']++;
            if ($t->status === MduLifecycleStates::TARGET_CONFIRMED) {
                $counts['confirmed']++;
            } elseif ($t->status === MduLifecycleStates::TARGET_WAITING_OFFLINE) {
                $counts['waitingOffline']++;
            } elseif ($t->status === MduLifecycleStates::TARGET_DISCONNECT_SENT) {
                $counts['disconnectSent']++;
            } elseif ($t->status === MduLifecycleStates::TARGET_FAILED) {
                $counts['failed']++;
            } else {
                $counts['pending']++;
            }

            if ($includeDiagnostics) {
                $diagTargets[] = [
                    'targetCorrelation' => $t->target_correlation,
                    'username' => $t->username,
                    'acctSessionId' => $t->acctsessionid,
                    'callingStationId' => $t->callingstationid,
                    'nasIdentifier' => $t->nasidentifier,
                    'nasIpAddress' => $t->nasipaddress,
                    'deliveryMethod' => $t->delivery_method,
                    'enforcementEndpoint' => $t->enforcement_endpoint,
                    'status' => $t->status,
                    'disconnectAck' => (bool)$t->disconnect_ack,
                    'sessionClosedConfirmed' => (bool)$t->session_closed_confirmed,
                    'isolationVerified' => (bool)$t->isolation_verified,
                    'evidenceInvalidated' => (bool)$t->evidence_invalidated,
                    'attemptCount' => (int)$t->attempt_count,
                    'lastError' => $t->last_error,
                    'confirmedAt' => $this->formatTime($t->confirmed_at),
                ];
            }
        }

        $body = [
            'success' => true,
            'operationId' => $revOp->operation_id,
            'operationKind' => 'REVOCATION',
            'revocationScope' => $revOp->revocation_scope,
            'occupancyId' => $revOp->occupancy_id,
            'accessGeneration' => (int)$revOp->access_generation,
            'aggregateStatus' => $revOp->aggregate_status,
            'fenceConfirmation' => [
                'fenceConfirmed' => (bool)$revOp->fence_confirmed,
                'fenceConfirmedAt' => $this->formatTime($revOp->fence_confirmed_at),
                'credentialDisabled' => (bool)$revOp->credential_disabled,
                'credentialAbsent' => (bool)$revOp->credential_absent,
            ],
            'execution' => [
                'phase' => $revOp->phase,
                'executionStatus' => $revOp->execution_status,
                'evidenceValid' => (bool)$revOp->evidence_valid,
                'retryCount' => (int)$revOp->retry_count,
                'maxRetries' => (int)$revOp->max_retries,
                'nextRetryAt' => $this->formatTime($revOp->next_retry_at),
                'lastError' => $revOp->last_error,
                'completedAt' => $this->formatTime($revOp->completed_at),
            ],
            'targetsSummary' => $counts,
            'currentStatus' => $this->readCurrentOccupancyStatus((string)$revOp->occupancy_id, $fence),
        ];

        if ($includeDiagnostics) {
            $body['diagnostics'] = [
                'errorHistory' => $this->decodeJson($revOp->error_history_json) ?? [],
                'details' => $this->decodeJson($revOp->diagnostics_json) ?? [],
                'targets' => $diagTargets,
            ];
        }

        return $body;
    }

    public function readCurrentOccupancyStatus(string $occupancyId, $fence = null): array
    {
        $locator = TableRegistry::getTableLocator();
        if ($fence === null) {
            $fence = $locator->get('MduOccupancyFences')->find()
                ->where(['occupancy_id' => $occupancyId])
                ->first();
        }

        $cred = $locator->get('MduCredentials')->find()
            ->where(['MduCredentials.occupancy_id' => $occupancyId])
            ->order(['MduCredentials.id' => 'DESC'])
            ->contain(['PermanentUsers'])
            ->first();

        return [
            'occupancyId' => $occupancyId,
            'authorizationState' => $fence ? $fence->authorization_state : MduLifecycleStates::OCCUPANCY_ABSENT,
            'accessGeneration' => $fence ? (int)$fence->access_generation : 0,
            'revokedAt' => $fence ? $this->formatTime($fence->revoked_at) : null,
            'revocationOperationId' => $fence ? $fence->revocation_operation_id : null,
            'credentialRef' => $cred ? $cred->credential_ref : null,
            'credentialStatus' => $cred ? $cred->status : MduLifecycleStates::CREDENTIAL_ABSENT,
            'permanentUserActive' => ($cred && $cred->permanent_user) ? ((int)$cred->permanent_user->active === 1) : null,
            'vlan' => $cred ? (int)$cred->vlan : ($fence && $fence->vlan !== null ? (int)$fence->vlan : null),
        ];
    }

    public function formatPpskOperationResponse($op, $fence = null, $cred = null): array
    {
        $locator = TableRegistry::getTableLocator();
        if ($fence === null) {
            $fence = $locator->get('MduOccupancyFences')->find()
                ->where(['occupancy_id' => $op->occupancy_id])
                ->first();
        }
        if ($cred === null && $op->credential_id !== null) {
            $cred = $locator->get('MduCredentials')->find()
                ->where(['MduCredentials.id' => $op->credential_id])
                ->contain(['PermanentUsers'])
                ->first();
        }

        $evidenceDecoded = $this->decodeJson($op->evidence_json) ?? [];
        $out = [
            'success' => $op->logical_result === MduLifecycleStates::PPSK_RESULT_SUCCEEDED,
            'operationId' => $op->operation_id,
            'operationKind' => 'CREDENTIAL_PROVISIONING',
            'operationType' => $op->operation_type,
            'logicalResult' => $op->logical_result,
            'authoritativeAbsence' => in_array($op->logical_result, [
                MduLifecycleStates::PPSK_RESULT_DEFINITIVE_FAILURE,
                MduLifecycleStates::PPSK_RESULT_REJECTED,
            ], true) && $op->credential_id === null,
            'credentialRef' => $op->credential_ref,
            'username' => $cred ? $cred->username : ($evidenceDecoded['username'] ?? null),
            'committedAt' => $this->formatTime($op->committed_at),
            'errorCode' => $op->error_code,
            'errorMessage' => $op->error_message,
            'authorizationBinding' => [
                'occupancyId' => $op->occupancy_id,
                'accessGeneration' => (int)$op->access_generation,
                'realmId' => (int)$op->realm_id,
                'realmVlanId' => $op->realm_vlan_id !== null ? (int)$op->realm_vlan_id : null,
                'vlan' => (int)$op->vlan,
                'billingResourceVersion' => (int)$op->billing_resource_version,
                'accessValidUntil' => $this->formatTime($op->access_valid_until),
                'gatewayPolicyRef' => $op->gateway_policy_ref,
                'gatewayAppliedAt' => $this->formatTime($op->gateway_applied_at),
            ],
            'evidence' => $evidenceDecoded,
            'currentStatus' => $this->readCurrentOccupancyStatus((string)$op->occupancy_id, $fence),
        ];
        if (!empty($evidenceDecoded['priorCredentialCleanupOperationId'])) {
            $out['priorCredentialCleanupOperationId'] = $evidenceDecoded['priorCredentialCleanupOperationId'];
        }

        return $out;
    }

    public function formatTime($value): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }
        if ($value instanceof DateTimeInterface) {
            return (new FrozenTime($value))->setTimezone('UTC')->format('Y-m-d\TH:i:s.u\Z');
        }

        return (string)$value;
    }

    public function decodeJson(?string $json): ?array
    {
        if ($json === null || trim($json) === '') {
            return null;
        }
        $decoded = json_decode($json, true);

        return is_array($decoded) ? $decoded : null;
    }
}
