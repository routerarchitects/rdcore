<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\I18n\FrozenTime;
use LogicException;

/**
 * Centralized lifecycle state transition helpers enforcing cross-state invariants.
 * All methods operate on caller-locked entities within the caller-owned transaction.
 */
final class MduLifecycleTransitions
{
    public function authorizeOccupancy(
        $fence,
        int $accessGeneration,
        int $realmId,
        ?int $cloudId,
        ?int $realmVlanId,
        int $vlan,
        int $billingResourceVersion,
        int $credentialId
    ): void {
        if ($fence->authorization_state === MduLifecycleStates::OCCUPANCY_REVOKED) {
            throw new LogicException('Cannot authorize a terminally revoked occupancy.');
        }
        if ($fence->cloud_id !== null && ($cloudId === null || (int)$fence->cloud_id !== $cloudId)) {
            throw new LogicException('Cannot reassign occupancy cloud ownership.');
        }
        if ($fence->realm_id !== null && (int)$fence->realm_id !== $realmId) {
            throw new LogicException('Cannot reassign occupancy realm ownership.');
        }
        if ($accessGeneration < (int)$fence->access_generation) {
            throw new LogicException('Cannot regress occupancy access_generation.');
        }

        $fence->authorization_state = MduLifecycleStates::OCCUPANCY_AUTHORIZED;
        $fence->access_generation = max((int)$fence->access_generation, $accessGeneration);
        $fence->cloud_id = $cloudId;
        $fence->realm_id = $realmId;
        $fence->realm_vlan_id = $realmVlanId;
        $fence->vlan = $vlan;
        $fence->latest_resource_version = max((int)($fence->latest_resource_version ?? 0), $billingResourceVersion);
        $fence->active_credential_id = $credentialId;
    }

    public function updateAuthorizedOccupancy(
        $fence,
        int $accessGeneration,
        int $billingResourceVersion
    ): void {
        if ($fence->authorization_state === MduLifecycleStates::OCCUPANCY_REVOKED) {
            throw new LogicException('Cannot update a terminally revoked occupancy.');
        }
        $fence->authorization_state = MduLifecycleStates::OCCUPANCY_AUTHORIZED;
        $fence->access_generation = max((int)$fence->access_generation, $accessGeneration);
        $fence->latest_resource_version = max((int)($fence->latest_resource_version ?? 0), $billingResourceVersion);
    }

    public function revokeOccupancy(
        $fence,
        int $accessGeneration,
        string $revocationOpId,
        FrozenTime $now
    ): void {
        $fence->authorization_state = MduLifecycleStates::OCCUPANCY_REVOKED;
        $fence->access_generation = max((int)$fence->access_generation, $accessGeneration);
        $fence->revocation_operation_id = $revocationOpId;
        $fence->revoked_at = $fence->revoked_at ?? $now;
        $fence->active_credential_id = null;
    }

    public function transitionRevocationToSessionPhase(
        $revTable,
        $revOp,
        bool $fenceConfirmed,
        ?FrozenTime $fenceConfirmedAt,
        bool $credentialDisabled,
        bool $credentialAbsent,
        int $sessionsDiscoveredCount
    ): void {
        $revOp->fence_confirmed = $fenceConfirmed ? 1 : 0;
        if ($fenceConfirmedAt !== null) {
            $revOp->fence_confirmed_at = $fenceConfirmedAt;
        }
        $revOp->credential_disabled = $credentialDisabled ? 1 : 0;
        $revOp->credential_absent = $credentialAbsent ? 1 : 0;
        $revOp->phase = MduLifecycleStates::REVOCATION_PHASE_SESSIONS;
        $revOp->sessions_discovered_count = $sessionsDiscoveredCount;
        $revTable->saveOrFail($revOp);
    }

    public function transitionRevocationToWaiting(
        $revTable,
        $revOp,
        FrozenTime $nextRetryAt,
        ?string $error,
        FrozenTime $now,
        callable $appendError
    ): void {
        $revOp->execution_status = MduLifecycleStates::REVOCATION_EXEC_WAITING;
        $revOp->aggregate_status = MduLifecycleStates::REVOCATION_AGG_PENDING;
        $revOp->next_retry_at = $nextRetryAt;
        if ($error !== null) {
            $appendError($revOp, $error, $now);
        }
        $revTable->saveOrFail($revOp);
    }

    public function transitionRevocationToRetryPending(
        $revTable,
        $revOp,
        int $nextRetryCount,
        FrozenTime $nextRetryAt,
        string $error,
        FrozenTime $now,
        callable $appendError
    ): void {
        $revOp->retry_count = $nextRetryCount;
        $revOp->execution_status = MduLifecycleStates::REVOCATION_EXEC_RETRY_PENDING;
        $revOp->aggregate_status = MduLifecycleStates::REVOCATION_AGG_PENDING;
        $revOp->next_retry_at = $nextRetryAt;
        $appendError($revOp, $error, $now);
        $revTable->saveOrFail($revOp);
    }

    public function transitionRevocationToFailed(
        $revTable,
        $revOp,
        string $error,
        FrozenTime $now,
        callable $appendError
    ): void {
        $revOp->execution_status = MduLifecycleStates::REVOCATION_EXEC_FAILED;
        $revOp->aggregate_status = MduLifecycleStates::REVOCATION_AGG_FAILED;
        $revOp->evidence_valid = 0;
        $revOp->worker_id = null;
        $revOp->lease_expires_at = null;
        $revOp->next_retry_at = null;
        $appendError($revOp, $error, $now);
        $revTable->saveOrFail($revOp);
    }

    public function completeRevocation($revTable, $revOp, FrozenTime $now): void
    {
        $revOp->phase = MduLifecycleStates::REVOCATION_PHASE_COMPLETED;
        $revOp->execution_status = MduLifecycleStates::REVOCATION_EXEC_SUCCEEDED;
        $revOp->aggregate_status = MduLifecycleStates::REVOCATION_AGG_COMPLETED;
        $revOp->evidence_valid = 1;
        $revOp->next_retry_at = null;
        $revOp->completed_at = $now;
        $revTable->saveOrFail($revOp);
    }

    public function markTargetConfirmed(
        $targetsTable,
        $target,
        FrozenTime $now,
        string $method,
        bool $sessionClosed,
        bool $isolationVerified,
        ?string $error = null
    ): void {
        $target->status = MduLifecycleStates::TARGET_CONFIRMED;
        $target->delivery_method = $method;
        $target->session_closed_confirmed = $sessionClosed ? 1 : 0;
        $target->isolation_verified = $isolationVerified ? 1 : 0;
        $target->evidence_invalidated = 0;
        $target->confirmed_at = $now;
        if ($error !== null) {
            $target->last_error = $error;
        }
        $targetsTable->saveOrFail($target);
    }

    public function markTargetWaiting($targetsTable, $target, string $error): void
    {
        $target->status = MduLifecycleStates::TARGET_WAITING_OFFLINE;
        $target->last_error = $error;
        $targetsTable->saveOrFail($target);
    }

    public function markTargetDisconnectSent($targetsTable, $target, int $newAttemptCount): void
    {
        $target->attempt_count = $newAttemptCount;
        $target->disconnect_ack = 1;
        $target->status = MduLifecycleStates::TARGET_DISCONNECT_SENT;
        $target->last_error = 'disconnect_ack_received_awaiting_session_stop_or_isolation';
        $targetsTable->saveOrFail($target);
    }

    public function markTargetFailed($targetsTable, $target, string $error, int $newAttemptCount): void
    {
        $target->attempt_count = $newAttemptCount;
        $target->status = MduLifecycleStates::TARGET_FAILED;
        $target->last_error = $error;
        $targetsTable->saveOrFail($target);
    }
}
