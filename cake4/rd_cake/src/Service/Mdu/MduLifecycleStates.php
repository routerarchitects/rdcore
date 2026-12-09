<?php
declare(strict_types=1);

namespace App\Service\Mdu;

/**
 * Centralized persisted lifecycle state constants for MDU PPSK and revocation.
 */
final class MduLifecycleStates
{
    // Occupancy authorization states (mdu_occupancy_fences.authorization_state)
    public const OCCUPANCY_ABSENT = 'ABSENT';
    public const OCCUPANCY_AUTHORIZED = 'AUTHORIZED';
    public const OCCUPANCY_REVOKED = 'REVOKED';

    // Credential statuses (mdu_credentials.status)
    public const CREDENTIAL_ACTIVE = 'ACTIVE';
    public const CREDENTIAL_DISABLED = 'DISABLED';
    public const CREDENTIAL_REVOKED = 'REVOKED';
    public const CREDENTIAL_ABSENT = 'ABSENT';

    // PPSK operation logical results (mdu_ppsk_operations.logical_result)
    public const PPSK_RESULT_SUCCEEDED = 'SUCCEEDED';
    public const PPSK_RESULT_REJECTED = 'REJECTED';
    public const PPSK_RESULT_DEFINITIVE_FAILURE = 'DEFINITIVE_FAILURE';
    public const PPSK_RESULT_PENDING_UNKNOWN = 'PENDING_UNKNOWN';

    // Revocation scopes (mdu_revocation_operations.revocation_scope)
    public const REVOCATION_SCOPE_TERMINAL = 'TERMINAL_OCCUPANCY';
    public const REVOCATION_SCOPE_CORRECTIVE = 'CORRECTIVE_CREDENTIAL';

    // Revocation phases (mdu_revocation_operations.phase)
    public const REVOCATION_PHASE_CREDENTIAL = 'REVOKING_CREDENTIAL';
    public const REVOCATION_PHASE_SESSIONS = 'REVOKING_SESSIONS';
    public const REVOCATION_PHASE_COMPLETED = 'COMPLETED';

    // Revocation execution statuses (mdu_revocation_operations.execution_status)
    public const REVOCATION_EXEC_PENDING = 'PENDING';
    public const REVOCATION_EXEC_RUNNING = 'RUNNING';
    public const REVOCATION_EXEC_WAITING = 'WAITING';
    public const REVOCATION_EXEC_RETRY_PENDING = 'RETRY_PENDING';
    public const REVOCATION_EXEC_SUCCEEDED = 'SUCCEEDED';
    public const REVOCATION_EXEC_FAILED = 'FAILED';

    // Revocation aggregate statuses (mdu_revocation_operations.aggregate_status)
    public const REVOCATION_AGG_PENDING = 'PENDING';
    public const REVOCATION_AGG_COMPLETED = 'COMPLETED';
    public const REVOCATION_AGG_FAILED = 'FAILED';

    // Revocation target statuses (mdu_revocation_targets.status)
    public const TARGET_PENDING = 'PENDING';
    public const TARGET_WAITING_OFFLINE = 'WAITING_OFFLINE';
    public const TARGET_DISCONNECT_SENT = 'DISCONNECT_SENT';
    public const TARGET_CONFIRMED = 'CONFIRMED';
    public const TARGET_FAILED = 'FAILED';
}
