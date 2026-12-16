<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Database\Connection;

/**
 * Shared occupancy fence row creation and locking helper.
 * Operates strictly within the caller-owned transaction.
 */
final class MduOccupancyFenceManager
{
    public function ensureAndLock(Connection $conn, string $occupancyId): void
    {
        $stmt = $conn->prepare(
            "INSERT INTO mdu_occupancy_fences (occupancy_id, access_generation, authorization_state, created, modified)
             VALUES (?, 0, 'ABSENT', UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))
             ON DUPLICATE KEY UPDATE id = id"
        );
        $stmt->execute([$occupancyId]);
    }
}
