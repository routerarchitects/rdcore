<?php
declare(strict_types=1);

namespace App\Service\Mdu;

/**
 * Runtime synchronization contract for FreeRADIUS NAS client cache invalidation.
 */
interface RadiusRuntimeSyncInterface
{
    /**
     * Evict any cached dynamic client entry for the given source IP so the next
     * RADIUS packet reloads fresh NAS configuration from SQL without restarting FreeRADIUS.
     *
     * Status values:
     * - 'evicted' / 'already_absent' (`ok: true`): Runtime cache entry confirmed removed/absent.
     * - 'disabled' (`ok: false`): Runtime sync skipped because configuration disabled it.
     * - 'failed' (`ok: false`): Eviction failed and must be retried.
     *
     * @return array{ok:bool,status:string,alreadyAbsent:bool,exitCode:int,output:string,disabled?:bool}
     */
    public function evictClient(string $ipAddress): array;
}
