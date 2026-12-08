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
     * @return array{ok:bool,status:string,alreadyAbsent:bool,exitCode:int,output:string}
     */
    public function evictClient(string $ipAddress): array;
}
