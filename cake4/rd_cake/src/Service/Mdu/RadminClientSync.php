<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Core\Configure;

/**
 * Invokes radmin_wrapper.pl del_client via sudo to evict cached FreeRADIUS dynamic clients.
 */
class RadminClientSync implements RadiusRuntimeSyncInterface
{
    public function evictClient(string $ipAddress): array
    {
        $ip = trim($ipAddress);
        if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return ['ok' => false, 'output' => 'Invalid IP address for radmin eviction'];
        }

        if ((bool)Configure::read('Mdu.nas.disableRuntimeSync', false)) {
            return ['ok' => true, 'output' => 'Runtime sync disabled by configuration'];
        }

        $wrapper = (string)Configure::read(
            'Mdu.nas.radminWrapperPath',
            '/var/www/html/cake4/rd_cake/setup/scripts/radmin_wrapper.pl'
        );

        $cmd = sprintf('sudo %s del_client %s 2>&1', escapeshellarg($wrapper), escapeshellarg($ip));
        $output = [];
        $code = 0;
        @exec($cmd, $output, $code);

        return [
            'ok' => ($code === 0),
            'output' => trim(implode("\n", $output)),
        ];
    }
}
