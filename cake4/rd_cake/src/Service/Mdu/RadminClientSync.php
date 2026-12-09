<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Core\Configure;

/**
 * Invokes radmin_wrapper.pl del_client to evict cached FreeRADIUS dynamic clients
 * and interprets radmin exit status and output accurately.
 */
class RadminClientSync implements RadiusRuntimeSyncInterface
{
    public function evictClient(string $ipAddress): array
    {
        $ip = trim($ipAddress);
        if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return [
                'ok' => false,
                'status' => 'failed',
                'alreadyAbsent' => false,
                'exitCode' => 1,
                'output' => 'Invalid IP address for radmin eviction',
            ];
        }

        if ((bool)Configure::read('Mdu.nas.disableRuntimeSync', false)) {
            return [
                'ok' => false,
                'status' => 'disabled',
                'disabled' => true,
                'alreadyAbsent' => false,
                'exitCode' => 0,
                'output' => 'Runtime synchronization is disabled by configuration',
            ];
        }

        $wrapper = (string)Configure::read(
            'Mdu.nas.radminWrapperPath',
            '/var/www/html/cake4/rd_cake/setup/scripts/radmin_wrapper.pl'
        );
        $useSudo = (bool)Configure::read('Mdu.nas.useSudo', true);

        $prefix = $useSudo ? 'sudo ' : '';
        $cmd = sprintf('%s%s del_client %s 2>&1', $prefix, escapeshellarg($wrapper), escapeshellarg($ip));
        $output = [];
        $code = 0;
        @exec($cmd, $output, $code);

        $outText = trim(implode("\n", $output));
        if ($code === 0) {
            return [
                'ok' => true,
                'status' => 'evicted',
                'alreadyAbsent' => false,
                'exitCode' => 0,
                'output' => $outText,
            ];
        }

        if ($this->isEstablishedAbsent($outText)) {
            return [
                'ok' => true,
                'status' => 'already_absent',
                'alreadyAbsent' => true,
                'exitCode' => $code,
                'output' => $outText,
            ];
        }

        return [
            'ok' => false,
            'status' => 'failed',
            'alreadyAbsent' => false,
            'exitCode' => $code,
            'output' => $outText !== '' ? $outText : sprintf('radmin wrapper exited with status %d', $code),
        ];
    }

    private function isEstablishedAbsent(string $output): bool
    {
        $lower = strtolower($output);
        if ($lower === '') {
            return false;
        }

        foreach ([
            'failed connecting',
            'no such file or directory',
            'permission denied',
            'connection refused',
            'sudo:',
            'command not found',
            'failed to execute',
        ] as $transportErr) {
            if (str_contains($lower, $transportErr)) {
                return false;
            }
        }

        return str_contains($lower, 'no such client')
            || str_contains($lower, 'was not dynamically defined');
    }
}
