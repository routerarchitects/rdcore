<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Core\Configure;
use Cake\I18n\FrozenTime;
use Cake\ORM\TableRegistry;

/**
 * Default RADIUSDesk session enforcement executor:
 * - Maps radacct NAS-Identifier / NAS-IP-Address / operator_name to DynamicClients, Nas, Aps, or Nodes.
 * - Dispatches targeted RFC 5176 Disconnect-Request via radclient (or hostapd action for APdesk/MESHdesk).
 * - Verifies actual session termination via radacct.acctstoptime (never treating Disconnect-ACK alone as complete).
 */
class RadiusDisconnectExecutor implements MduSessionEnforcementInterface
{
    public function resolveEndpoint(array $target): array
    {
        $locator = TableRegistry::getTableLocator();
        $nasIdentifier = trim((string)($target['nasidentifier'] ?? ''));
        $nasIp = trim((string)($target['nasipaddress'] ?? ''));
        $operatorName = trim((string)($target['operator_name'] ?? ''));
        $isMduTarget = !empty($target['occupancy_id']);

        $dcTable = $locator->get('DynamicClients');
        $dc = $nasIdentifier !== ''
            ? $dcTable->find()->where(['DynamicClients.nasidentifier' => $nasIdentifier])->contain(['DynamicClientSettings'])->first()
            : null;

        if ($dc) {
            if (isset($target['cloud_id']) && (int)$target['cloud_id'] > 0 && (int)$dc->cloud_id !== (int)$target['cloud_id']) {
                return [
                    'reachable' => false,
                    'deliveryMethod' => 'UNMAPPED',
                    'endpoint' => $nasIp !== '' ? $nasIp : $nasIdentifier,
                    'reason' => 'dynamic_client_cloud_mismatch',
                ];
            }

            if ((int)$dc->active === 0) {
                return [
                    'reachable' => false,
                    'deliveryMethod' => 'DYNAMIC_CLIENT',
                    'endpoint' => $nasIp !== '' ? $nasIp : $nasIdentifier,
                    'reason' => 'dynamic_client_disabled',
                ];
            }

            if (!$isMduTarget && $dc->type !== 'private_psk' && preg_match('/^(a_hosta_|m_hosta_)/', $operatorName) === 1) {
                return $this->resolveHostapdApEndpoint($operatorName, $nasIdentifier, $nasIp);
            }

            $settings = $this->extractDynamicClientSettingsMap($dc);
            $mode = strtolower(trim((string)($settings['coa_delivery_mode'] ?? '')));

            if ($mode === 'direct') {
                return $this->extractCoaEndpointFromDynamicClient($dc, $settings, $nasIp);
            }

            if ($mode === 'owgw_proxy') {
                return $this->extractOwgwProxyEndpointFromDynamicClient($dc, $settings, $nasIdentifier, $nasIp);
            }

            return [
                'reachable' => false,
                'deliveryMethod' => 'UNMAPPED',
                'endpoint' => $nasIp !== '' ? $nasIp : $nasIdentifier,
                'reason' => $mode === '' ? 'missing_coa_delivery_mode' : 'invalid_coa_delivery_mode',
            ];
        }

        if ($isMduTarget) {
            return [
                'reachable' => false,
                'deliveryMethod' => 'UNMAPPED',
                'endpoint' => $nasIp !== '' ? $nasIp : $nasIdentifier,
                'reason' => 'no_reachable_enforcement_endpoint',
            ];
        }

        // Legacy non-MDU NAS table lookup by nasidentifier or nasname (IP)
        $nasTable = $locator->get('Nas');
        $orConditions = [];
        if ($nasIdentifier !== '') {
            $orConditions[] = ['Nas.nasidentifier' => $nasIdentifier];
        }
        if ($nasIp !== '') {
            $orConditions[] = ['Nas.nasname' => $nasIp];
        }

        if ($orConditions !== []) {
            $nas = $nasTable->find()
                ->where(['OR' => $orConditions])
                ->contain(['NaSettings'])
                ->first();

            if ($nas) {
                if ($this->isNasOffline($nas)) {
                    return [
                        'reachable' => false,
                        'deliveryMethod' => 'RADIUS_COA',
                        'endpoint' => sprintf('%s:%d', $nas->nasname ?: $nasIp, (int)($nas->coa_port ?: 3799)),
                        'reason' => 'nas_offline',
                    ];
                }

                $targetIp = $nasIp !== '' ? $nasIp : (string)$nas->nasname;
                $port = (int)($nas->coa_port ?: Configure::read('Mdu.revocation.defaultCoaPort', 3799));
                $secret = (string)($nas->secret ?: '');
                if ($targetIp !== '' && $secret !== '') {
                    return [
                        'reachable' => true,
                        'deliveryMethod' => 'RADIUS_COA',
                        'endpoint' => sprintf('%s:%d', $targetIp, $port),
                        'ip' => $targetIp,
                        'port' => $port,
                        'secret' => $secret,
                    ];
                }
            }
        }

        return [
            'reachable' => false,
            'deliveryMethod' => 'UNMAPPED',
            'endpoint' => $nasIp !== '' ? $nasIp : $nasIdentifier,
            'reason' => 'no_reachable_enforcement_endpoint',
        ];
    }

    public function dispatchDisconnect(array $target, array $endpoint): array
    {
        if (empty($endpoint['reachable'])) {
            return [
                'dispatched' => false,
                'ack' => false,
                'outcome' => 'endpoint_unreachable',
                'retryable' => true,
                'error' => (string)($endpoint['reason'] ?? 'endpoint_unreachable'),
            ];
        }

        $method = (string)($endpoint['deliveryMethod'] ?? '');
        $isMduTarget = !empty($target['occupancy_id']);
        if (($method === 'APDESK_HOSTAPD' || $method === 'MESHDESK_HOSTAPD') && !$isMduTarget) {
            return $this->dispatchHostapdAction($target, $endpoint);
        }

        if ($method === 'RADIUS_COA' || $method === 'OWGW_PROXY') {
            return $this->dispatchRadclientDisconnect($target, $endpoint);
        }

        return [
            'dispatched' => false,
            'ack' => false,
            'outcome' => 'unsupported_or_unsafe_delivery_method',
            'retryable' => false,
            'error' => 'unsupported_delivery_method_' . $method,
        ];
    }

    public function verifyEnforcement(array $target): array
    {
        $radaccts = TableRegistry::getTableLocator()->get('Radaccts');
        $targetCorrelation = (string)($target['target_correlation'] ?? '');
        $radacctId = $target['radacctid'] ?? null;
        $acctUniqueId = (string)($target['acctuniqueid'] ?? '');
        $acctSessionId = (string)($target['acctsessionid'] ?? '');
        $username = (string)($target['username'] ?? '');
        $nasIdent = (string)($target['nasidentifier'] ?? '');

        $isAuthDerived = str_starts_with($targetCorrelation, 'auth:')
            || ($radacctId === null && $acctUniqueId === '' && $acctSessionId === '');

        if ($isAuthDerived) {
            // Optional authoritative AP client verifier (e.g. hostapd get_clients absence check).
            $apVerifier = Configure::read('Mdu.revocation.apClientVerifier');
            if (is_callable($apVerifier)) {
                $apResult = $apVerifier($target);
                if (is_array($apResult) && !empty($apResult['confirmed'])) {
                    return $apResult;
                }
            }

            return [
                'confirmed' => false,
                'sessionClosed' => false,
                'isolationVerified' => false,
                'evidenceInvalidated' => false,
                'reason' => 'auth_only_target_no_ap_confirmation',
            ];
        }

        $query = $radaccts->find();
        if ($radacctId !== null) {
            $query->where(['Radaccts.radacctid' => $radacctId]);
            if ($username !== '') {
                $query->where(['Radaccts.username' => $username]);
            }
            if ($nasIdent !== '') {
                $query->where(['Radaccts.nasidentifier' => $nasIdent]);
            }
        } elseif ($acctUniqueId !== '') {
            $query->where(['Radaccts.acctuniqueid' => $acctUniqueId]);
            if ($username !== '') {
                $query->where(['Radaccts.username' => $username]);
            }
            if ($nasIdent !== '') {
                $query->where(['Radaccts.nasidentifier' => $nasIdent]);
            }
        } else {
            $query->where([
                'Radaccts.acctsessionid' => $acctSessionId,
                'Radaccts.username' => $username,
            ]);
            if ($nasIdent !== '') {
                $query->where(['Radaccts.nasidentifier' => $nasIdent]);
            }
        }

        $row = $query->first();
        if (!$row) {
            return [
                'confirmed' => false,
                'sessionClosed' => false,
                'isolationVerified' => false,
                'evidenceInvalidated' => false,
                'reason' => 'session_record_missing',
            ];
        }

        if ($row->acctstoptime !== null) {
            return [
                'confirmed' => true,
                'sessionClosed' => true,
                'isolationVerified' => false,
                'evidenceInvalidated' => false,
                'reason' => 'radacct_acctstoptime_recorded',
                'details' => [
                    'acctstoptime' => $row->acctstoptime instanceof FrozenTime
                        ? $row->acctstoptime->setTimezone('UTC')->format('Y-m-d\TH:i:s.u\Z')
                        : (string)$row->acctstoptime,
                    'acctterminatecause' => (string)($row->acctterminatecause ?? ''),
                ],
            ];
        }

        return [
            'confirmed' => false,
            'sessionClosed' => false,
            'isolationVerified' => false,
            'evidenceInvalidated' => false,
            'reason' => 'session_still_open_in_radacct',
        ];
    }

    private function extractDynamicClientSettingsMap($dc): array
    {
        $settings = [];
        foreach ((array)($dc->dynamic_client_settings ?? []) as $setting) {
            $settings[(string)$setting->name] = (string)$setting->value;
        }

        return $settings;
    }

    /**
     * Resolve the authoritative active NAS record associated with the Dynamic Client.
     * Prefers an exact Nas.nasidentifier match for the Dynamic Client, then an unambiguous
     * nasname match, and never picks an arbitrary first record when multiple active NAS entries exist.
     *
     * @return array{nas:mixed|null,reason?:string}
     */
    private function resolveAssociatedNasForDynamicClient($dc, string $nasIp): array
    {
        $cloudId = (int)($dc->cloud_id ?? 0);
        if ($cloudId <= 0) {
            return ['nas' => null, 'reason' => 'missing_dynamic_client_cloud'];
        }

        $nasTable = TableRegistry::getTableLocator()->get('Nas');
        $nasIdentifier = trim((string)($dc->nasidentifier ?? ''));
        if ($nasIdentifier !== '') {
            $byIdent = $nasTable->find()
                ->where(['cloud_id' => $cloudId, 'nasidentifier' => $nasIdentifier])
                ->all()
                ->toList();
            if ($byIdent !== []) {
                $activeByIdent = array_values(array_filter($byIdent, static fn($n): bool => (int)$n->active === 1));
                if (count($activeByIdent) === 1) {
                    return ['nas' => $activeByIdent[0]];
                }
                if (count($activeByIdent) > 1) {
                    return ['nas' => null, 'reason' => 'ambiguous_nas_for_dynamic_client'];
                }

                return ['nas' => null, 'reason' => 'nas_disabled'];
            }
        }

        if ($nasIp !== '') {
            $byIp = $nasTable->find()
                ->where(['cloud_id' => $cloudId, 'nasname' => $nasIp])
                ->all()
                ->toList();
            if ($byIp !== []) {
                $activeByIp = array_values(array_filter($byIp, static fn($n): bool => (int)$n->active === 1));
                if (count($activeByIp) === 1) {
                    return ['nas' => $activeByIp[0]];
                }
                if (count($activeByIp) > 1) {
                    return ['nas' => null, 'reason' => 'ambiguous_nas_for_ip'];
                }

                return ['nas' => null, 'reason' => 'nas_disabled'];
            }
        }

        $cloudNas = $nasTable->find()
            ->where(['cloud_id' => $cloudId])
            ->order(['id' => 'ASC'])
            ->all()
            ->toList();
        $activeCloudNas = array_values(array_filter($cloudNas, static fn($n): bool => (int)$n->active === 1));
        if (count($activeCloudNas) === 1) {
            return ['nas' => $activeCloudNas[0]];
        }
        if (count($activeCloudNas) > 1) {
            return ['nas' => null, 'reason' => 'ambiguous_nas_for_cloud'];
        }

        return ['nas' => null, 'reason' => $cloudNas !== [] ? 'nas_disabled' : 'missing_nas_for_cloud'];
    }

    private function resolveDasSecret($nas): array
    {
        if ($nas === null || (int)$nas->active !== 1) {
            return ['secret' => '', 'reason' => 'missing_or_inactive_nas'];
        }

        $nasSecret = trim((string)($nas->secret ?? ''));
        if ($nasSecret === '') {
            return ['secret' => '', 'reason' => 'missing_nas_secret'];
        }

        return ['secret' => $nasSecret];
    }

    private function extractCoaEndpointFromDynamicClient($dc, array $settings, string $nasIp): array
    {
        $nasRes = $this->resolveAssociatedNasForDynamicClient($dc, $nasIp);
        $nas = $nasRes['nas'];
        if ($nas === null) {
            return [
                'reachable' => false,
                'deliveryMethod' => 'UNMAPPED',
                'endpoint' => (string)$dc->nasidentifier,
                'reason' => $nasRes['reason'] ?? 'missing_nas_for_cloud',
            ];
        }

        // Direct delivery requires an authoritative per-AP NAS association (nas.nasidentifier matching
        // the Dynamic Client) so a shared Property NAT IP is never mistaken for an individual AP.
        if (trim((string)($nas->nasidentifier ?? '')) !== trim((string)$dc->nasidentifier)) {
            return [
                'reachable' => false,
                'deliveryMethod' => 'UNMAPPED',
                'endpoint' => (string)$dc->nasidentifier,
                'reason' => 'missing_direct_ap_nas_association',
            ];
        }

        $ip = trim((string)($nas->nasname ?? ''));
        $port = (int)($nas->coa_port ?: Configure::read('Mdu.revocation.defaultCoaPort', 3799));
        if ($this->isNasOffline($nas)) {
            return [
                'reachable' => false,
                'deliveryMethod' => 'RADIUS_COA',
                'endpoint' => sprintf('%s:%d', $ip !== '' ? $ip : (string)$dc->nasidentifier, $port),
                'reason' => 'nas_offline',
            ];
        }

        $secretRes = $this->resolveDasSecret($nas);
        $secret = $secretRes['secret'];

        if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false || $port < 1 || $port > 65535 || $secret === '') {
            return [
                'reachable' => false,
                'deliveryMethod' => 'UNMAPPED',
                'endpoint' => $ip !== '' ? $ip : (string)$dc->nasidentifier,
                'reason' => $secret === ''
                    ? ($secretRes['reason'] ?? 'missing_nas_secret')
                    : 'missing_direct_ap_coa_endpoint',
            ];
        }

        return [
            'reachable' => true,
            'deliveryMethod' => 'RADIUS_COA',
            'endpoint' => sprintf('%s:%d', $ip, $port),
            'ip' => $ip,
            'port' => $port,
            'secret' => $secret,
        ];
    }

    private function extractOwgwProxyEndpointFromDynamicClient($dc, array $settings, string $nasIdentifier, string $nasIp): array
    {
        $apSerial = strtolower(trim((string)($settings['ap_serial'] ?? '')));
        if ($apSerial === '') {
            return [
                'reachable' => false,
                'deliveryMethod' => 'UNMAPPED',
                'endpoint' => $nasIdentifier,
                'reason' => 'missing_ap_serial_for_owgw_proxy',
            ];
        }

        $nasRes = $this->resolveAssociatedNasForDynamicClient($dc, $nasIp);
        $nas = $nasRes['nas'];
        if ($nas === null) {
            return [
                'reachable' => false,
                'deliveryMethod' => 'UNMAPPED',
                'endpoint' => $nasIp !== '' ? $nasIp : $nasIdentifier,
                'reason' => $nasRes['reason'] ?? 'missing_nas_for_cloud',
            ];
        }

        $ip = trim((string)($nas->nasname ?? ''));
        $port = (int)($nas->coa_port ?: Configure::read('Mdu.revocation.defaultCoaPort', 3799));
        if ($this->isNasOffline($nas)) {
            return [
                'reachable' => false,
                'deliveryMethod' => 'OWGW_PROXY',
                'endpoint' => sprintf('%s:%d', $ip !== '' ? $ip : $nasIdentifier, $port),
                'reason' => 'nas_offline',
            ];
        }

        $secretRes = $this->resolveDasSecret($nas);
        $secret = $secretRes['secret'];

        if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false || $port < 1 || $port > 65535 || $secret === '') {
            return [
                'reachable' => false,
                'deliveryMethod' => 'UNMAPPED',
                'endpoint' => $ip !== '' ? $ip : $nasIdentifier,
                'reason' => $secret === ''
                    ? ($secretRes['reason'] ?? 'missing_nas_secret')
                    : 'missing_or_invalid_owgw_coa_endpoint',
            ];
        }

        return [
            'reachable' => true,
            'deliveryMethod' => 'OWGW_PROXY',
            'endpoint' => sprintf('%s:%d', $ip, $port),
            'ip' => $ip,
            'port' => $port,
            'secret' => $secret,
            'apSerial' => $apSerial,
            'details' => [
                'nasidentifier' => $nasIdentifier,
                'apSerial' => $apSerial,
                'coaIp' => $ip,
                'coaPort' => $port,
                'nasId' => (int)$nas->id,
            ],
        ];
    }

    private function isNasOffline($nas): bool
    {
        if (($nas->monitor ?? 'off') === 'off') {
            return false;
        }
        if (!($nas->last_contact instanceof FrozenTime)) {
            return true;
        }
        $deadAfter = (int)($nas->heartbeat_dead_after ?: 600);

        return $nas->last_contact->addSeconds($deadAfter) < FrozenTime::now('UTC');
    }

    private function resolveHostapdApEndpoint(string $operatorName, string $nasIdentifier, string $nasIp): array
    {
        $locator = TableRegistry::getTableLocator();
        if (preg_match('/^a_hosta_(\d+)_(\d+)_(\d+)_(\d+)$/', $operatorName, $m) === 1) {
            $entryId = (int)$m[2];
            $apId = (int)$m[4];
            $ap = $locator->get('Aps')->find()->where(['Aps.id' => $apId])->first();
            if (!$ap) {
                return [
                    'reachable' => false,
                    'deliveryMethod' => 'APDESK_HOSTAPD',
                    'endpoint' => 'ap:' . $apId,
                    'reason' => 'ap_not_found',
                ];
            }
            if (isset($ap->state) && $ap->state === 'down') {
                return [
                    'reachable' => false,
                    'deliveryMethod' => 'APDESK_HOSTAPD',
                    'endpoint' => 'ap:' . $apId,
                    'reason' => 'ap_offline',
                ];
            }

            return [
                'reachable' => true,
                'deliveryMethod' => 'APDESK_HOSTAPD',
                'endpoint' => 'ap:' . $apId,
                'details' => ['ap_id' => $apId, 'entry_id' => $entryId],
            ];
        }

        if (preg_match('/^m_hosta_(\d+)_(\d+)_(\d+)_(\d+)$/', $operatorName, $m) === 1) {
            $entryId = (int)$m[2];
            $nodeId = (int)$m[4];
            $node = $locator->get('Nodes')->find()->where(['Nodes.id' => $nodeId])->first();
            if (!$node) {
                return [
                    'reachable' => false,
                    'deliveryMethod' => 'MESHDESK_HOSTAPD',
                    'endpoint' => 'node:' . $nodeId,
                    'reason' => 'node_not_found',
                ];
            }
            if (isset($node->state) && $node->state === 'down') {
                return [
                    'reachable' => false,
                    'deliveryMethod' => 'MESHDESK_HOSTAPD',
                    'endpoint' => 'node:' . $nodeId,
                    'reason' => 'node_offline',
                ];
            }

            return [
                'reachable' => true,
                'deliveryMethod' => 'MESHDESK_HOSTAPD',
                'endpoint' => 'node:' . $nodeId,
                'details' => ['node_id' => $nodeId, 'entry_id' => $entryId],
            ];
        }

        return [
            'reachable' => false,
            'deliveryMethod' => 'UNMAPPED',
            'endpoint' => $nasIp !== '' ? $nasIp : $nasIdentifier,
            'reason' => 'invalid_operator_name_mapping',
        ];
    }

    private function dispatchHostapdAction(array $target, array $endpoint): array
    {
        $locator = TableRegistry::getTableLocator();
        $details = $endpoint['details'] ?? [];
        $mac = (string)($target['callingstationid'] ?? '');
        $entryId = (int)($details['entry_id'] ?? 0);
        if ($mac === '' || $entryId <= 0) {
            return [
                'dispatched' => false,
                'ack' => false,
                'retryable' => false,
                'error' => 'missing_callingstationid_or_entry_id',
            ];
        }

        $command = sprintf('/etc/MESHdesk/utils/hostapd_disconnect.lua %s %d', escapeshellarg($mac), $entryId);
        if (($endpoint['deliveryMethod'] ?? '') === 'APDESK_HOSTAPD') {
            $apActions = $locator->get('ApActions');
            $entity = $apActions->newEntity([
                'ap_id' => (int)$details['ap_id'],
                'command' => $command,
                'action' => 'execute',
                'status' => 'awaiting',
            ]);
            $saved = $apActions->save($entity);

            return [
                'dispatched' => (bool)$saved,
                'apiAccepted' => (bool)$saved,
                'ack' => false,
                'outcome' => $saved ? 'queued_unacknowledged' : 'queue_failed',
                'retryable' => !$saved,
                'details' => ['ap_action_id' => $saved ? $saved->id : null],
            ];
        }

        $nodeActions = $locator->get('NodeActions');
        $entity = $nodeActions->newEntity([
            'node_id' => (int)$details['node_id'],
            'command' => $command,
            'action' => 'execute',
            'status' => 'awaiting',
        ]);
        $saved = $nodeActions->save($entity);

        return [
            'dispatched' => (bool)$saved,
            'apiAccepted' => (bool)$saved,
            'ack' => false,
            'outcome' => $saved ? 'queued_unacknowledged' : 'queue_failed',
            'retryable' => !$saved,
            'details' => ['node_action_id' => $saved ? $saved->id : null],
        ];
    }

    private function dispatchRadclientDisconnect(array $target, array $endpoint): array
    {
        $radclient = (string)Configure::read('Mdu.revocation.radclientPath', '/usr/bin/radclient');
        if (!is_executable($radclient)) {
            return [
                'dispatched' => false,
                'ack' => false,
                'outcome' => 'delivery_failure',
                'retryable' => true,
                'error' => 'radclient_not_executable',
            ];
        }

        $isOwgwProxy = ((string)($endpoint['deliveryMethod'] ?? '')) === 'OWGW_PROXY';
        $attrs = [];
        if (!empty($target['username'])) {
            $attrs[] = "User-Name = '" . $this->escapeRadiusAttr((string)$target['username']) . "'";
        }
        // Omit NAS-IP-Address for OWGW_PROXY because AP radius-gw-proxy rewrites TLV_NAS_IP
        // in-place to 127.0.0.1 without recomputing the Request Authenticator.
        if (!$isOwgwProxy && !empty($target['nasipaddress'])) {
            $attrs[] = "NAS-IP-Address = '" . $this->escapeRadiusAttr((string)$target['nasipaddress']) . "'";
        }
        if (!empty($target['nasidentifier'])) {
            $attrs[] = "NAS-Identifier = '" . $this->escapeRadiusAttr((string)$target['nasidentifier']) . "'";
        }
        if (!empty($target['callingstationid'])) {
            $attrs[] = "Calling-Station-Id = '" . $this->escapeRadiusAttr((string)$target['callingstationid']) . "'";
        }
        if ($isOwgwProxy) {
            $apSerial = trim((string)($endpoint['apSerial'] ?? $endpoint['details']['apSerial'] ?? ''));
            if ($apSerial === '') {
                return [
                    'dispatched' => false,
                    'ack' => false,
                    'outcome' => 'permanent_config_failure',
                    'retryable' => false,
                    'error' => 'missing_ap_serial_for_owgw_proxy',
                ];
            }
            $attrs[] = "TIP-Serial = '" . $this->escapeRadiusAttr($apSerial) . "'";
        }

        if ($attrs === []) {
            return [
                'dispatched' => false,
                'ack' => false,
                'outcome' => 'permanent_config_failure',
                'retryable' => false,
                'error' => 'no_radius_disconnect_attributes',
            ];
        }

        $retries = max(1, (int)Configure::read('Mdu.revocation.coaRetries', 2));
        $timeout = max(1, (int)Configure::read('Mdu.revocation.coaTimeoutSeconds', 3));
        $dest = sprintf('%s:%d', (string)$endpoint['ip'], (int)$endpoint['port']);
        $secret = (string)$endpoint['secret'];

        $cmd = sprintf(
            '%s -c 1 -r %d -t %d -x %s disconnect %s',
            escapeshellcmd($radclient),
            $retries,
            $timeout,
            escapeshellarg($dest),
            escapeshellarg($secret)
        );

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($proc)) {
            return [
                'dispatched' => false,
                'ack' => false,
                'outcome' => 'delivery_failure',
                'retryable' => true,
                'error' => 'failed_to_spawn_radclient',
            ];
        }

        fwrite($pipes[0], implode(",\n", $attrs) . "\n");
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]) ?: '';
        $stderr = stream_get_contents($pipes[2]) ?: '';
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($proc);

        $combined = trim($stdout . "\n" . $stderr);
        if ($exitCode === 0 && preg_match('/Received\s+Disconnect-ACK/i', $combined) === 1) {
            return [
                'dispatched' => true,
                'ack' => true,
                'outcome' => 'ack_received',
                'timeout' => false,
                'confirmed' => false,
                'retryable' => false,
                'rawOutput' => substr($combined, 0, 1000),
            ];
        }

        if (preg_match('/Received\s+Disconnect-NAK/i', $combined) === 1) {
            $errorCause = null;
            if (preg_match('/Error-Cause\s*=\s*([^\r\n,]+)/i', $combined, $m) === 1) {
                $errorCause = trim($m[1]);
            }

            return [
                'dispatched' => true,
                'ack' => false,
                'outcome' => 'nak_received',
                'timeout' => false,
                'nak' => true,
                'errorCause' => $errorCause,
                'confirmed' => false,
                'retryable' => false,
                'error' => $errorCause !== null ? ('disconnect_nak_received:' . $errorCause) : 'disconnect_nak_received',
                'rawOutput' => substr($combined, 0, 1000),
            ];
        }

        $packetSent = preg_match('/Sending\s+Disconnect-Request/i', $combined) === 1
            || preg_match('/no\s+reply\s+from\s+server/i', $combined) === 1;
        if ($packetSent) {
            return [
                'dispatched' => true,
                'ack' => false,
                'outcome' => 'timeout',
                'timeout' => true,
                'confirmed' => false,
                'retryable' => true,
                'error' => 'disconnect_timeout_no_ap_response',
                'rawOutput' => substr($combined, 0, 1000),
            ];
        }

        return [
            'dispatched' => false,
            'ack' => false,
            'outcome' => 'delivery_failure',
            'timeout' => false,
            'confirmed' => false,
            'retryable' => true,
            'error' => 'radclient_local_dispatch_failure',
            'rawOutput' => substr($combined, 0, 1000),
        ];
    }

    private function escapeRadiusAttr(string $value): string
    {
        return str_replace(["\\", "'", "\r", "\n"], ["\\\\", "\\'", '', ''], $value);
    }
}
