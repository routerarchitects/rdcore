<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Database\Connection;
use Cake\ORM\TableRegistry;

/**
 * Authentication-driven revocation target discovery and replacement credential safety checks.
 *
 * All methods execute within the caller's existing database transaction and lock scope.
 */
class MduRevocationTargetDiscovery
{
    /**
     * Discover revocation targets solely from successful PPSK authentication events
     * (`mdu_ppsk_auth_events`) within the caller-owned transaction and lock scope.
     */
    public function discoverOpenSessionsForRevocationLocked(Connection $conn, $lockedOp): int
    {
        $locator = TableRegistry::getTableLocator();
        $credsTable = $locator->get('MduCredentials');
        $targetsTable = $locator->get('MduRevocationTargets');

        if ($lockedOp->revocation_scope === 'CORRECTIVE_CREDENTIAL') {
            if (!empty($lockedOp->target_credential_ref)) {
                $creds = $credsTable->find()
                    ->where([
                        'occupancy_id' => $lockedOp->occupancy_id,
                        'credential_ref' => $lockedOp->target_credential_ref,
                    ])
                    ->all()
                    ->toList();
            } elseif (!empty($lockedOp->target_operation_id)) {
                $opsTable = $locator->get('MduPpskOperations');
                $targetOp = $opsTable->find()
                    ->where([
                        'operation_id' => $lockedOp->target_operation_id,
                        'occupancy_id' => $lockedOp->occupancy_id,
                    ])
                    ->first();
                $creds = $credsTable->find()
                    ->where([
                        'occupancy_id' => $lockedOp->occupancy_id,
                        'created_operation_id' => $lockedOp->target_operation_id,
                    ])
                    ->all()
                    ->toList();
                if ($creds === [] && $targetOp !== null && $targetOp->credential_id !== null) {
                    $linkedCred = $credsTable->find()
                        ->where([
                            'id' => (int)$targetOp->credential_id,
                            'occupancy_id' => $lockedOp->occupancy_id,
                        ])
                        ->first();
                    if ($linkedCred !== null) {
                        $creds[] = $linkedCred;
                    }
                }
            } else {
                return 0;
            }
        } else {
            $creds = $credsTable->find()
                ->where(['occupancy_id' => $lockedOp->occupancy_id])
                ->all()
                ->toList();
        }
        if ($creds === []) {
            return 0;
        }

        $usernamesToCredRef = [];
        $credRefs = [];
        foreach ($creds as $cred) {
            if ($cred->status === 'ACTIVE') {
                continue;
            }
            $usernamesToCredRef[$cred->username] = $cred->credential_ref;
            $credRefs[] = (string)$cred->credential_ref;
        }
        if ($usernamesToCredRef === []) {
            return 0;
        }

        $insertedOrEnriched = 0;

        $existingTargets = $targetsTable->find()
            ->where(['revocation_operation_id' => $lockedOp->operation_id])
            ->epilog('FOR UPDATE')
            ->all()
            ->toList();

        // 1. Primary source: successful PPSK authentication events (`mdu_ppsk_auth_events`).
        $placeholders = implode(', ', array_fill(0, count($credRefs), '?'));
        $authStmt = $conn->prepare(
            "SELECT id, credential_ref, username, callingstationid, nasidentifier, nasipaddress, calledstationid, authdate
             FROM mdu_ppsk_auth_events
             WHERE credential_ref IN ($placeholders)
               AND occupancy_id = ?
             ORDER BY id ASC"
        );
        $authStmt->execute(array_merge($credRefs, [(string)$lockedOp->occupancy_id]));
        $authRows = $authStmt->fetchAll('assoc');

        foreach ($authRows as $authRow) {
            $credRef = (string)$authRow['credential_ref'];
            $uname = (string)$authRow['username'];
            $normMac = $this->normalizeMacAddress((string)$authRow['callingstationid']);
            $nasIdent = (string)$authRow['nasidentifier'];
            $nasIp = (string)$authRow['nasipaddress'];
            $called = (string)$authRow['calledstationid'];

            $alreadyCovered = false;
            foreach ($existingTargets as $et) {
                if ((string)$et->username === $uname
                    && $this->normalizeMacAddress((string)$et->callingstationid) === $normMac
                    && (string)$et->nasidentifier === $nasIdent
                    && (string)$et->nasipaddress === $nasIp
                ) {
                    $alreadyCovered = true;
                    break;
                }
            }
            if ($alreadyCovered) {
                continue;
            }

            $authCorrelation = 'auth:' . sha1($credRef . '|' . $normMac . '|' . $nasIdent . '|' . $nasIp);
            $authEvidence = json_encode([
                'source' => 'mdu_ppsk_auth_events',
                'authEventId' => (int)$authRow['id'],
                'authDate' => (string)$authRow['authdate'],
            ]);
            $insAuth = $conn->prepare(
                "INSERT IGNORE INTO mdu_revocation_targets
                 (revocation_operation_id, target_correlation, occupancy_id, credential_ref, radacctid,
                  username, acctsessionid, acctuniqueid, callingstationid, calledstationid,
                  nasidentifier, nasipaddress, operator_name, delivery_method, enforcement_endpoint,
                  status, evidence_json, created, modified)
                 VALUES (?, ?, ?, ?, NULL, ?, '', '', ?, ?, ?, ?, '', 'RADIUS_COA', '', 'PENDING', ?, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))"
            );
            $insAuth->execute([
                $lockedOp->operation_id,
                $authCorrelation,
                $lockedOp->occupancy_id,
                $credRef,
                $uname,
                $normMac,
                $called,
                $nasIdent,
                $nasIp,
                $authEvidence,
            ]);
            if ($insAuth->rowCount() > 0) {
                $insertedOrEnriched++;
                $existingTargets[] = (object)[
                    'radacctid' => null,
                    'username' => $uname,
                    'callingstationid' => $normMac,
                    'nasidentifier' => $nasIdent,
                    'nasipaddress' => $nasIp,
                ];
            }
        }

        return $insertedOrEnriched;
    }

    /**
     * Check whether the target client MAC has authenticated using an active replacement credential
     * for the same occupancy.
     */
    public function isTargetMacUsingNewerReplacementCredential(Connection $conn, $lockedOp, $target): bool
    {
        $mac = $this->normalizeMacAddress((string)$target->callingstationid);
        if ($mac === '') {
            return false;
        }

        $stmt = $conn->prepare(
            "SELECT e.id
             FROM mdu_ppsk_auth_events e
             INNER JOIN mdu_credentials c ON c.credential_ref = e.credential_ref
             WHERE e.occupancy_id = ?
               AND e.callingstationid = ?
               AND e.credential_ref != ?
               AND c.status = 'ACTIVE'
             ORDER BY e.authdate DESC
             LIMIT 1"
        );
        $stmt->execute([
            (string)$lockedOp->occupancy_id,
            $mac,
            (string)($target->credential_ref ?? ''),
        ]);

        return $stmt->fetch('assoc') !== false;
    }

    public function normalizeMacAddress(string $mac): string
    {
        $upper = strtoupper(trim($mac));
        if (preg_match('/([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})[-:]?([0-9A-F]{2})/', $upper, $m) === 1) {
            return sprintf('%s-%s-%s-%s-%s-%s', $m[1], $m[2], $m[3], $m[4], $m[5], $m[6]);
        }

        return $upper;
    }

    public function isUsernameCurrentlyActiveCredential(string $username): bool
    {
        if ($username === '') {
            return false;
        }
        $count = TableRegistry::getTableLocator()->get('MduCredentials')->find()
            ->where(['username' => $username, 'status' => 'ACTIVE'])
            ->count();

        return $count > 0;
    }
}
