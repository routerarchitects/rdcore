<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\ORM\TableRegistry;

/**
 * Shared transactional cascade deletion and MDU lifecycle safety checks
 * for Realms and Clouds (used by both /api/v1/mdu/* and legacy UI controllers).
 */
class MduCascadeDeletionHelper
{
    private const EXTRA_CLOUD_TABLES = [
        'accel_profiles',
        'accel_servers',
        'ap_profiles',
        'firewall_profiles',
        'home_server_pools',
        'import_failures',
        'isp_specifics',
        'mac_actions',
        'mac_aliases',
        'meshes',
        'multi_wan_profiles',
        'openvpn_servers',
        'passpoint_profiles',
        'passpoint_uplinks',
        'private_psks',
        'sqm_profiles',
        'wireguard_servers',
    ];

    /**
     * Check whether any active MDU credentials, authorized occupancy fences,
     * unresolved revocations, or ambiguous PENDING_UNKNOWN provisioning operations
     * bind to the target Realms or Cloud. Must be called AFTER locking parent rows.
     */
    public function checkMduLifecycleSafety($conn, array $realmIds, ?int $cloudId = null): ?array
    {
        $realmIds = array_values(array_unique(array_filter(array_map('intval', $realmIds), static fn(int $v): bool => $v > 0)));
        if ($realmIds === [] && $cloudId === null) {
            return null;
        }

        // 1a. Active / disabled non-revoked MDU credentials in target Realms (or Cloud PermanentUsers)
        $credClauses = [];
        $credParams = [];
        if ($realmIds !== []) {
            $in = $this->bindIntList($realmIds, 'cr_rid_', $credParams);
            $credClauses[] = "realm_id IN ($in)";
        }
        if ($cloudId !== null) {
            $credParams['cr_cloud_id'] = $cloudId;
            $credClauses[] = 'permanent_user_id IN (SELECT id FROM permanent_users WHERE cloud_id = :cr_cloud_id)';
        }
        $activeCredsRow = $conn->execute(
            'SELECT COUNT(*) AS cnt FROM mdu_credentials WHERE status != \'REVOKED\' AND (' . implode(' OR ', $credClauses) . ') LOCK IN SHARE MODE',
            $credParams
        )->fetch('assoc');
        $activeCredsCount = (int)($activeCredsRow['cnt'] ?? 0);

        // 1b. Non-terminal AUTHORIZED occupancy fences bound to target Realms
        $authFenceCount = 0;
        if ($realmIds !== []) {
            $fenceParams = [];
            $in = $this->bindIntList($realmIds, 'fn_rid_', $fenceParams);
            $fenceRow = $conn->execute(
                "SELECT COUNT(*) AS cnt FROM mdu_occupancy_fences WHERE authorization_state = 'AUTHORIZED' AND realm_id IN ($in) LOCK IN SHARE MODE",
                $fenceParams
            )->fetch('assoc');
            $authFenceCount = (int)($fenceRow['cnt'] ?? 0);
        }

        if ($activeCredsCount > 0 || $authFenceCount > 0) {
            return [
                'status' => 409,
                'body' => [
                    'success' => false,
                    'errorCode' => 'MDU_ACTIVE_CREDENTIALS_EXIST',
                    'message' => 'Cannot delete resource while active MDU PPSK credentials or authorized occupancy fences exist; revoke access first.',
                    'details' => [
                        'activeCredentials' => $activeCredsCount,
                        'authorizedFences' => $authFenceCount,
                        'requiredAction' => 'POST /api/v1/ppsk/revoke',
                    ],
                ],
            ];
        }

        // 2. Unresolved revocation operations for occupancies associated with target Realms/Cloud
        $revOccUnions = [];
        $revParams = [];
        if ($realmIds !== []) {
            $in1 = $this->bindIntList($realmIds, 'rv_fn_', $revParams);
            $in2 = $this->bindIntList($realmIds, 'rv_cr_', $revParams);
            $in3 = $this->bindIntList($realmIds, 'rv_op_', $revParams);
            $revOccUnions[] = "SELECT occupancy_id FROM mdu_occupancy_fences WHERE realm_id IN ($in1)";
            $revOccUnions[] = "SELECT occupancy_id FROM mdu_credentials WHERE realm_id IN ($in2)";
            $revOccUnions[] = "SELECT occupancy_id FROM mdu_ppsk_operations WHERE realm_id IN ($in3)";
        }
        if ($cloudId !== null) {
            $revParams['rv_cloud_id'] = $cloudId;
            $revOccUnions[] = 'SELECT c.occupancy_id FROM mdu_credentials c INNER JOIN permanent_users p ON p.id = c.permanent_user_id WHERE p.cloud_id = :rv_cloud_id';
        }
        if ($revOccUnions !== []) {
            $unresolvedRows = $conn->execute(
                'SELECT DISTINCT r.operation_id
                 FROM mdu_revocation_operations r
                 INNER JOIN (' . implode(' UNION ', $revOccUnions) . ') occ ON occ.occupancy_id = r.occupancy_id
                 WHERE r.aggregate_status != \'COMPLETED\'
                 ORDER BY r.id ASC
                 LOCK IN SHARE MODE',
                $revParams
            )->fetchAll('assoc');

            if ($unresolvedRows !== []) {
                $opIds = array_map(static fn(array $r): string => (string)$r['operation_id'], $unresolvedRows);

                return [
                    'status' => 409,
                    'body' => [
                        'success' => false,
                        'errorCode' => 'MDU_REVOCATION_UNRESOLVED',
                        'message' => 'Cannot delete resource while MDU revocation operations remain incomplete; retry or complete revocation first.',
                        'details' => [
                            'unresolvedRevocationCount' => count($opIds),
                            'operationIds' => array_slice($opIds, 0, 10),
                            'requiredAction' => 'POST /api/v1/ppsk/revocations/{operationId}/retry',
                        ],
                    ],
                ];
            }
        }

        // 3. Ambiguous / in-flight PPSK provisioning operations (PENDING_UNKNOWN)
        if ($realmIds !== []) {
            $opParams = [];
            $in = $this->bindIntList($realmIds, 'op_rid_', $opParams);
            $pendingOpRows = $conn->execute(
                "SELECT operation_id
                 FROM mdu_ppsk_operations
                 WHERE realm_id IN ($in)
                   AND logical_result = 'PENDING_UNKNOWN'
                 ORDER BY id ASC
                 LOCK IN SHARE MODE",
                $opParams
            )->fetchAll('assoc');

            if ($pendingOpRows !== []) {
                $opIds = array_map(static fn(array $r): string => (string)$r['operation_id'], $pendingOpRows);

                return [
                    'status' => 409,
                    'body' => [
                        'success' => false,
                        'errorCode' => 'MDU_PROVISIONING_IN_FLIGHT',
                        'message' => 'Cannot delete resource while ambiguous MDU provisioning operations remain unreconciled.',
                        'details' => [
                            'pendingOperationsCount' => count($opIds),
                            'operationIds' => array_slice($opIds, 0, 10),
                            'requiredAction' => 'GET /api/v1/ppsk/operations/{operationId}',
                        ],
                    ],
                ];
            }
        }

        return null;
    }

    /**
     * Lock Dynamic Clients bound to deleting Realms in ascending ID order, fail closed
     * (set active = 0) on any Dynamic Client losing its final Realm association, and
     * remove dynamic_client_realms rows for the deleted Realms while preserving the
     * Dynamic Client entities themselves (including cross-Cloud Dynamic Clients).
     *
     * @return array{disabledDynamicClientIds:int[],preservedCrossCloudDynamicClientIds:int[],deletedBindingsCount:int}
     */
    public function handleDynamicClientsForDeletedRealms($conn, array $deletingRealmIds, ?int $deletingCloudId = null): array
    {
        $deletingRealmIds = array_values(array_unique(array_filter(array_map('intval', $deletingRealmIds), static fn(int $v): bool => $v > 0)));
        if ($deletingRealmIds === []) {
            return [
                'disabledDynamicClientIds' => [],
                'preservedCrossCloudDynamicClientIds' => [],
                'deletedBindingsCount' => 0,
            ];
        }

        $dcrTable = TableRegistry::getTableLocator()->get('DynamicClientRealms');
        $dcTable = TableRegistry::getTableLocator()->get('DynamicClients');

        $boundRows = $dcrTable->find()
            ->select(['dynamic_client_id'])
            ->where(['realm_id IN' => $deletingRealmIds])
            ->distinct(['dynamic_client_id'])
            ->all()
            ->toList();

        $boundDcIds = array_values(array_unique(array_filter(
            array_map(static fn($r): int => (int)$r->dynamic_client_id, $boundRows),
            static fn(int $v): bool => $v > 0
        )));
        sort($boundDcIds);

        $disabledDcIds = [];
        $preservedCrossCloudDcIds = [];

        if ($boundDcIds !== []) {
            // Level 3 lock in ascending ID order
            $lockedDcs = $dcTable->find()
                ->where(['DynamicClients.id IN' => $boundDcIds])
                ->order(['DynamicClients.id' => 'ASC'])
                ->epilog('FOR UPDATE')
                ->all()
                ->toList();

            foreach ($lockedDcs as $dc) {
                $dcId = (int)$dc->id;
                if ($deletingCloudId !== null && (int)$dc->cloud_id === $deletingCloudId) {
                    continue;
                }

                if ($deletingCloudId !== null && (int)$dc->cloud_id !== $deletingCloudId) {
                    $preservedCrossCloudDcIds[] = $dcId;
                }

                $remainingRows = $dcrTable->find()
                    ->select(['id', 'realm_id'])
                    ->where([
                        'dynamic_client_id' => $dcId,
                        'realm_id NOT IN' => $deletingRealmIds,
                    ])
                    ->epilog('FOR UPDATE')
                    ->all()
                    ->toList();
                $remainingCount = count($remainingRows);

                if ($remainingCount === 0 && (int)$dc->active !== 0) {
                    $dc->active = 0;
                    if (!$dcTable->save($dc, ['atomic' => false])) {
                        throw new \RuntimeException(sprintf('Failed to fail-closed disable Dynamic Client %d.', $dcId));
                    }
                    $disabledDcIds[] = $dcId;
                }
            }
        }

        $deletedBindingsCount = $dcrTable->deleteAll(['realm_id IN' => $deletingRealmIds]);

        return [
            'disabledDynamicClientIds' => $disabledDcIds,
            'preservedCrossCloudDynamicClientIds' => $preservedCrossCloudDcIds,
            'deletedBindingsCount' => (int)$deletedBindingsCount,
        ];
    }

    /**
     * Cascade-delete a Realm and its owned non-MDU resources inside an active transaction,
     * preserving MDU lifecycle/evidence tables and cross-Cloud/NAS entities.
     */
    public function deleteRealmEntitiesInTransaction(
        $conn,
        $realmEntity,
        ?int $deletingCloudId = null,
        bool $dynamicClientsAlreadyHandled = false
    ): array {
        $realmId = (int)$realmEntity->id;
        $locator = TableRegistry::getTableLocator();
        $realmsTable = $locator->get('Realms');
        $tablesMap = array_flip($conn->getSchemaCollection()->listTables());

        $dcImpact = [
            'disabledDynamicClientIds' => [],
            'preservedCrossCloudDynamicClientIds' => [],
            'deletedBindingsCount' => 0,
        ];
        if (!$dynamicClientsAlreadyHandled) {
            $dcImpact = $this->handleDynamicClientsForDeletedRealms($conn, [$realmId], $deletingCloudId);
        }

        $deletedPermanentUsers = $this->deleteEntitiesWithCallbacks($locator->get('PermanentUsers'), ['PermanentUsers.realm_id' => $realmId], true);
        $deletedVouchers = $this->deleteEntitiesWithCallbacks($locator->get('Vouchers'), ['Vouchers.realm_id' => $realmId], false);
        $deletedDevices = $this->deleteEntitiesWithCallbacks($locator->get('Devices'), ['Devices.realm_id' => $realmId], false);

        foreach ([
            'NaRealms' => 'realm_id',
            'DynamicDetailSocialLogins' => 'realm_id',
            'RealmVlans' => 'realm_id',
            'RealmSsids' => 'realm_id',
            'RealmPmks' => 'realm_id',
            'RealmAdmins' => 'realm_id',
            'RealmPasspointProfiles' => 'realm_id',
        ] as $alias => $col) {
            $locator->get($alias)->deleteAll([$col => $realmId]);
        }

        foreach (['realm_mac_users', 'social_login_user_realms'] as $rawTable) {
            if (isset($tablesMap[$rawTable])) {
                $conn->execute("DELETE FROM `$rawTable` WHERE realm_id = :realm_id", ['realm_id' => $realmId]);
            }
        }

        if ($deletingCloudId === null) {
            foreach (['dynamic_details', 'ap_profile_entries', 'mesh_entries'] as $nullableRefTable) {
                if (isset($tablesMap[$nullableRefTable])) {
                    $conn->execute(
                        "UPDATE `$nullableRefTable` SET realm_id = NULL WHERE realm_id = :realm_id",
                        ['realm_id' => $realmId]
                    );
                }
            }
        }

        if (!$realmsTable->delete($realmEntity, ['atomic' => false])) {
            throw new \RuntimeException(sprintf('Failed to delete Realm %d.', $realmId));
        }

        return [
            'disabledDynamicClientIds' => $dcImpact['disabledDynamicClientIds'],
            'preservedCrossCloudDynamicClientIds' => $dcImpact['preservedCrossCloudDynamicClientIds'],
            'deletedBindingsCount' => $dcImpact['deletedBindingsCount'],
            'deletedPermanentUsersCount' => $deletedPermanentUsers,
            'deletedVouchersCount' => $deletedVouchers,
            'deletedDevicesCount' => $deletedDevices,
        ];
    }

    /**
     * Cascade-delete a Cloud, all owned Realms, Dynamic Clients, NAS (with runtime sync
     * queuing), Permanent Users, and owned Cloud configuration tables inside an active
     * transaction, while safely updating cross-Cloud Dynamic Clients and preserving
     * historical MDU lifecycle evidence tables.
     */
    public function deleteCloudResourcesInTransaction($conn, $cloudEntity, MduNasService $nasService): array
    {
        $cloudId = (int)$cloudEntity->id;
        $locator = TableRegistry::getTableLocator();
        $cloudsTable = $locator->get('Clouds');
        $realmsTable = $locator->get('Realms');
        $dcTable = $locator->get('DynamicClients');
        $tablesMap = array_flip($conn->getSchemaCollection()->listTables());

        // Level 2 locks: all owned Realms in ascending ID order
        $lockedRealms = $realmsTable->find()
            ->where(['Realms.cloud_id' => $cloudId])
            ->order(['Realms.id' => 'ASC'])
            ->epilog('FOR UPDATE')
            ->all()
            ->toList();
        $realmIds = array_map(static fn($r): int => (int)$r->id, $lockedRealms);

        // MDU lifecycle safety check across all owned Realms and Cloud PermanentUsers
        $safetyError = $this->checkMduLifecycleSafety($conn, $realmIds, $cloudId);
        if ($safetyError !== null) {
            return ['blocked' => $safetyError];
        }

        // Safely update cross-Cloud Dynamic Clients referencing these Realms before removing bindings
        $dcImpact = $this->handleDynamicClientsForDeletedRealms($conn, $realmIds, $cloudId);

        // Lock and delete all Dynamic Clients owned by this Cloud
        $ownedDcs = $dcTable->find()
            ->where(['DynamicClients.cloud_id' => $cloudId])
            ->order(['DynamicClients.id' => 'ASC'])
            ->epilog('FOR UPDATE')
            ->all()
            ->toList();
        $deletedDynamicClientsCount = 0;
        foreach ($ownedDcs as $dc) {
            $dcId = (int)$dc->id;
            foreach (['dynamic_client_states', 'dynamic_client_macs'] as $dcRawTable) {
                if (isset($tablesMap[$dcRawTable])) {
                    $conn->execute("DELETE FROM `$dcRawTable` WHERE dynamic_client_id = :dc_id", ['dc_id' => $dcId]);
                }
            }
            if (!$dcTable->delete($dc, ['atomic' => false])) {
                throw new \RuntimeException(sprintf('Failed to delete Dynamic Client %d.', $dcId));
            }
            $deletedDynamicClientsCount++;
        }

        // Delete all Cloud-owned NAS entries & enqueue DELETE runtime sync tasks atomically
        $nasResult = $nasService->deleteCloudNasInTransaction($conn, $cloudId);

        // Delete all Cloud-owned Realms (and their owned PermanentUsers/Vouchers/Devices/VLANs/SSIDs/etc.)
        $deletedPermanentUsers = 0;
        $deletedVouchers = 0;
        $deletedDevices = 0;
        foreach ($lockedRealms as $realm) {
            $realmRes = $this->deleteRealmEntitiesInTransaction($conn, $realm, $cloudId, true);
            $deletedPermanentUsers += $realmRes['deletedPermanentUsersCount'];
            $deletedVouchers += $realmRes['deletedVouchersCount'];
            $deletedDevices += $realmRes['deletedDevicesCount'];
        }

        // Catch any remaining Cloud-owned PermanentUsers/Vouchers without matching deleted Realm
        $deletedPermanentUsers += $this->deleteEntitiesWithCallbacks($locator->get('PermanentUsers'), ['PermanentUsers.cloud_id' => $cloudId], true);
        $deletedVouchers += $this->deleteEntitiesWithCallbacks($locator->get('Vouchers'), ['Vouchers.cloud_id' => $cloudId], false);

        // Clean up additional Cloud-owned configuration tables not wired in CloudsTable::hasMany
        foreach (self::EXTRA_CLOUD_TABLES as $extraTable) {
            if (!isset($tablesMap[$extraTable])) {
                continue;
            }
            if ($extraTable === 'ap_profiles') {
                $this->deleteCloudEntitiesViaOrmOrSql($conn, $locator, 'ApProfiles', 'ap_profiles', $cloudId);
                continue;
            }
            if ($extraTable === 'meshes') {
                $this->deleteCloudEntitiesViaOrmOrSql($conn, $locator, 'Meshes', 'meshes', $cloudId);
                continue;
            }
            $conn->execute("DELETE FROM `$extraTable` WHERE cloud_id = :cloud_id", ['cloud_id' => $cloudId]);
        }

        if (!$cloudsTable->delete($cloudEntity, ['atomic' => false])) {
            throw new \RuntimeException(sprintf('Failed to delete Cloud %d.', $cloudId));
        }

        return [
            'deletedRealmsCount' => count($lockedRealms),
            'deletedDynamicClientsCount' => $deletedDynamicClientsCount,
            'deletedNasCount' => $nasResult['deletedNasCount'],
            'deletedPermanentUsersCount' => $deletedPermanentUsers,
            'deletedVouchersCount' => $deletedVouchers,
            'deletedDevicesCount' => $deletedDevices,
            'disabledCrossCloudDynamicClientIds' => $dcImpact['disabledDynamicClientIds'],
            'preservedCrossCloudDynamicClientIds' => $dcImpact['preservedCrossCloudDynamicClientIds'],
            'syncTasks' => $nasResult['syncTasks'],
        ];
    }

    private function deleteEntitiesWithCallbacks($table, array $conditions, bool $allowRevokedMduCascade): int
    {
        $entities = $table->find()
            ->where($conditions)
            ->order([$table->getAlias() . '.id' => 'ASC'])
            ->all()
            ->toList();

        $options = ['atomic' => false];
        if ($allowRevokedMduCascade) {
            $options['_allowRevokedMduCascade'] = true;
        }

        $count = 0;
        foreach ($entities as $entity) {
            if (!$table->delete($entity, $options)) {
                throw new \RuntimeException(sprintf(
                    'Failed to delete %s #%d: %s',
                    $table->getAlias(),
                    (int)$entity->id,
                    json_encode($entity->getErrors())
                ));
            }
            $count++;
        }

        return $count;
    }

    private function deleteCloudEntitiesViaOrmOrSql($conn, $locator, string $alias, string $rawTable, int $cloudId): void
    {
        $table = $locator->get($alias);
        $entities = $table->find()->where([$alias . '.cloud_id' => $cloudId])->all()->toList();
        foreach ($entities as $entity) {
            if (!$table->delete($entity, ['atomic' => false])) {
                throw new \RuntimeException(sprintf(
                    'Failed to delete %s #%d while deleting Cloud %d.',
                    $alias,
                    (int)$entity->id,
                    $cloudId
                ));
            }
        }
    }

    private function bindIntList(array $ints, string $prefix, array &$params): string
    {
        $placeholders = [];
        foreach (array_values($ints) as $idx => $val) {
            $key = $prefix . $idx;
            $placeholders[] = ':' . $key;
            $params[$key] = (int)$val;
        }

        return implode(', ', $placeholders);
    }
}
