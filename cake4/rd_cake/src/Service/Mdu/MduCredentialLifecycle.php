<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\I18n\FrozenTime;

/**
 * Shared MDU credential lifecycle operations (disablement & PMK cleanup).
 * Operates strictly within the caller-owned transaction.
 */
final class MduCredentialLifecycle
{
    public function disableCredential(
        $locator,
        $cred,
        string $revocationOpId,
        FrozenTime $now,
        string $adminState = 'terminated'
    ): void {
        $puTable = $locator->get('PermanentUsers');
        $credsTable = $locator->get('MduCredentials');

        $pu = $puTable->find()->where(['PermanentUsers.id' => $cred->permanent_user_id])->first();
        if ($pu) {
            $pu->active = 0;
            $pu->admin_state = $adminState;
            // Clearing ppsk triggers PpskBehavior to remove realm_pmks entries for this credential.
            $pu->ppsk = '';
            $puTable->saveOrFail($pu);
        }

        $cred->status = MduLifecycleStates::CREDENTIAL_REVOKED;
        $cred->active_occupancy_guard = null;
        $cred->ppsk_ciphertext = '';
        $cred->ppsk_iv = '';
        $cred->ppsk_tag = '';
        $cred->revocation_operation_id = $revocationOpId;
        $cred->revoked_at = $now;
        $credsTable->saveOrFail($cred);
    }
}
