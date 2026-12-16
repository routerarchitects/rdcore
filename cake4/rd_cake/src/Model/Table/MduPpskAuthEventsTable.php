<?php
declare(strict_types=1);

namespace App\Model\Table;

use Cake\Datasource\EntityInterface;
use Cake\Event\EventInterface;
use Cake\ORM\Table;
use Cake\ORM\TableRegistry;

class MduPpskAuthEventsTable extends Table
{
    public function initialize(array $config): void
    {
        parent::initialize($config);
        $this->setTable('mdu_ppsk_auth_events');
        $this->setPrimaryKey('id');
    }

    /**
     * Protect MDU authentication evidence from deletion while the credential is active
     * or while any associated revocation / corrective cleanup remains unresolved.
     */
    public function beforeDelete(EventInterface $event, EntityInterface $entity, \ArrayObject $options): bool
    {
        $locator = TableRegistry::getTableLocator();
        $credRef = (string)($entity->get('credential_ref') ?? '');
        $occupancyId = (string)($entity->get('occupancy_id') ?? '');

        if ($credRef !== '') {
            $activeCred = $locator->get('MduCredentials')->find()
                ->where(['credential_ref' => $credRef, 'status' => 'ACTIVE'])
                ->first();
            if ($activeCred !== null) {
                $event->stopPropagation();
                return false;
            }
        }

        if ($occupancyId !== '' || $credRef !== '') {
            $orConditions = [];
            if ($occupancyId !== '') {
                $orConditions[] = ['occupancy_id' => $occupancyId, 'revocation_scope' => 'TERMINAL_OCCUPANCY'];
            }
            if ($credRef !== '') {
                $orConditions[] = ['target_credential_ref' => $credRef];
            }
            $unresolved = $locator->get('MduRevocationOperations')->find()
                ->where([
                    'phase !=' => 'COMPLETED',
                    'OR' => $orConditions,
                ])
                ->first();
            if ($unresolved !== null) {
                $event->stopPropagation();
                return false;
            }
        }

        return true;
    }
}
