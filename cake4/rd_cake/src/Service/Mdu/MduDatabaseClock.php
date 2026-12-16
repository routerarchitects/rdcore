<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Core\Configure;
use Cake\Database\Connection;
use Cake\I18n\FrozenTime;
use DateTimeZone;
use Throwable;

/**
 * Authoritative database UTC clock with fail-closed behavior.
 */
final class MduDatabaseClock
{
    /** @var callable|null */
    private $clockProvider;

    public function __construct(?callable $clockProvider = null)
    {
        $this->clockProvider = $clockProvider;
    }

    public function now(Connection $conn): FrozenTime
    {
        $provider = $this->clockProvider ?? Configure::read('Mdu.ppsk.clockProvider');
        if ($provider !== null && is_callable($provider)) {
            try {
                $provided = $provider($conn);
            } catch (Throwable $e) {
                throw new \RuntimeException('AUTHORITATIVE_TIME_UNAVAILABLE', 0, $e);
            }
            if ($provided instanceof FrozenTime) {
                return $provided->setTimezone('UTC');
            }
            if (is_string($provided) && trim($provided) !== '') {
                return new FrozenTime($provided, new DateTimeZone('UTC'));
            }

            throw new \RuntimeException('AUTHORITATIVE_TIME_UNAVAILABLE');
        }

        try {
            $row = $conn->execute('SELECT UTC_TIMESTAMP(6) AS now_utc')->fetch('assoc');
            if (!$row || empty($row['now_utc'])) {
                throw new \RuntimeException('AUTHORITATIVE_TIME_UNAVAILABLE');
            }

            return new FrozenTime((string)$row['now_utc'], new DateTimeZone('UTC'));
        } catch (Throwable $e) {
            if ($e instanceof \RuntimeException && $e->getMessage() === 'AUTHORITATIVE_TIME_UNAVAILABLE') {
                throw $e;
            }
            throw new \RuntimeException('AUTHORITATIVE_TIME_UNAVAILABLE', 0, $e);
        }
    }
}
