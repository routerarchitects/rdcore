<?php
declare(strict_types=1);

namespace App\Service\Mdu;

use Cake\Database\Connection;
use InvalidArgumentException;
use PDOException;
use Throwable;

/**
 * Shared transaction retry helper for transient MariaDB/MySQL concurrency failures.
 */
final class MduTransactionRetry
{
    /**
     * Execute a database callback inside a transaction with bounded retries on
     * transient serialization, deadlock, or concurrent-record-change errors.
     *
     * Does not alter the connection's transaction isolation level and does not
     * retry when already inside a caller-owned transaction.
     *
     * @return mixed
     */
    public static function runWithRetry(Connection $connection, callable $operation, int $maxAttempts = 3)
    {
        if ($maxAttempts < 1) {
            throw new InvalidArgumentException('maxAttempts must be at least 1.');
        }

        if ($connection->inTransaction()) {
            return $connection->transactional($operation);
        }

        for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
            try {
                return $connection->transactional($operation);
            } catch (Throwable $e) {
                if ($connection->inTransaction() || !self::isRetryableTransactionException($e) || $attempt >= $maxAttempts) {
                    throw $e;
                }
            }
        }

        throw new \LogicException('Unreachable transaction retry state.');
    }

    /**
     * Classify whether an exception represents a retryable transient transaction failure.
     */
    public static function isRetryableTransactionException(Throwable $exception): bool
    {
        for ($cur = $exception; $cur !== null; $cur = $cur->getPrevious()) {
            if ($cur instanceof PDOException) {
                $sqlState = (string)($cur->errorInfo[0] ?? $cur->getCode());
                $driverCode = (int)($cur->errorInfo[1] ?? 0);
                if ($sqlState === '40001' || $driverCode === 1020 || $driverCode === 1213) {
                    return true;
                }
            }
            $msg = $cur->getMessage();
            if (str_contains($msg, '1020 Record has changed') || str_contains($msg, '1213 Deadlock')) {
                return true;
            }
        }

        return false;
    }
}
