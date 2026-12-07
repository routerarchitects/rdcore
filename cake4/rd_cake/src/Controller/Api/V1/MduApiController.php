<?php
declare(strict_types=1);

namespace App\Controller\Api\V1;

use App\Controller\AppController;
use App\Service\Mdu\MduServiceAuth;
use Cake\Http\Response;

/**
 * Shared base controller for scoped MDU v1 service-to-service APIs.
 */
abstract class MduApiController extends AppController
{
    protected MduServiceAuth $serviceAuth;

    public function initialize(): void
    {
        parent::initialize();
        $this->serviceAuth = new MduServiceAuth();
    }

    protected function authorizeScope(string $scope): ?array
    {
        $auth = $this->serviceAuth->authorizeRequest($this->request, $scope);
        if (!$auth['authorized']) {
            return [
                'errorResponse' => $this->jsonResponse((int)$auth['status'], [
                    'success' => false,
                    'errorCode' => $auth['errorCode'],
                    'message' => $auth['message'],
                ]),
            ];
        }

        return ['client' => $auth['client']];
    }

    protected function extractJsonPayload(): array
    {
        $data = $this->request->getData();
        if (is_array($data) && $data !== []) {
            return $data;
        }

        $raw = (string)$this->request->getBody();
        if ($raw !== '') {
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }

        return [];
    }

    protected function jsonResponse(int $status, array $body): Response
    {
        return $this->response
            ->withStatus($status)
            ->withType('application/json')
            ->withStringBody((string)json_encode($body, JSON_UNESCAPED_SLASHES));
    }
}
