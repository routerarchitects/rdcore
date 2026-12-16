<?php
declare(strict_types=1);

namespace App\Controller\Api\V1;

use App\Service\Mdu\MduDynamicClientService;
use App\Service\Mdu\MduServiceAuth;
use Cake\Http\Response;

/**
 * Service-to-service Dynamic Client provisioning endpoints (/api/v1/mdu/dynamic-clients).
 *
 * Supports optional CoA disconnect routing fields persisted in dynamic_client_settings:
 * - coaDeliveryMode: 'direct' | 'owgw_proxy'
 * - apSerial: AP serial number (required for 'owgw_proxy')
 * - coaIp: AP or OWGW destination IP (required when coaDeliveryMode is set)
 * - coaPort: UDP port 1..65535 (defaults to 3799 when coaDeliveryMode is set)
 * - coaSecret: write-only optional CoA shared secret (never returned in responses)
 */
class DynamicClientsController extends MduApiController
{
    private MduDynamicClientService $dcService;

    public function initialize(): void
    {
        parent::initialize();
        $this->Authentication->allowUnauthenticated([
            'register',
            'byNasIdentifier',
            'edit',
            'delete',
        ]);
        $this->dcService = new MduDynamicClientService($this->serviceAuth);
    }

    public function register(): Response
    {
        $this->request->allowMethod(['post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_DYNAMIC_CLIENT_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->dcService->registerDynamicClient($this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function byNasIdentifier(string $nasIdentifier): Response
    {
        $this->request->allowMethod(['get']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_DYNAMIC_CLIENT_READ);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->dcService->getByNasIdentifier($nasIdentifier, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function edit(string $dynamicClientId): Response
    {
        $this->request->allowMethod(['patch', 'put', 'post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_DYNAMIC_CLIENT_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->dcService->updateDynamicClient((int)$dynamicClientId, $this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function delete(string $dynamicClientId): Response
    {
        $this->request->allowMethod(['delete', 'post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_DYNAMIC_CLIENT_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->dcService->deleteDynamicClient((int)$dynamicClientId, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }
}
