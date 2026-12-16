<?php
declare(strict_types=1);

namespace App\Controller\Api\V1;

use App\Service\Mdu\MduCloudService;
use App\Service\Mdu\MduServiceAuth;
use Cake\Http\Response;

/**
 * Service-to-service Cloud provisioning endpoints (/api/v1/mdu/clouds).
 */
class CloudsController extends MduApiController
{
    private MduCloudService $cloudService;

    public function initialize(): void
    {
        parent::initialize();
        $this->Authentication->allowUnauthenticated([
            'ensure',
            'view',
            'byExternal',
            'edit',
            'delete',
        ]);
        $this->cloudService = new MduCloudService($this->serviceAuth);
    }

    public function ensure(): Response
    {
        $this->request->allowMethod(['post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_CLOUD_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->cloudService->ensureCloud($this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function view(string $cloudId): Response
    {
        $this->request->allowMethod(['get']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_CLOUD_READ);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->cloudService->getCloud((int)$cloudId, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function byExternal(string $externalEntityId): Response
    {
        $this->request->allowMethod(['get']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_CLOUD_READ);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->cloudService->getCloudByExternalId($externalEntityId, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function edit(string $cloudId): Response
    {
        $this->request->allowMethod(['patch', 'put', 'post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_CLOUD_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->cloudService->updateCloud((int)$cloudId, $this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function delete(string $cloudId): Response
    {
        $this->request->allowMethod(['delete', 'post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_CLOUD_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->cloudService->deleteCloud((int)$cloudId, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }
}
