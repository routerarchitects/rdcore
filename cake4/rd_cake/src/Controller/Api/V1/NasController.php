<?php
declare(strict_types=1);

namespace App\Controller\Api\V1;

use App\Service\Mdu\MduNasService;
use App\Service\Mdu\MduServiceAuth;
use Cake\Http\Response;

/**
 * Service-to-service Property NAS registration endpoints (/api/v1/mdu/nas).
 */
class NasController extends MduApiController
{
    private MduNasService $nasService;

    public function initialize(): void
    {
        parent::initialize();
        $this->Authentication->allowUnauthenticated([
            'register',
            'indexByCloud',
            'view',
            'edit',
            'delete',
            'retrySync',
            'syncNas',
            'retryCloudSync',
        ]);
        $this->nasService = new MduNasService($this->serviceAuth);
    }

    public function register(): Response
    {
        $this->request->allowMethod(['post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_NAS_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->nasService->registerNas($this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function indexByCloud(string $cloudId): Response
    {
        $this->request->allowMethod(['get']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_NAS_READ);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->nasService->listByCloud((int)$cloudId, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function view(string $nasId): Response
    {
        $this->request->allowMethod(['get']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_NAS_READ);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->nasService->getNas((int)$nasId, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function edit(string $nasId): Response
    {
        $this->request->allowMethod(['patch', 'put', 'post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_NAS_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->nasService->updateNas((int)$nasId, $this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function delete(string $nasId): Response
    {
        $this->request->allowMethod(['delete', 'post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_NAS_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->nasService->deleteNas((int)$nasId, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function retrySync(): Response
    {
        $this->request->allowMethod(['post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_NAS_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->nasService->retrySync($this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function syncNas(string $nasId): Response
    {
        $this->request->allowMethod(['post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_NAS_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $payload = $this->extractJsonPayload();
        $payload['nasId'] = (int)$nasId;
        $result = $this->nasService->retrySync($payload, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function retryCloudSync(string $cloudId): Response
    {
        $this->request->allowMethod(['post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_NAS_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $payload = $this->extractJsonPayload();
        $payload['cloudId'] = (int)$cloudId;
        $result = $this->nasService->retrySync($payload, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }
}
