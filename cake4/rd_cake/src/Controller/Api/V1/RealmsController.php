<?php
declare(strict_types=1);

namespace App\Controller\Api\V1;

use App\Service\Mdu\MduRealmService;
use App\Service\Mdu\MduServiceAuth;
use Cake\Http\Response;

/**
 * Service-to-service Realm & Realm-prerequisite provisioning endpoints (/api/v1/mdu/realms).
 */
class RealmsController extends MduApiController
{
    private MduRealmService $realmService;

    public function initialize(): void
    {
        parent::initialize();
        $this->Authentication->allowUnauthenticated([
            'ensure',
            'indexByCloud',
            'view',
            'edit',
            'delete',
            'ensureSsid',
            'ensureVlan',
        ]);
        $this->realmService = new MduRealmService($this->serviceAuth);
    }

    public function ensure(): Response
    {
        $this->request->allowMethod(['post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_REALM_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->realmService->ensureRealm($this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function indexByCloud(string $cloudId): Response
    {
        $this->request->allowMethod(['get']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_REALM_READ);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->realmService->listByCloud((int)$cloudId, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function view(string $realmId): Response
    {
        $this->request->allowMethod(['get']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_REALM_READ);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->realmService->getRealm((int)$realmId, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function edit(string $realmId): Response
    {
        $this->request->allowMethod(['patch', 'put', 'post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_REALM_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->realmService->updateRealm((int)$realmId, $this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function delete(string $realmId): Response
    {
        $this->request->allowMethod(['delete', 'post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_REALM_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->realmService->deleteRealm((int)$realmId, $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function ensureSsid(string $realmId): Response
    {
        $this->request->allowMethod(['post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_REALM_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->realmService->ensureSsid((int)$realmId, $this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }

    public function ensureVlan(string $realmId): Response
    {
        $this->request->allowMethod(['post']);
        $auth = $this->authorizeScope(MduServiceAuth::SCOPE_REALM_WRITE);
        if (isset($auth['errorResponse'])) {
            return $auth['errorResponse'];
        }

        $result = $this->realmService->ensureVlan((int)$realmId, $this->extractJsonPayload(), $auth['client']);

        return $this->jsonResponse($result['status'], $result['body']);
    }
}
