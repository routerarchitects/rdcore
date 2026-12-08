<?php
/**
 * Routes configuration.
 *
 * In this file, you set up routes to your controllers and their actions.
 * Routes are very important mechanism that allows you to freely connect
 * different URLs to chosen controllers and their actions (functions).
 *
 * It's loaded within the context of `Application::routes()` method which
 * receives a `RouteBuilder` instance `$routes` as method argument.
 *
 * CakePHP(tm) : Rapid Development Framework (https://cakephp.org)
 * Copyright (c) Cake Software Foundation, Inc. (https://cakefoundation.org)
 *
 * Licensed under The MIT License
 * For full copyright and license information, please see the LICENSE.txt
 * Redistributions of files must retain the above copyright notice.
 *
 * @copyright     Copyright (c) Cake Software Foundation, Inc. (https://cakefoundation.org)
 * @link          https://cakephp.org CakePHP(tm) Project
 * @license       https://opensource.org/licenses/mit-license.php MIT License
 */

use Cake\Routing\Route\DashedRoute;
use Cake\Routing\RouteBuilder;

return static function (RouteBuilder $routes) {
    /*
     * The default class to use for all routes
     *
     * The following route classes are supplied with CakePHP and are appropriate
     * to set as the default:
     *
     * - Route
     * - InflectedRoute
     * - DashedRoute
     *
     * If no call is made to `Router::defaultRouteClass()`, the class used is
     * `Route` (`Cake\Routing\Route\Route`)
     *
     * Note that `Route` does not do any inflections on URLs which will result in
     * inconsistently cased URLs when used with `{plugin}`, `{controller}` and
     * `{action}` markers.
     */
    $routes->setRouteClass(DashedRoute::class);

    $routes->scope('/', function (RouteBuilder $builder) {
    	//--RD tweak 2022 to serve .json and .xml files
    	$builder->setExtensions(['json', 'xml']);
    	//--END RD TWEAK
        /*
         * Here, we are connecting '/' (base path) to a controller called 'Pages',
         * its action called 'display', and we pass a param to select the view file
         * to use (in this case, templates/Pages/home.php)...
         */
        $builder->connect('/', ['controller' => 'Pages', 'action' => 'display', 'home']);

        /*
         * ...and connect the rest of 'Pages' controller's URLs.
         */
        $builder->connect('/pages/*', 'Pages::display');

        /*
         * Connect catchall routes for all controllers.
         *
         * The `fallbacks` method is a shortcut for
         *
         * ```
         * $builder->connect('/{controller}', ['action' => 'index']);
         * $builder->connect('/{controller}/{action}/*', []);
         * ```
         *
         * You can remove these routes once you've connected the
         * routes you want in your application.
         */
        $builder->fallbacks();
    });

    $routes->scope('/api/v1/ppsk', ['prefix' => 'Api/V1'], function (RouteBuilder $builder) {
        $builder->post('/ensure-active', ['controller' => 'Ppsk', 'action' => 'ensureActive'])
            ->setMethods(['POST']);
        $builder->post('/replace', ['controller' => 'Ppsk', 'action' => 'replace'])
            ->setMethods(['POST']);
        $builder->post('/revoke', ['controller' => 'Ppsk', 'action' => 'revoke'])
            ->setMethods(['POST']);
        $builder->get('/operations/{operationId}', ['controller' => 'Ppsk', 'action' => 'operationStatus'])
            ->setPass(['operationId'])
            ->setMethods(['GET']);
        $builder->post('/revocations/{operationId}/retry', ['controller' => 'Ppsk', 'action' => 'retryRevocation'])
            ->setPass(['operationId'])
            ->setMethods(['POST']);
        $builder->get('/credentials/{credentialRef}/secret', ['controller' => 'Ppsk', 'action' => 'credentialSecret'])
            ->setPass(['credentialRef'])
            ->setMethods(['GET']);
    });

    $routes->scope('/api/v1/mdu', ['prefix' => 'Api/V1'], function (RouteBuilder $builder) {
        // Clouds
        $builder->post('/clouds/ensure', ['controller' => 'Clouds', 'action' => 'ensure'])
            ->setMethods(['POST']);
        $builder->get('/clouds/by-external/{externalEntityId}', ['controller' => 'Clouds', 'action' => 'byExternal'])
            ->setPass(['externalEntityId'])
            ->setMethods(['GET']);
        $builder->get('/clouds/{cloudId}', ['controller' => 'Clouds', 'action' => 'view'])
            ->setPass(['cloudId'])
            ->setMethods(['GET']);
        $builder->connect('/clouds/{cloudId}', ['controller' => 'Clouds', 'action' => 'edit'])
            ->setPass(['cloudId'])
            ->setMethods(['PATCH', 'PUT']);
        $builder->delete('/clouds/{cloudId}', ['controller' => 'Clouds', 'action' => 'delete'])
            ->setPass(['cloudId'])
            ->setMethods(['DELETE']);

        // Realms & Realm prerequisites
        $builder->post('/realms/ensure', ['controller' => 'Realms', 'action' => 'ensure'])
            ->setMethods(['POST']);
        $builder->get('/clouds/{cloudId}/realms', ['controller' => 'Realms', 'action' => 'indexByCloud'])
            ->setPass(['cloudId'])
            ->setMethods(['GET']);
        $builder->get('/realms/{realmId}', ['controller' => 'Realms', 'action' => 'view'])
            ->setPass(['realmId'])
            ->setMethods(['GET']);
        $builder->connect('/realms/{realmId}', ['controller' => 'Realms', 'action' => 'edit'])
            ->setPass(['realmId'])
            ->setMethods(['PATCH', 'PUT']);
        $builder->delete('/realms/{realmId}', ['controller' => 'Realms', 'action' => 'delete'])
            ->setPass(['realmId'])
            ->setMethods(['DELETE']);
        $builder->post('/realms/{realmId}/ssids', ['controller' => 'Realms', 'action' => 'ensureSsid'])
            ->setPass(['realmId'])
            ->setMethods(['POST']);
        $builder->post('/realms/{realmId}/vlans', ['controller' => 'Realms', 'action' => 'ensureVlan'])
            ->setPass(['realmId'])
            ->setMethods(['POST']);

        // Property NAS registrations
        $builder->post('/nas/register', ['controller' => 'Nas', 'action' => 'register'])
            ->setMethods(['POST']);
        $builder->post('/nas/sync/retry', ['controller' => 'Nas', 'action' => 'retrySync'])
            ->setMethods(['POST']);
        $builder->post('/clouds/{cloudId}/nas/sync/retry', ['controller' => 'Nas', 'action' => 'retryCloudSync'])
            ->setPass(['cloudId'])
            ->setMethods(['POST']);
        $builder->get('/clouds/{cloudId}/nas', ['controller' => 'Nas', 'action' => 'indexByCloud'])
            ->setPass(['cloudId'])
            ->setMethods(['GET']);
        $builder->post('/nas/{nasId}/sync', ['controller' => 'Nas', 'action' => 'syncNas'])
            ->setPass(['nasId'])
            ->setMethods(['POST']);
        $builder->get('/nas/{nasId}', ['controller' => 'Nas', 'action' => 'view'])
            ->setPass(['nasId'])
            ->setMethods(['GET']);
        $builder->connect('/nas/{nasId}', ['controller' => 'Nas', 'action' => 'edit'])
            ->setPass(['nasId'])
            ->setMethods(['PATCH', 'PUT']);
        $builder->delete('/nas/{nasId}', ['controller' => 'Nas', 'action' => 'delete'])
            ->setPass(['nasId'])
            ->setMethods(['DELETE']);

        // Dynamic Clients
        $builder->post('/dynamic-clients/register', ['controller' => 'DynamicClients', 'action' => 'register'])
            ->setMethods(['POST']);
        $builder->get('/dynamic-clients/by-nas-identifier/{nasIdentifier}', ['controller' => 'DynamicClients', 'action' => 'byNasIdentifier'])
            ->setPass(['nasIdentifier'])
            ->setMethods(['GET']);
        $builder->connect('/dynamic-clients/{dynamicClientId}', ['controller' => 'DynamicClients', 'action' => 'edit'])
            ->setPass(['dynamicClientId'])
            ->setMethods(['PATCH', 'PUT']);
        $builder->delete('/dynamic-clients/{dynamicClientId}', ['controller' => 'DynamicClients', 'action' => 'delete'])
            ->setPass(['dynamicClientId'])
            ->setMethods(['DELETE']);
    });

    /*
     * If you need a different set of middleware or none at all,
     * open new scope and define routes there.
     *
     * ```
     * $routes->scope('/api', function (RouteBuilder $builder) {
     *     // No $builder->applyMiddleware() here.
     *
     *     // Parse specified extensions from URLs
     *     // $builder->setExtensions(['json', 'xml']);
     *
     *     // Connect API actions here.
     * });
     * ```
     */
};
