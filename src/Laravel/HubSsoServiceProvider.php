<?php

namespace Wecar\HubSso\Laravel;

use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;
use Wecar\HubSso\Http\HttpClientInterface;
use Wecar\HubSso\HubSsoClient;

/**
 * Laravel 어댑터. composer 로 설치하면 자동 등록된다(extra.laravel.providers).
 *
 * - config/hub-sso.php 병합·publish (tag: hub-sso-config)
 * - HubSsoClient 바인딩: Laravel 세션에 상태 저장, Laravel 캐시에 discovery·JWKS 저장
 * - 테스트에서 HttpClientInterface 를 컨테이너에 바인딩하면 그것을 쓴다
 */
class HubSsoServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(self::configPath(), 'hub-sso');

        $this->app->bind(HubSsoClient::class, function (Application $app): HubSsoClient {
            $config = (array) $app['config']->get('hub-sso', []);

            return new HubSsoClient(
                self::clientOptions($config),
                new LaravelSessionStateStore($app->make('session.store')),
                new LaravelCache($app->make('cache')->store($config['cache_store'] ?? null)),
                $app->bound(HttpClientInterface::class) ? $app->make(HttpClientInterface::class) : null
            );
        });
    }

    public function boot(): void
    {
        $this->publishes([self::configPath() => $this->app->configPath('hub-sso.php')], 'hub-sso-config');
    }

    /**
     * config/hub-sso.php(snake_case) → HubSsoClient 옵션(camelCase).
     *
     * @param array<string,mixed> $config
     *
     * @return array<string,mixed>
     */
    public static function clientOptions(array $config): array
    {
        return [
            'issuer' => $config['issuer'] ?? null,
            'clientId' => $config['client_id'] ?? null,
            'clientSecret' => $config['client_secret'] ?? null,
            'redirectUri' => $config['redirect_uri'] ?? null,
            'postLogoutRedirectUri' => $config['post_logout_redirect_uri'] ?? null,
            'scopes' => $config['scopes'] ?? HubSsoClient::DEFAULT_SCOPES,
            'tokenAuthMethod' => $config['token_auth_method'] ?? 'client_secret_basic',
            'clockSkew' => $config['clock_skew'] ?? 60,
            'httpTimeout' => $config['http_timeout'] ?? 10,
            'cacheTtl' => $config['cache_ttl'] ?? 3600,
            'allowInsecureHttp' => (bool) ($config['allow_insecure_http'] ?? false),
            'defaultReturnTo' => $config['default_return_to'] ?? null,
            'sessionKey' => 'hub_sso_state',
        ];
    }

    private static function configPath(): string
    {
        return dirname(__DIR__, 2) . '/config/hub-sso.php';
    }
}
