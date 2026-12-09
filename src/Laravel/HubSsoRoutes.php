<?php

namespace Wecar\HubSso\Laravel;

use Illuminate\Support\Facades\Route;

/**
 * 허브 연동 라우트 등록 도우미.
 *
 *     // routes/web.php
 *     Route::middleware('guest')->group(function () {
 *         \Wecar\HubSso\Laravel\HubSsoRoutes::register();               // GET /sso/hub, GET /sso/hub/callback
 *     });
 *     \Wecar\HubSso\Laravel\HubSsoRoutes::registerAccountVerify();      // POST /sso/hub/verify-account (guest 그룹 밖에)
 */
final class HubSsoRoutes
{
    /** 계정 확인 라우트에서 뺄 CSRF 미들웨어 (Laravel 10~13. 13 은 PreventRequestForgery, 그 전은 VerifyCsrfToken) */
    const CSRF_MIDDLEWARE = [
        'Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery',
        'Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken',
        'Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken',
    ];

    public static function register(string $prefix = 'sso/hub'): void
    {
        $prefix = trim($prefix, '/');

        Route::get($prefix, [HubSsoController::class, 'redirect'])->name('hub-sso.login');
        Route::get($prefix . '/callback', [HubSsoController::class, 'callback'])->name('hub-sso.callback');
    }

    /**
     * 허브의 계정 확인 요청을 받는 POST 라우트. 이 주소를 허브 관리자에게 "계정 확인 주소"로 알린다.
     *
     * CSRF 검사를 뺀다(서버 간 호출이며 HMAC 서명으로 인증한다). guest·auth 미들웨어 그룹 안에 넣지 말 것.
     * throttle 은 허브 한 곳에서만 오므로 넉넉히(기본 분당 60회). 허브도 사용자·서비스별로 제한한다.
     *
     * @param array<int,string> $middleware
     */
    public static function registerAccountVerify(string $path = 'sso/hub/verify-account', array $middleware = ['throttle:60,1']): void
    {
        $csrf = array_values(array_filter(self::CSRF_MIDDLEWARE, 'class_exists'));

        Route::post(trim($path, '/'), HubAccountVerifyController::class)
            ->middleware($middleware)
            ->withoutMiddleware($csrf)
            ->name('hub-sso.verify-account');
    }
}
