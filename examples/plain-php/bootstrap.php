<?php

/*
 * 순수 PHP(프레임워크 없음) 서비스 예제 — 공통 준비.
 *
 * 실제 서비스에서는 이미 있는 공통 include(세션 시작, DB 연결)에 아래 내용을 합친다.
 * 표시한 곳(★)만 서비스에 맞게 바꾼다.
 */

// ★ 라이브러리 위치 (composer 를 쓰면 vendor/autoload.php 하나로 충분)
require __DIR__ . '/../../autoload.php';

use Wecar\HubSso\HubSsoClient;

// 세션 쿠키: SameSite=Lax 여야 허브에서 돌아오는 콜백(다른 사이트에서 온 GET)에 쿠키가 붙는다. Strict 금지.
if (session_status() !== PHP_SESSION_ACTIVE) {
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => true,      // ★ https 서비스면 true
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

/**
 * 허브 SSO 클라이언트. 값은 허브 관리자에게 받은 것 — 비밀값은 코드가 아니라 서버 환경변수·설정 파일에 둔다.
 */
function hub_sso_client(): HubSsoClient
{
    return new HubSsoClient([
        'issuer' => getenv('HUB_SSO_ISSUER') ?: 'https://hub.wecarmobility.co.kr/sso',
        'clientId' => getenv('HUB_SSO_CLIENT_ID') ?: '',
        'clientSecret' => getenv('HUB_SSO_CLIENT_SECRET') ?: null,
        'redirectUri' => getenv('HUB_SSO_REDIRECT_URI') ?: '',           // 예 https://서비스/sso/hub/callback.php
        'postLogoutRedirectUri' => getenv('HUB_SSO_POST_LOGOUT_REDIRECT_URI') ?: null,
        'defaultReturnTo' => '/',
        // 'cacheDir' => __DIR__ . '/../storage/hub-sso-cache',   // ★ 선택: 웹 서버만 쓰는 전용 디렉터리
        // 'allowInsecureHttp' => true,                            // 개발 허브(http://localhost:8230/sso)일 때만
    ]);
}
