<?php

/*
 * 위카 허브 SSO 연동 설정 (wecar/hub-sso-client Laravel 어댑터).
 * php artisan vendor:publish --tag=hub-sso-config 로 config/hub-sso.php 에 복사해 고칠 수 있다.
 * 값은 허브 관리자에게 받는다 (docs/sso-integration.md 2장).
 */

return [

    // 허브 issuer. 운영 https://hub.wecarmobility.co.kr/sso, 개발 http://localhost:8230/sso (allow_insecure_http 필요)
    'issuer' => env('HUB_SSO_ISSUER'),

    'client_id' => env('HUB_SSO_CLIENT_ID'),

    // 기밀 클라이언트 시크릿. .env 에만 두고 저장소에 커밋하지 말 것
    'client_secret' => env('HUB_SSO_CLIENT_SECRET'),

    // 허브에 등록한 콜백 주소와 글자 하나까지 같아야 한다 (요청 호스트로 만들지 말고 고정값)
    'redirect_uri' => env('HUB_SSO_REDIRECT_URI'),

    // 허브에 등록한 "로그아웃 후 이동 주소" (허브까지 로그아웃할 때만 필요)
    'post_logout_redirect_uri' => env('HUB_SSO_POST_LOGOUT_REDIRECT_URI'),

    'scopes' => 'openid profile email',

    // client_secret_basic(권장) | client_secret_post
    'token_auth_method' => env('HUB_SSO_TOKEN_AUTH_METHOD', 'client_secret_basic'),

    // 허용 시계 오차(초)
    'clock_skew' => 60,

    // 허브 요청 시간 제한(초)
    'http_timeout' => 10,

    // discovery·JWKS 캐시 시간(초)과 캐시 저장소 (null = 기본 캐시 저장소)
    'cache_ttl' => 3600,
    'cache_store' => env('HUB_SSO_CACHE_STORE'),

    // 개발용 http 허브 허용. 운영에서는 반드시 false
    'allow_insecure_http' => (bool) env('HUB_SSO_ALLOW_INSECURE_HTTP', false),

    /*
     * account_id 로 기존 회원을 로그인시키는 서비스의 클래스 (Wecar\HubSso\Laravel\HubLoginHandler 구현).
     * 예: App\Sso\HubLogin::class
     */
    'login_handler' => null,

    // 실패 시 보낼 주소 (세션 flash 'hub_sso_error' 에 안내 문구가 담긴다)
    'failure_redirect' => '/login',

    /*
     * 계정 연결 확인 (허브 → 이 서비스). 허브 화면에서 직원이 이 서비스의 아이디·비밀번호를 입력하면 허브가
     * POST /sso/hub/verify-account 로 물어본다 (HubSsoRoutes::registerAccountVerify()).
     *
     * link_verify_secret: 허브 관리자에게 받은 "연결 확인 키" (client_secret 과 다른 값). .env 에만 둔다.
     * account_verifier:   아이디·비밀번호가 맞으면 계정 ID 를 돌려주는 서비스 클래스
     *                     (Wecar\HubSso\Laravel\HubAccountVerifier 구현, 예: App\Sso\HubAccountCheck::class)
     * link_verify_tolerance: 허브 요청 시각 허용 오차(초). 서버 시계는 NTP 로 맞춘다
     * link_verify_nonce_store: 재전송 방지용 nonce 를 기억할 캐시 저장소 (null = 기본 캐시 저장소)
     */
    'link_verify_secret' => env('HUB_SSO_LINK_VERIFY_SECRET'),
    'account_verifier' => null,
    'link_verify_tolerance' => 300,
    'link_verify_nonce_store' => env('HUB_SSO_CACHE_STORE'),

    // return_to 도 없고 handler 도 주소를 정하지 않았을 때 갈 곳
    'default_return_to' => '/',

];
