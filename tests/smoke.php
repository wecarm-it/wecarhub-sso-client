<?php

/*
 * PHPUnit 없이 도는 자체 점검 스크립트.  php tests/smoke.php
 *
 * 서비스 서버의 PHP(7.3 이상)·확장(curl, openssl, json)에서 라이브러리가 동작하는지 확인할 때 쓴다.
 * 가짜 허브와 즉석 RSA 키로 로그인 흐름 전체와 주요 거부 사례를 돌린다. 네트워크를 쓰지 않는다.
 * 성공하면 "OK (n checks)" 를 출력하고 종료 코드 0, 실패하면 1.
 */

require __DIR__.'/bootstrap.php';

use Wecar\HubSso\AccountVerify\AccountVerifyEndpoint;
use Wecar\HubSso\AccountVerify\HubVerifyResult;
use Wecar\HubSso\Cache\ArrayCache;
use Wecar\HubSso\Exception\HubErrorException;
use Wecar\HubSso\Exception\HubSsoException;
use Wecar\HubSso\Exception\InvalidIdTokenException;
use Wecar\HubSso\Exception\InvalidStateException;
use Wecar\HubSso\Exception\MissingAccountIdException;
use Wecar\HubSso\Http\HttpResponse;
use Wecar\HubSso\HubSsoClient;
use Wecar\HubSso\Jwt\Base64Url;
use Wecar\HubSso\State\InMemoryStateStore;
use Wecar\HubSso\Tests\FakeHttpClient;

foreach (['curl', 'openssl', 'json'] as $extension) {
    if (! extension_loaded($extension)) {
        fwrite(STDERR, "확장 {$extension} 이(가) 없습니다.\n");
        exit(1);
    }
}

$issuer = 'https://hub.test/sso';
$clientId = 'client-1';
$checks = 0;
$failures = [];

$check = function (string $name, bool $passed) use (&$checks, &$failures) {
    $checks++;
    if (! $passed) {
        $failures[] = $name;
    }
};

$resource = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
openssl_pkey_export($resource, $privateKey);
$details = openssl_pkey_get_details($resource);

$http = new FakeHttpClient;
$http->on('GET', $issuer.'/.well-known/openid-configuration', new HttpResponse(200, (string) json_encode([
    'issuer' => $issuer,
    'authorization_endpoint' => $issuer.'/authorize',
    'token_endpoint' => $issuer.'/token',
    'jwks_uri' => $issuer.'/jwks',
    'end_session_endpoint' => $issuer.'/logout',
])));
$http->on('GET', $issuer.'/jwks', new HttpResponse(200, (string) json_encode(['keys' => [[
    'kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => 'hub-1',
    'n' => Base64Url::encode($details['rsa']['n']), 'e' => Base64Url::encode($details['rsa']['e']),
]]])));

$nextIdToken = '';
$http->on('POST', $issuer.'/token', function () use (&$nextIdToken) {
    return new HttpResponse(200, (string) json_encode(['token_type' => 'Bearer', 'access_token' => 'a', 'id_token' => $nextIdToken]));
});

$sign = function (array $claims, array $header = []) use ($privateKey) {
    $input = Base64Url::encode((string) json_encode(array_merge(['typ' => 'JWT', 'alg' => 'RS256', 'kid' => 'hub-1'], $header)))
        .'.'.Base64Url::encode((string) json_encode($claims));
    openssl_sign($input, $signature, $privateKey, OPENSSL_ALGO_SHA256);

    return $input.'.'.Base64Url::encode($signature);
};

$client = new HubSsoClient([
    'issuer' => $issuer,
    'clientId' => $clientId,
    'clientSecret' => 'secret',
    'redirectUri' => 'https://service.test/sso/hub/callback',
    'postLogoutRedirectUri' => 'https://service.test/login',
], new InMemoryStateStore, null, $http);

$begin = function (?string $returnTo = null) use ($client) {
    parse_str((string) parse_url($client->authorizationUrl($returnTo), PHP_URL_QUERY), $query);

    return $query;
};

$claimsFor = function (string $nonce, array $overrides = []) use ($issuer, $clientId) {
    return array_merge(['iss' => $issuer, 'aud' => $clientId, 'sub' => '7', 'iat' => time(), 'exp' => time() + 3600, 'nonce' => $nonce, 'account_id' => '1024'], $overrides);
};

$expectFailure = function (string $name, array $overrides, string $exceptionClass, array $header = []) use ($begin, $claimsFor, $sign, $client, &$nextIdToken, $check) {
    $query = $begin();
    $nextIdToken = $sign($claimsFor($query['nonce'], $overrides), $header);

    try {
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
        $check($name, false);
    } catch (HubSsoException $exception) {
        $check($name, $exception instanceof $exceptionClass);
    }
};

// 1. 정상 흐름
$query = $begin('/admin?x=1');
$check('authorize: PKCE S256', $query['code_challenge_method'] === 'S256' && strlen($query['code_challenge']) === 43);
$nextIdToken = $sign($claimsFor($query['nonce']));
$user = $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
$check('정상: account_id', $user->getAccountId() === '1024');
$check('정상: return_to', $user->getReturnTo() === '/admin?x=1');

// 2. state 재사용·위조
try {
    $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
    $check('state 재사용 거부', false);
} catch (InvalidStateException $exception) {
    $check('state 재사용 거부', true);
}

// 3. 거부 사례
$expectFailure('nonce 불일치', ['nonce' => 'x'], InvalidIdTokenException::class);
$expectFailure('만료', ['iat' => time() - 7200, 'exp' => time() - 3600], InvalidIdTokenException::class);
$expectFailure('aud 불일치', ['aud' => 'other'], InvalidIdTokenException::class);
$expectFailure('iss 불일치', ['iss' => 'https://evil.test/sso'], InvalidIdTokenException::class);
$expectFailure('account_id 없음', ['account_id' => null], MissingAccountIdException::class);
$expectFailure('alg=HS256 거부', [], InvalidIdTokenException::class, ['alg' => 'HS256']);

// 4. 서명 변조
$query = $begin();
$parts = explode('.', $sign($claimsFor($query['nonce'])));
$parts[1] = Base64Url::encode((string) json_encode($claimsFor($query['nonce'], ['account_id' => '1'])));
$nextIdToken = implode('.', $parts);
try {
    $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
    $check('서명 변조 거부', false);
} catch (InvalidIdTokenException $exception) {
    $check('서명 변조 거부', true);
}

// 5. error 콜백
$query = $begin();
try {
    $client->handleCallback(['error' => 'access_denied', 'state' => $query['state']]);
    $check('error 콜백', false);
} catch (HubErrorException $exception) {
    $check('error 콜백', $exception->getError() === 'access_denied');
}

// 6. return_to 오픈 리다이렉트 차단
$check('return_to //host 차단', HubSsoClient::safeReturnTo('//evil.test') === null);
$check('return_to 절대 URL 차단', HubSsoClient::safeReturnTo('https://evil.test') === null);
$check('return_to /\\ 차단', HubSsoClient::safeReturnTo('/\\evil.test') === null);

// 7. 로그아웃 주소
parse_str((string) parse_url($client->logoutUrl('tok', 's'), PHP_URL_QUERY), $logout);
$check('logout 주소', $logout === ['client_id' => $clientId, 'id_token_hint' => 'tok', 'post_logout_redirect_uri' => 'https://service.test/login', 'state' => 's']);

// 8. 계정 연결 확인 엔드포인트 (허브 → 서비스): 서명·시각·nonce·콜백
$verifySecret = str_repeat('k', 40);
$endpoint = new AccountVerifyEndpoint($verifySecret, ['clientId' => $clientId, 'logger' => function () {}], new ArrayCache, function () {
    return 1700000000;
});
$verifyRequest = function (array $override = [], ?string $secret = null, int $at = 1700000000) use ($verifySecret, $clientId) {
    $body = (string) json_encode(array_merge([
        'login_id' => 'hong', 'password' => 'pw-1234', 'hub_sub' => '5', 'hub_email' => 'hong@wecar.test',
        'timestamp' => $at, 'nonce' => bin2hex(random_bytes(16)),
    ], $override));

    return [$body, [
        'X-Hub-Client-Id' => $clientId,
        'X-Hub-Timestamp' => (string) $at,
        'X-Hub-Signature' => AccountVerifyEndpoint::sign($secret ?? $verifySecret, (string) $at, $body),
    ]];
};
$verifier = function (string $loginId, string $password) {
    return $loginId === 'hong' && $password === 'pw-1234' ? HubVerifyResult::success('1024', '홍길동') : HubVerifyResult::invalidCredentials();
};
[$body, $headers] = $verifyRequest();
$response = $endpoint->handle($body, $headers, $verifier);
$check('확인: 성공', $response->getStatus() === 200 && $response->getData() === ['ok' => true, 'account_id' => '1024', 'display' => '홍길동']);
$check('확인: login_id 는 줬을 때만', HubVerifyResult::success('1024', '홍길동', " hong\n")->toArray() === ['ok' => true, 'account_id' => '1024', 'display' => '홍길동', 'login_id' => 'hong']);
$check('확인: 응답에 비밀번호 없음', strpos($response->getBody(), 'pw-1234') === false);
$check('확인: nonce 재사용 거부', $endpoint->handle($body, $headers, $verifier)->getStatus() === 401);
[$body, $headers] = $verifyRequest(['password' => 'wrong']);
$check('확인: 비밀번호 틀림', $endpoint->handle($body, $headers, $verifier)->getData() === ['ok' => false, 'reason' => 'invalid_credentials']);
[$body, $headers] = $verifyRequest([], str_repeat('x', 40));
$check('확인: 다른 키 거부', $endpoint->handle($body, $headers, $verifier)->getData() === ['ok' => false, 'error' => 'invalid_signature']);
[$body, $headers] = $verifyRequest([], null, 1700000000 - 301);
$check('확인: 오래된 요청 거부', $endpoint->handle($body, $headers, $verifier)->getData() === ['ok' => false, 'error' => 'stale_request']);
[$body, $headers] = $verifyRequest();
$check('확인: 변조 거부', $endpoint->handle(str_replace('hong', 'kim', $body), $headers, $verifier)->getStatus() === 401);
[$body, $headers] = $verifyRequest();
$check('확인: 콜백 예외 500', $endpoint->handle($body, $headers, function () {
    throw new RuntimeException('db down');
})->getStatus() === 500);

if ($failures !== []) {
    fwrite(STDERR, 'FAIL: '.implode(', ', $failures).PHP_EOL);
    exit(1);
}

echo 'OK ('.$checks.' checks, PHP '.PHP_VERSION.')'.PHP_EOL;
