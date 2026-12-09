<?php

namespace Wecar\HubSso\Tests;

use PHPUnit\Framework\TestCase;
use Wecar\HubSso\Exception\ConfigurationException;
use Wecar\HubSso\Exception\HubErrorException;
use Wecar\HubSso\Exception\InvalidCallbackException;
use Wecar\HubSso\Exception\InvalidIdTokenException;
use Wecar\HubSso\Exception\InvalidStateException;
use Wecar\HubSso\Exception\MissingAccountIdException;
use Wecar\HubSso\Exception\TokenRequestException;
use Wecar\HubSso\Http\HttpResponse;
use Wecar\HubSso\HubSsoClient;
use Wecar\HubSso\HubUser;
use Wecar\HubSso\Jwt\Base64Url;
use Wecar\HubSso\State\InMemoryStateStore;

/**
 * 가짜 허브(discovery·jwks·token)와 테스트용 RSA 키로 HubSsoClient 전체 흐름을 검증한다.
 * PHPUnit 9(PHP 7.3) 와 12(PHP 8.4) 에서 모두 돌도록 PHP 7.3 문법·공통 API 만 쓴다.
 */
final class HubSsoClientTest extends TestCase
{
    const ISSUER = 'https://hub.test/sso';

    const CLIENT_ID = '9f1c2d3e-0000-4000-8000-000000000001';

    const CLIENT_SECRET = 'test-secret-0123456789';

    const REDIRECT_URI = 'https://service.test/sso/hub/callback';

    const KID = 'hub-1';

    const NOW = 1800000000;

    /** @var array{private: string, public: string, n: string, e: string}|null */
    private static $key;

    /** @var array{private: string, public: string, n: string, e: string}|null */
    private static $otherKey;

    /** @var FakeHttpClient */
    private $http;

    /** @var InMemoryStateStore */
    private $state;

    /** @var int */
    private $now;

    /** @var string|null 토큰 엔드포인트가 돌려줄 id_token */
    private $nextIdToken;

    protected function setUp(): void
    {
        if (self::$key === null) {
            self::$key = self::generateKey();
            self::$otherKey = self::generateKey();
        }

        $this->now = self::NOW;
        $this->state = new InMemoryStateStore;
        $this->http = new FakeHttpClient;
        $this->http->on('GET', self::ISSUER.'/.well-known/openid-configuration', new HttpResponse(200, (string) json_encode([
            'issuer' => self::ISSUER,
            'authorization_endpoint' => self::ISSUER.'/authorize',
            'token_endpoint' => self::ISSUER.'/token',
            'userinfo_endpoint' => self::ISSUER.'/userinfo',
            'jwks_uri' => self::ISSUER.'/jwks',
            'end_session_endpoint' => self::ISSUER.'/logout',
        ])));
        $this->http->on('GET', self::ISSUER.'/jwks', new HttpResponse(200, (string) json_encode(['keys' => [self::jwk(self::$key, self::KID)]])));

        $nextIdToken = &$this->nextIdToken;
        $this->http->on('POST', self::ISSUER.'/token', function () use (&$nextIdToken) {
            return new HttpResponse(200, (string) json_encode([
                'token_type' => 'Bearer',
                'expires_in' => 3600,
                'access_token' => 'access',
                'refresh_token' => 'refresh',
                'id_token' => $nextIdToken,
            ]));
        });
    }

    public function test_authorization_url_contains_pkce_state_nonce_and_scope(): void
    {
        $url = $this->client()->authorizationUrl('/admin/deals?page=2');

        $this->assertStringStartsWith(self::ISSUER.'/authorize?', $url);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        $this->assertSame('code', $query['response_type']);
        $this->assertSame(self::CLIENT_ID, $query['client_id']);
        $this->assertSame(self::REDIRECT_URI, $query['redirect_uri']);
        $this->assertSame('openid profile email', $query['scope']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertSame(43, strlen($query['code_challenge']));
        $this->assertGreaterThanOrEqual(43, strlen($query['state']));
        $this->assertGreaterThanOrEqual(43, strlen($query['nonce']));
        $this->assertNotSame($query['state'], $query['nonce']);
    }

    public function test_successful_callback_returns_hub_user_with_account_id(): void
    {
        $client = $this->client();
        $query = $this->begin($client, '/admin/deals?page=2');
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce'], 'name' => '홍길동', 'email' => 'hong@wecar.test', 'email_verified' => true]);

        $user = $client->handleCallback(['code' => 'auth-code', 'state' => $query['state']]);

        $this->assertInstanceOf(HubUser::class, $user);
        $this->assertSame('1024', $user->getAccountId());
        $this->assertSame('7', $user->getSubject());
        $this->assertSame('홍길동', $user->getName());
        $this->assertSame('hong@wecar.test', $user->getEmail());
        $this->assertTrue($user->isEmailVerified());
        $this->assertSame($this->nextIdToken, $user->getIdToken());
        $this->assertSame('/admin/deals?page=2', $user->getReturnTo());

        // 토큰 요청: Basic 인증, code_verifier 가 authorize 의 code_challenge 와 맞음
        $tokenRequest = $this->lastRequest('POST', self::ISSUER.'/token');
        $this->assertSame('Basic '.base64_encode(self::CLIENT_ID.':'.self::CLIENT_SECRET), $tokenRequest['headers']['Authorization']);
        parse_str((string) $tokenRequest['body'], $body);
        $this->assertSame('authorization_code', $body['grant_type']);
        $this->assertSame('auth-code', $body['code']);
        $this->assertSame(self::REDIRECT_URI, $body['redirect_uri']);
        $this->assertSame($query['code_challenge'], Base64Url::encode(hash('sha256', $body['code_verifier'], true)));
        $this->assertArrayNotHasKey('client_secret', $body);
    }

    public function test_numeric_account_id_is_returned_as_string_and_array_audience_is_accepted(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce'], 'account_id' => 55, 'aud' => [self::CLIENT_ID]]);

        $this->assertSame('55', $client->handleCallback(['code' => 'c', 'state' => $query['state']])->getAccountId());
    }

    public function test_client_secret_post_and_public_client_send_credentials_in_body(): void
    {
        $client = $this->client(['tokenAuthMethod' => 'client_secret_post']);
        $query = $this->begin($client);
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce']]);
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);

        $request = $this->lastRequest('POST', self::ISSUER.'/token');
        parse_str((string) $request['body'], $body);
        $this->assertSame(self::CLIENT_ID, $body['client_id']);
        $this->assertSame(self::CLIENT_SECRET, $body['client_secret']);
        $this->assertArrayNotHasKey('Authorization', $request['headers']);

        $public = $this->client(['clientSecret' => null]);
        $query = $this->begin($public);
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce']]);
        $public->handleCallback(['code' => 'c', 'state' => $query['state']]);

        $request = $this->lastRequest('POST', self::ISSUER.'/token');
        parse_str((string) $request['body'], $body);
        $this->assertSame(self::CLIENT_ID, $body['client_id']);
        $this->assertArrayNotHasKey('client_secret', $body);
        $this->assertArrayNotHasKey('Authorization', $request['headers']);
    }

    public function test_state_mismatch_is_rejected_without_calling_token_endpoint(): void
    {
        $client = $this->client();
        $this->begin($client);

        $this->expectException(InvalidStateException::class);

        try {
            $client->handleCallback(['code' => 'c', 'state' => 'forged-state']);
        } finally {
            $this->assertSame(0, $this->http->count('POST', self::ISSUER.'/token'));
        }
    }

    public function test_missing_state_is_rejected(): void
    {
        $client = $this->client();
        $this->begin($client);

        $this->expectException(InvalidStateException::class);
        $client->handleCallback(['code' => 'c']);
    }

    public function test_state_can_be_used_only_once(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce']]);
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);

        $this->expectException(InvalidStateException::class);
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
    }

    public function test_expired_login_request_is_rejected(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $this->now += 601;

        $this->expectException(InvalidStateException::class);
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
    }

    public function test_two_tabs_can_log_in_independently(): void
    {
        $client = $this->client();
        $first = $this->begin($client, '/a');
        $second = $this->begin($client, '/b');

        $this->nextIdToken = $this->idToken(['nonce' => $second['nonce']]);
        $this->assertSame('/b', $client->handleCallback(['code' => 'c', 'state' => $second['state']])->getReturnTo());

        $this->nextIdToken = $this->idToken(['nonce' => $first['nonce']]);
        $this->assertSame('/a', $client->handleCallback(['code' => 'c', 'state' => $first['state']])->getReturnTo());
    }

    public function test_missing_code_is_rejected(): void
    {
        $client = $this->client();
        $query = $this->begin($client);

        $this->expectException(InvalidCallbackException::class);
        $client->handleCallback(['state' => $query['state']]);
    }

    public function test_error_callback_throws_hub_error_and_consumes_state(): void
    {
        $client = $this->client();
        $query = $this->begin($client);

        try {
            $client->handleCallback(['error' => 'access_denied', 'error_description' => 'denied', 'state' => $query['state']]);
            $this->fail('HubErrorException 이 나야 합니다.');
        } catch (HubErrorException $exception) {
            $this->assertSame('access_denied', $exception->getError());
            $this->assertSame('denied', $exception->getErrorDescription());
            $this->assertNotSame('', $exception->userMessage());
        }

        $this->expectException(InvalidStateException::class);
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
    }

    public function test_token_endpoint_error_is_reported(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $this->http->on('POST', self::ISSUER.'/token', new HttpResponse(400, '{"error":"invalid_grant","error_description":"Authorization code has expired"}'));

        try {
            $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
            $this->fail('TokenRequestException 이 나야 합니다.');
        } catch (TokenRequestException $exception) {
            $this->assertSame(400, $exception->getStatusCode());
            $this->assertSame('invalid_grant', $exception->getError());
        }
    }

    public function test_nonce_mismatch_is_rejected(): void
    {
        $this->assertIdTokenRejected(['nonce' => 'another-nonce']);
    }

    public function test_missing_nonce_is_rejected(): void
    {
        $this->assertIdTokenRejected(['nonce' => null]);
    }

    public function test_expired_id_token_is_rejected(): void
    {
        $this->assertIdTokenRejected(['iat' => self::NOW - 4000, 'exp' => self::NOW - 400]);
    }

    public function test_clock_skew_within_leeway_is_accepted(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce'], 'iat' => self::NOW + 30, 'exp' => self::NOW - 30 + 0]);

        $this->assertSame('1024', $client->handleCallback(['code' => 'c', 'state' => $query['state']])->getAccountId());
    }

    public function test_id_token_issued_in_the_future_is_rejected(): void
    {
        $this->assertIdTokenRejected(['iat' => self::NOW + 600, 'exp' => self::NOW + 4200]);
    }

    public function test_wrong_audience_is_rejected(): void
    {
        $this->assertIdTokenRejected(['aud' => 'other-client']);
    }

    public function test_wrong_issuer_is_rejected(): void
    {
        $this->assertIdTokenRejected(['iss' => 'https://evil.test/sso']);
    }

    public function test_alg_none_is_rejected(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $input = Base64Url::encode((string) json_encode(['alg' => 'none', 'typ' => 'JWT', 'kid' => self::KID]))
            .'.'.Base64Url::encode((string) json_encode($this->claims(['nonce' => $query['nonce']])));
        $this->nextIdToken = $input.'.';

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('RS256');
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
    }

    public function test_hs256_signed_with_public_key_is_rejected(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $input = Base64Url::encode((string) json_encode(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => self::KID]))
            .'.'.Base64Url::encode((string) json_encode($this->claims(['nonce' => $query['nonce']])));
        $this->nextIdToken = $input.'.'.Base64Url::encode(hash_hmac('sha256', $input, self::$key['public'], true));

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('RS256');
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
    }

    public function test_tampered_payload_fails_signature_check(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $parts = explode('.', $this->idToken(['nonce' => $query['nonce']]));
        $parts[1] = Base64Url::encode((string) json_encode($this->claims(['nonce' => $query['nonce'], 'account_id' => '1'])));
        $this->nextIdToken = implode('.', $parts);

        $this->expectException(InvalidIdTokenException::class);
        $this->expectExceptionMessage('서명');
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
    }

    public function test_token_signed_with_another_key_is_rejected(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce']], [], self::$otherKey);

        $this->expectException(InvalidIdTokenException::class);
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
    }

    public function test_unknown_kid_refetches_jwks_once(): void
    {
        $responses = [
            ['keys' => [self::jwk(self::$key, self::KID)]],
            ['keys' => [self::jwk(self::$key, self::KID), self::jwk(self::$otherKey, 'hub-2')]],
        ];
        $this->http->on('GET', self::ISSUER.'/jwks', function () use (&$responses) {
            return new HttpResponse(200, (string) json_encode(count($responses) > 1 ? array_shift($responses) : $responses[0]));
        });

        $client = $this->client();
        $query = $this->begin($client);
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce']], ['kid' => 'hub-2'], self::$otherKey);

        $this->assertSame('1024', $client->handleCallback(['code' => 'c', 'state' => $query['state']])->getAccountId());
        $this->assertSame(2, $this->http->count('GET', self::ISSUER.'/jwks'));

        // 새 키는 캐시되어 다음 로그인에서는 다시 받지 않는다
        $query = $this->begin($client);
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce']], ['kid' => 'hub-2'], self::$otherKey);
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
        $this->assertSame(2, $this->http->count('GET', self::ISSUER.'/jwks'));
    }

    public function test_kid_still_unknown_after_refetch_is_rejected(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce']], ['kid' => 'nope']);

        try {
            $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
            $this->fail('InvalidIdTokenException 이 나야 합니다.');
        } catch (InvalidIdTokenException $exception) {
            $this->assertStringContainsString('kid', $exception->getMessage());
        }

        $this->assertSame(2, $this->http->count('GET', self::ISSUER.'/jwks'));
    }

    public function test_missing_account_id_is_rejected(): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce'], 'account_id' => null]);

        try {
            $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
            $this->fail('MissingAccountIdException 이 나야 합니다.');
        } catch (MissingAccountIdException $exception) {
            $this->assertSame('7', $exception->getSubject());
        }
    }

    public function test_return_to_only_accepts_same_site_relative_paths(): void
    {
        $rejected = [
            '//evil.test/x', '/\\evil.test', '/\\/evil.test', 'https://evil.test/', 'http:/evil.test', 'javascript:alert(1)',
            'evil.test', '', ' /x', "/x\r\nLocation: https://evil.test", '/x\\y', "/\tevil",
        ];

        foreach ($rejected as $value) {
            $this->assertNull(HubSsoClient::safeReturnTo($value), '허용되면 안 됨: '.json_encode($value));
        }

        foreach (['/', '/admin', '/admin/deals?page=2&q=%2F%2Fx', '/a#b'] as $value) {
            $this->assertSame($value, HubSsoClient::safeReturnTo($value));
        }

        $client = $this->client(['defaultReturnTo' => '/home']);
        $query = $this->begin($client, '//evil.test/steal');
        $this->nextIdToken = $this->idToken(['nonce' => $query['nonce']]);
        $this->assertSame('/home', $client->handleCallback(['code' => 'c', 'state' => $query['state']])->getReturnTo());
    }

    public function test_logout_url_includes_hint_client_redirect_and_state(): void
    {
        $url = $this->client(['postLogoutRedirectUri' => 'https://service.test/login'])->logoutUrl('id.token.value', 'st');

        $this->assertStringStartsWith(self::ISSUER.'/logout?', $url);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $this->assertSame([
            'client_id' => self::CLIENT_ID,
            'id_token_hint' => 'id.token.value',
            'post_logout_redirect_uri' => 'https://service.test/login',
            'state' => 'st',
        ], $query);

        parse_str((string) parse_url($this->client()->logoutUrl(), PHP_URL_QUERY), $query);
        $this->assertSame(['client_id' => self::CLIENT_ID], $query);
    }

    public function test_http_issuer_requires_explicit_option(): void
    {
        try {
            $this->client(['issuer' => 'http://localhost:8230/sso']);
            $this->fail('ConfigurationException 이 나야 합니다.');
        } catch (ConfigurationException $exception) {
            $this->assertStringContainsString('allowInsecureHttp', $exception->getMessage());
        }

        $this->http->on('GET', 'http://localhost:8230/sso/.well-known/openid-configuration', new HttpResponse(200, (string) json_encode([
            'issuer' => 'http://localhost:8230/sso',
            'authorization_endpoint' => 'http://localhost:8230/sso/authorize',
            'token_endpoint' => 'http://localhost:8230/sso/token',
            'jwks_uri' => 'http://localhost:8230/sso/jwks',
        ])));

        $url = $this->client(['issuer' => 'http://localhost:8230/sso', 'allowInsecureHttp' => true])->authorizationUrl();
        $this->assertStringStartsWith('http://localhost:8230/sso/authorize?', $url);
    }

    public function test_http_endpoint_in_https_discovery_is_rejected(): void
    {
        $this->http->on('GET', self::ISSUER.'/.well-known/openid-configuration', new HttpResponse(200, (string) json_encode([
            'issuer' => self::ISSUER,
            'authorization_endpoint' => self::ISSUER.'/authorize',
            'token_endpoint' => 'http://hub.test/sso/token',
            'jwks_uri' => self::ISSUER.'/jwks',
        ])));

        $this->expectException(ConfigurationException::class);
        $this->client()->authorizationUrl();
    }

    public function test_discovery_with_different_issuer_is_rejected(): void
    {
        $this->http->on('GET', self::ISSUER.'/.well-known/openid-configuration', new HttpResponse(200, (string) json_encode([
            'issuer' => 'https://evil.test/sso',
            'authorization_endpoint' => 'https://evil.test/sso/authorize',
            'token_endpoint' => 'https://evil.test/sso/token',
            'jwks_uri' => 'https://evil.test/sso/jwks',
        ])));

        $this->expectException(ConfigurationException::class);
        $this->client()->authorizationUrl();
    }

    public function test_required_options_are_checked(): void
    {
        foreach (['issuer', 'clientId', 'redirectUri'] as $name) {
            try {
                $this->client([$name => '']);
                $this->fail($name.' 가 비었는데 통과했습니다.');
            } catch (ConfigurationException $exception) {
                $this->assertStringContainsString($name, $exception->getMessage());
            }
        }
    }

    /**
     * @param  array<string,mixed>  $overrides
     */
    private function assertIdTokenRejected(array $overrides): void
    {
        $client = $this->client();
        $query = $this->begin($client);
        $this->nextIdToken = $this->idToken(array_merge(['nonce' => $query['nonce']], $overrides));

        $this->expectException(InvalidIdTokenException::class);
        $client->handleCallback(['code' => 'c', 'state' => $query['state']]);
    }

    /**
     * @param  array<string,mixed>  $options
     */
    private function client(array $options = []): HubSsoClient
    {
        $now = &$this->now;

        return new HubSsoClient(array_merge([
            'issuer' => self::ISSUER,
            'clientId' => self::CLIENT_ID,
            'clientSecret' => self::CLIENT_SECRET,
            'redirectUri' => self::REDIRECT_URI,
        ], $options), $this->state, null, $this->http, function () use (&$now) {
            return $now;
        });
    }

    /**
     * 로그인을 시작하고 authorize 주소의 쿼리를 돌려준다.
     *
     * @return array<string,string>
     */
    private function begin(HubSsoClient $client, ?string $returnTo = null): array
    {
        parse_str((string) parse_url($client->authorizationUrl($returnTo), PHP_URL_QUERY), $query);

        return $query;
    }

    /**
     * 기본 클레임 + 덮어쓰기 (값이 null 이면 그 클레임을 뺀다).
     *
     * @param  array<string,mixed>  $overrides
     * @return array<string,mixed>
     */
    private function claims(array $overrides): array
    {
        $claims = array_merge([
            'iss' => self::ISSUER,
            'aud' => self::CLIENT_ID,
            'sub' => '7',
            'iat' => self::NOW,
            'exp' => self::NOW + 3600,
            'account_id' => '1024',
        ], $overrides);

        return array_filter($claims, function ($value) {
            return $value !== null;
        });
    }

    /**
     * @param  array<string,mixed>  $claims
     * @param  array<string,mixed>  $header
     * @param  array{private: string}|null  $key
     */
    private function idToken(array $claims, array $header = [], ?array $key = null): string
    {
        $input = Base64Url::encode((string) json_encode(array_merge(['typ' => 'JWT', 'alg' => 'RS256', 'kid' => self::KID], $header)))
            .'.'.Base64Url::encode((string) json_encode($this->claims($claims)));

        openssl_sign($input, $signature, ($key ?? self::$key)['private'], OPENSSL_ALGO_SHA256);

        return $input.'.'.Base64Url::encode($signature);
    }

    /**
     * @return array{method: string, url: string, headers: array<string,string>, body: string|null}
     */
    private function lastRequest(string $method, string $url): array
    {
        $found = null;
        foreach ($this->http->requests as $request) {
            if ($request['method'] === $method && $request['url'] === $url) {
                $found = $request;
            }
        }

        $this->assertNotNull($found, $method.' '.$url.' 요청이 없습니다.');

        return $found;
    }

    /**
     * @return array{private: string, public: string, n: string, e: string}
     */
    private static function generateKey(): array
    {
        $resource = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($resource, $private);
        $details = openssl_pkey_get_details($resource);

        return ['private' => $private, 'public' => $details['key'], 'n' => $details['rsa']['n'], 'e' => $details['rsa']['e']];
    }

    /**
     * @param  array{n: string, e: string}  $key
     * @return array<string,string>
     */
    private static function jwk(array $key, string $kid): array
    {
        return ['kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => $kid, 'n' => Base64Url::encode($key['n']), 'e' => Base64Url::encode($key['e'])];
    }
}
