<?php

namespace Wecar\HubSso\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Wecar\HubSso\AccountVerify\AccountVerifyEndpoint;
use Wecar\HubSso\AccountVerify\HubVerifyResult;
use Wecar\HubSso\AccountVerify\VerifyResponse;
use Wecar\HubSso\Cache\ArrayCache;
use Wecar\HubSso\Exception\ConfigurationException;

/**
 * 계정 연결 확인 엔드포인트 (허브 → 서비스): 서명·시각·nonce·형식 검사와 콜백 결과.
 */
final class AccountVerifyEndpointTest extends TestCase
{
    const SECRET = 'link-verify-secret-0123456789abcdef0123456789';

    const CLIENT_ID = 'client-1';

    const NOW = 1700000000;

    /** @var array<int, array{0: string, 1: array<string,mixed>}> */
    private $logs = [];

    /** @var ArrayCache */
    private $nonces;

    protected function setUp(): void
    {
        $this->logs = [];
        $this->nonces = new ArrayCache();
    }

    public function test_valid_request_calls_verifier_and_returns_account_id(): void
    {
        $seen = null;
        [$body, $headers] = $this->request();

        $response = $this->endpoint()->handle($body, $headers, function (string $loginId, string $password, array $hub) use (&$seen) {
            $seen = [$loginId, $password, $hub];

            return HubVerifyResult::success(' 1024 ', '홍길동');
        });

        $this->assertSame(200, $response->getStatus());
        $this->assertSame(['ok' => true, 'account_id' => '1024', 'display' => '홍길동'], $response->getData());
        $this->assertSame(['hong', 'pw-secret-1', ['sub' => '5', 'email' => 'hong@wecar.test', 'client_id' => self::CLIENT_ID]], $seen);
        $this->assertSame('application/json; charset=utf-8', $response->getHeaders()['Content-Type']);
        $this->assertSame('no-store', $response->getHeaders()['Cache-Control']);
        $this->assertStringNotContainsString('pw-secret-1', $response->getBody());
    }

    public function test_string_and_null_results_are_accepted(): void
    {
        [$body, $headers] = $this->request();
        $this->assertSame(['ok' => true, 'account_id' => '77'], $this->endpoint()->handle($body, $headers, function () {
            return '77';
        })->getData());

        [$body, $headers] = $this->request();
        $this->assertSame(['ok' => false, 'reason' => 'invalid_credentials'], $this->endpoint()->handle($body, $headers, function () {
            return null;
        })->getData());
    }

    public function test_failure_reasons_are_returned_with_http_200(): void
    {
        foreach (['invalidCredentials' => 'invalid_credentials', 'notAllowed' => 'not_allowed', 'inactive' => 'inactive', 'locked' => 'locked'] as $method => $reason) {
            [$body, $headers] = $this->request();
            $response = $this->endpoint()->handle($body, $headers, function () use ($method) {
                return HubVerifyResult::$method();
            });

            $this->assertSame(200, $response->getStatus());
            $this->assertSame(['ok' => false, 'reason' => $reason], $response->getData());
        }
    }

    public function test_tampered_body_is_rejected_before_calling_verifier(): void
    {
        [$body, $headers] = $this->request();
        $tampered = str_replace('"hong"', '"kim"', $body);

        $this->assertRejected(401, 'invalid_signature', $this->endpoint()->handle($tampered, $headers, $this->neverCalled()));
    }

    public function test_tampered_timestamp_header_is_rejected(): void
    {
        [$body, $headers] = $this->request();
        $headers['X-Hub-Timestamp'] = (string) (self::NOW + 1);

        $this->assertRejected(401, 'invalid_signature', $this->endpoint()->handle($body, $headers, $this->neverCalled()));
    }

    public function test_signature_with_another_key_is_rejected(): void
    {
        [$body, $headers] = $this->request([], 'another-secret-0123456789abcdef0123456789');

        $this->assertRejected(401, 'invalid_signature', $this->endpoint()->handle($body, $headers, $this->neverCalled()));
    }

    public function test_missing_or_malformed_signature_headers_are_rejected(): void
    {
        [$body, $headers] = $this->request();

        foreach (['X-Hub-Signature', 'X-Hub-Timestamp'] as $name) {
            $missing = $headers;
            unset($missing[$name]);
            $this->assertRejected(401, 'invalid_signature', $this->endpoint()->handle($body, $missing, $this->neverCalled()));
        }

        $bare = $headers;
        $bare['X-Hub-Signature'] = substr($headers['X-Hub-Signature'], 7);
        $this->assertRejected(401, 'invalid_signature', $this->endpoint()->handle($body, $bare, $this->neverCalled()));
    }

    public function test_other_client_id_is_rejected(): void
    {
        [$body, $headers] = $this->request();
        $headers['X-Hub-Client-Id'] = 'client-2';

        $this->assertRejected(401, 'invalid_signature', $this->endpoint()->handle($body, $headers, $this->neverCalled()));
    }

    public function test_timestamp_outside_tolerance_is_rejected(): void
    {
        foreach ([self::NOW - 301, self::NOW + 301] as $at) {
            [$body, $headers] = $this->request(['timestamp' => $at], null, $at);
            $this->assertRejected(401, 'stale_request', $this->endpoint()->handle($body, $headers, $this->neverCalled()));
        }

        [$body, $headers] = $this->request(['timestamp' => self::NOW - 300], null, self::NOW - 300);
        $this->assertSame(200, $this->endpoint()->handle($body, $headers, function () {
            return '1';
        })->getStatus());
    }

    public function test_nonce_cannot_be_reused(): void
    {
        [$body, $headers] = $this->request();
        $endpoint = $this->endpoint();
        $calls = 0;
        $verifier = function () use (&$calls) {
            $calls++;

            return '1';
        };

        $this->assertSame(200, $endpoint->handle($body, $headers, $verifier)->getStatus());
        $this->assertRejected(401, 'replayed_request', $endpoint->handle($body, $headers, $verifier));
        $this->assertSame(1, $calls);
    }

    public function test_without_nonce_cache_only_timestamp_is_checked(): void
    {
        [$body, $headers] = $this->request();
        $endpoint = new AccountVerifyEndpoint(self::SECRET, ['logger' => $this->logger()], null, $this->clock());

        $this->assertSame(200, $endpoint->handle($body, $headers, function () {
            return '1';
        })->getStatus());
        $this->assertSame(200, $endpoint->handle($body, $headers, function () {
            return '1';
        })->getStatus());
    }

    public function test_malformed_payloads_are_rejected_with_400(): void
    {
        $cases = [
            'not json' => 'login_id=hong',
            'array' => '[1,2]',
            'missing password' => ['password' => null],
            'empty login' => ['login_id' => ''],
            'number login' => ['login_id' => 123],
            'short nonce' => ['nonce' => 'abc'],
            'timestamp mismatch' => ['timestamp' => self::NOW - 1],
            'timestamp string' => ['timestamp' => (string) self::NOW],
            'email number' => ['hub_email' => 5],
        ];

        foreach ($cases as $name => $override) {
            if (is_string($override)) {
                $body = $override;
                $headers = $this->headersFor($body);
            } else {
                [$body, $headers] = $this->request($override);
            }

            $response = $this->endpoint()->handle($body, $headers, $this->neverCalled());
            $this->assertSame(400, $response->getStatus(), $name);
            $this->assertSame(['ok' => false, 'error' => 'invalid_request'], $response->getData(), $name);
        }

        $huge = str_repeat('a', AccountVerifyEndpoint::MAX_BODY_BYTES + 1);
        $this->assertRejected(400, 'invalid_request', $this->endpoint()->handle($huge, $this->headersFor($huge), $this->neverCalled()));
    }

    public function test_verifier_exception_is_500_and_logged_without_password(): void
    {
        [$body, $headers] = $this->request();

        $response = $this->endpoint()->handle($body, $headers, function (string $loginId, string $password) {
            throw new RuntimeException('DB 오류');
        });

        $this->assertSame(500, $response->getStatus());
        $this->assertSame(['ok' => false, 'error' => 'server_error'], $response->getData());
        $this->assertSame('exception', $this->logs[0][0]);
        $this->assertSame(RuntimeException::class, $this->logs[0][1]['exception']);
        $this->assertStringNotContainsString('pw-secret-1', (string) json_encode($this->logs));
    }

    public function test_invalid_verifier_results_are_500(): void
    {
        foreach ([function () {
            return '';
        }, function () {
            return 123;
        }, function () {
            return str_repeat('a', 192);
        }] as $verifier) {
            [$body, $headers] = $this->request();
            $this->assertRejected(500, 'server_error', $this->endpoint()->handle($body, $headers, $verifier));
        }
    }

    public function test_headers_are_case_insensitive_and_server_array_is_supported(): void
    {
        [$body, $headers] = $this->request();
        $server = [
            'HTTP_X_HUB_CLIENT_ID' => $headers['X-Hub-Client-Id'],
            'HTTP_X_HUB_TIMESTAMP' => $headers['X-Hub-Timestamp'],
            'HTTP_X_HUB_SIGNATURE' => $headers['X-Hub-Signature'],
            'CONTENT_TYPE' => 'application/json',
        ];

        $this->assertSame(200, $this->endpoint()->handle($body, AccountVerifyEndpoint::headersFromServer($server), function () {
            return '1';
        })->getStatus());

        [$body, $headers] = $this->request();
        $lower = ['x-hub-client-id' => [$headers['X-Hub-Client-Id']], 'x-hub-timestamp' => [$headers['X-Hub-Timestamp']], 'x-hub-signature' => [$headers['X-Hub-Signature']]];
        $this->assertSame(200, $this->endpoint()->handle($body, $lower, function () {
            return '1';
        })->getStatus());
    }

    public function test_short_secret_and_bad_tolerance_are_configuration_errors(): void
    {
        foreach ([['short', []], [self::SECRET, ['tolerance' => 5]]] as [$secret, $options]) {
            try {
                new AccountVerifyEndpoint($secret, $options);
                $this->fail('ConfigurationException 이 나야 합니다.');
            } catch (ConfigurationException $exception) {
                $this->assertNotSame('', $exception->getMessage());
            }
        }
    }

    public function test_login_id_is_optional_sanitized_and_emitted_only_when_given(): void
    {
        $withoutLoginId = HubVerifyResult::success('1024', '홍길동');
        $this->assertNull($withoutLoginId->getLoginId());
        $this->assertArrayNotHasKey('login_id', $withoutLoginId->toArray());

        $result = HubVerifyResult::success('1024', '홍길동', " ho\x00ng\n ");
        $this->assertSame('hong', $result->getLoginId());
        $this->assertSame(['ok' => true, 'account_id' => '1024', 'display' => '홍길동', 'login_id' => 'hong'], $result->toArray());

        $this->assertNull(HubVerifyResult::success('1024', null, " \t ")->getLoginId());
        $this->assertSame(['ok' => true, 'account_id' => '1024', 'login_id' => 'hong'], HubVerifyResult::success('1024', null, 'hong')->toArray());
        $this->assertSame(255, mb_strlen((string) HubVerifyResult::success('1024', null, str_repeat('가', 300))->getLoginId()));

        [$body, $headers] = $this->request();
        $response = $this->endpoint()->handle($body, $headers, function () {
            return HubVerifyResult::success('1024', '홍길동', 'hong');
        });
        $this->assertSame(['ok' => true, 'account_id' => '1024', 'display' => '홍길동', 'login_id' => 'hong'], $response->getData());
    }

    public function test_result_validation(): void
    {
        $this->expectException(InvalidArgumentException::class);
        HubVerifyResult::success("12\n3");
    }

    public function test_unknown_failure_reason_is_rejected(): void
    {
        $this->assertSame('locked', HubVerifyResult::failure('locked')->getReason());

        $this->expectException(InvalidArgumentException::class);
        HubVerifyResult::failure('banned');
    }

    /**
     * @param array<string,mixed> $override
     *
     * @return array{0: string, 1: array<string,string>}
     */
    private function request(array $override = [], ?string $secret = null, int $at = self::NOW): array
    {
        $payload = array_merge([
            'login_id' => 'hong',
            'password' => 'pw-secret-1',
            'hub_sub' => '5',
            'hub_email' => 'hong@wecar.test',
            'timestamp' => $at,
            'nonce' => bin2hex(random_bytes(16)),
        ], $override);
        $payload = array_filter($payload, function ($value) {
            return $value !== null;
        });

        $body = (string) json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        return [$body, $this->headersFor($body, $secret, $at)];
    }

    /**
     * @return array<string,string>
     */
    private function headersFor(string $body, ?string $secret = null, int $at = self::NOW): array
    {
        return [
            'Content-Type' => 'application/json',
            'X-Hub-Client-Id' => self::CLIENT_ID,
            'X-Hub-Timestamp' => (string) $at,
            'X-Hub-Signature' => AccountVerifyEndpoint::sign($secret ?? self::SECRET, (string) $at, $body),
        ];
    }

    private function endpoint(): AccountVerifyEndpoint
    {
        return new AccountVerifyEndpoint(self::SECRET, ['clientId' => self::CLIENT_ID, 'logger' => $this->logger()], $this->nonces, $this->clock());
    }

    private function logger(): callable
    {
        return function (string $event, array $context) {
            $this->logs[] = [$event, $context];
        };
    }

    private function clock(): callable
    {
        return function () {
            return self::NOW;
        };
    }

    private function neverCalled(): callable
    {
        return function () {
            $this->fail('확인 함수가 불리면 안 됩니다.');
        };
    }

    private function assertRejected(int $status, string $error, VerifyResponse $response): void
    {
        $this->assertSame($status, $response->getStatus());
        $this->assertSame(['ok' => false, 'error' => $error], $response->getData());
    }
}
