<?php

namespace Wecar\HubSso\AccountVerify;

use Throwable;
use Wecar\HubSso\Cache\CacheInterface;
use Wecar\HubSso\Exception\ConfigurationException;

/**
 * 계정 연결 확인 엔드포인트 (허브 → 서비스, 서버 간).
 *
 * 허브 화면에서 직원이 이 서비스의 아이디·비밀번호를 입력하면 허브가 서비스의 "계정 확인 주소"로 POST 한다.
 * 이 클래스가 서명·시각·재전송을 검사한 뒤 서비스의 확인 함수를 부르고, 허브에 돌려줄 응답을 만든다.
 *
 *     $endpoint = new AccountVerifyEndpoint(getenv('HUB_SSO_LINK_VERIFY_SECRET'), ['clientId' => getenv('HUB_SSO_CLIENT_ID')], $cache);
 *     $response = $endpoint->handle(file_get_contents('php://input'), AccountVerifyEndpoint::headersFromServer($_SERVER),
 *         function (string $loginId, string $password, array $hub) { ... return HubVerifyResult::success('1024'); });
 *     $response->send();
 *
 * 요청: Content-Type application/json, 본문 {"login_id","password","hub_sub","hub_email","timestamp","nonce"}
 *   헤더 X-Hub-Client-Id, X-Hub-Timestamp(유닉스 초), X-Hub-Signature: sha256=hex(HMAC-SHA256(키, timestamp + "." + 원시 본문))
 * 응답 (JSON):
 *   200 {"ok":true,"account_id":"…","display":"…","login_id":"…"} / 200 {"ok":false,"reason":"invalid_credentials|not_allowed|inactive|locked"}
 *       (display·login_id 는 선택. login_id 는 HubVerifyResult::success() 세 번째 인자로 줬을 때만, v2.1.0~)
 *   400 {"ok":false,"error":"invalid_request"}       본문 형식 오류
 *   401 {"ok":false,"error":"invalid_signature"}     서명 없음·틀림, 다른 client_id
 *   401 {"ok":false,"error":"stale_request"}         시각이 허용 오차(기본 ±300초) 밖
 *   401 {"ok":false,"error":"replayed_request"}      이미 쓴 nonce (nonce 캐시를 줬을 때)
 *   500 {"ok":false,"error":"server_error"}          확인 함수가 예외를 던짐·형식에 맞지 않는 값을 돌려줌
 *
 * 비밀번호는 확인 함수에만 넘기고 응답·로그·예외 메시지 어디에도 넣지 않는다. 확인 함수 쪽도 같게 할 것.
 */
final class AccountVerifyEndpoint
{
    const SIGNATURE_HEADER = 'X-Hub-Signature';

    const TIMESTAMP_HEADER = 'X-Hub-Timestamp';

    const CLIENT_ID_HEADER = 'X-Hub-Client-Id';

    const MAX_BODY_BYTES = 16384;

    /** @var string */
    private $secret;

    /** @var string|null */
    private $clientId;

    /** @var int */
    private $tolerance;

    /** @var CacheInterface|null */
    private $nonceCache;

    /** @var callable */
    private $clock;

    /** @var callable */
    private $logger;

    /**
     * @param string              $secret     허브 관리자에게 받은 연결 확인 키 (32자 이상)
     * @param array<string,mixed> $options    clientId(선택, 주면 X-Hub-Client-Id 가 같아야 함), tolerance(초, 기본 300, 30~3600),
     *                                        logger(선택) function (string $event, array $context, ?Throwable $e): void
     * @param CacheInterface|null $nonceCache 재전송 방지용 nonce 저장소 (권장). 없으면 시각 검사만 한다
     * @param callable|null       $clock      function (): int — 현재 시각(테스트용)
     *
     * @throws ConfigurationException 키가 비었거나 너무 짧을 때
     */
    public function __construct(string $secret, array $options = [], ?CacheInterface $nonceCache = null, ?callable $clock = null)
    {
        $secret = trim($secret);

        if (strlen($secret) < 32) {
            throw new ConfigurationException('연결 확인 키(link verify secret)가 비었거나 너무 짧습니다. 허브 관리자에게 받은 값을 넣으세요.');
        }

        $clientId = isset($options['clientId']) && is_string($options['clientId']) && trim($options['clientId']) !== '' ? trim($options['clientId']) : null;
        $tolerance = (int) ($options['tolerance'] ?? 300);

        if ($tolerance < 30 || $tolerance > 3600) {
            throw new ConfigurationException('tolerance 는 30~3600 초 사이여야 합니다.');
        }

        $this->secret = $secret;
        $this->clientId = $clientId;
        $this->tolerance = $tolerance;
        $this->nonceCache = $nonceCache;
        $this->clock = $clock ?? static function (): int {
            return time();
        };
        $this->logger = isset($options['logger']) && is_callable($options['logger'])
            ? $options['logger']
            : static function (string $event, array $context, ?Throwable $exception = null): void {
                error_log('[hub-sso] 계정 확인 ' . $event . ' ' . json_encode($context, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
            };
    }

    /**
     * 허브 요청 하나를 처리한다.
     *
     * @param string               $rawBody  원시 요청 본문 (file_get_contents('php://input') / $request->getContent()). 파싱한 값을 다시 인코딩하면 서명이 맞지 않는다
     * @param array<string,mixed>  $headers  요청 헤더 (이름 대소문자 무관, 값은 문자열 또는 문자열 배열)
     * @param callable             $verifier function (string $loginId, string $password, array $hub): HubVerifyResult|string|null
     *                                       문자열 = 성공(계정 ID), null = invalid_credentials.
     *                                       $hub = ['sub' => 허브 사용자 ID, 'email' => 허브 이메일|null, 'client_id' => …]
     */
    public function handle(string $rawBody, array $headers, callable $verifier): VerifyResponse
    {
        $headers = self::normalizeHeaders($headers);

        if (strlen($rawBody) > self::MAX_BODY_BYTES) {
            return $this->reject(400, 'invalid_request', 'body_too_large');
        }

        $timestamp = $headers[strtolower(self::TIMESTAMP_HEADER)] ?? '';
        $signature = $headers[strtolower(self::SIGNATURE_HEADER)] ?? '';
        $clientId = $headers[strtolower(self::CLIENT_ID_HEADER)] ?? '';

        if ($timestamp === '' || $signature === '') {
            return $this->reject(401, 'invalid_signature', 'missing_signature');
        }

        if (preg_match('/^\d{1,12}$/', $timestamp) !== 1) {
            return $this->reject(401, 'invalid_signature', 'malformed_timestamp');
        }

        if (! hash_equals(self::sign($this->secret, $timestamp, $rawBody), $signature)) {
            return $this->reject(401, 'invalid_signature', 'signature_mismatch');
        }

        if ($this->clientId !== null && ! hash_equals($this->clientId, $clientId)) {
            return $this->reject(401, 'invalid_signature', 'client_id_mismatch');
        }

        if (abs($this->now() - (int) $timestamp) > $this->tolerance) {
            return $this->reject(401, 'stale_request', 'timestamp_out_of_range');
        }

        $payload = $this->parsePayload($rawBody, (int) $timestamp);

        if ($payload === null) {
            return $this->reject(400, 'invalid_request', 'malformed_body');
        }

        if ($this->nonceCache !== null) {
            $nonceKey = 'hub-verify-nonce:' . $payload['nonce'];

            if ($this->nonceCache->get($nonceKey) !== null) {
                return $this->reject(401, 'replayed_request', 'nonce_reused');
            }

            // 허용 오차 앞뒤 전체 동안 기억하면 같은 요청을 다시 받아들일 틈이 없다
            $this->nonceCache->set($nonceKey, ['at' => $this->now()], $this->tolerance * 2 + 60);
        }

        $hub = ['sub' => $payload['hub_sub'], 'email' => $payload['hub_email'], 'client_id' => $clientId !== '' ? $clientId : null];

        try {
            $result = $verifier($payload['login_id'], $payload['password'], $hub);
        } catch (Throwable $exception) {
            // 예외 메시지·추적 정보에는 비밀번호가 섞일 수 있으므로 기본 로그에는 클래스와 위치만 남긴다
            $this->log('exception', [
                'exception' => get_class($exception),
                'at' => basename($exception->getFile()) . ':' . $exception->getLine(),
                'hub_sub' => $payload['hub_sub'],
            ], $exception);

            return new VerifyResponse(500, ['ok' => false, 'error' => 'server_error']);
        }

        if ($result === null) {
            $result = HubVerifyResult::invalidCredentials();
        } elseif (is_string($result)) {
            if (! HubVerifyResult::isValidAccountId(trim($result))) {
                $this->log('invalid_result', ['type' => 'string', 'hub_sub' => $payload['hub_sub']]);

                return new VerifyResponse(500, ['ok' => false, 'error' => 'server_error']);
            }

            $result = HubVerifyResult::success($result);
        } elseif (! $result instanceof HubVerifyResult) {
            $this->log('invalid_result', ['type' => is_object($result) ? get_class($result) : gettype($result), 'hub_sub' => $payload['hub_sub']]);

            return new VerifyResponse(500, ['ok' => false, 'error' => 'server_error']);
        }

        return new VerifyResponse(200, $result->toArray());
    }

    /**
     * 서명 값: "sha256=" + hex(HMAC-SHA256(키, timestamp + "." + 원시 본문)). 허브와 같은 계산.
     */
    public static function sign(string $secret, string $timestamp, string $rawBody): string
    {
        return 'sha256=' . hash_hmac('sha256', $timestamp . '.' . $rawBody, trim($secret));
    }

    /**
     * $_SERVER 에서 요청 헤더를 꺼낸다 (순수 PHP 용).
     *
     * @param array<string,mixed> $server
     *
     * @return array<string,string>
     */
    public static function headersFromServer(array $server): array
    {
        $headers = [];

        foreach ($server as $key => $value) {
            if (is_string($key) && strncmp($key, 'HTTP_', 5) === 0 && is_string($value)) {
                $headers[str_replace('_', '-', strtolower(substr($key, 5)))] = $value;
            }
        }

        if (isset($server['CONTENT_TYPE']) && is_string($server['CONTENT_TYPE'])) {
            $headers['content-type'] = $server['CONTENT_TYPE'];
        }

        return $headers;
    }

    /**
     * @param array<string,mixed> $headers
     *
     * @return array<string,string> 소문자 이름 → 첫 값
     */
    private static function normalizeHeaders(array $headers): array
    {
        $normalized = [];

        foreach ($headers as $name => $value) {
            if (is_array($value)) {
                $value = reset($value);
            }

            if (is_string($name) && is_string($value)) {
                $normalized[strtolower(str_replace('_', '-', $name))] = trim($value);
            }
        }

        return $normalized;
    }

    /**
     * @return array{login_id: string, password: string, hub_sub: string, hub_email: string|null, nonce: string}|null
     */
    private function parsePayload(string $rawBody, int $timestamp): ?array
    {
        $data = json_decode($rawBody, true);

        if (! is_array($data)) {
            return null;
        }

        foreach (['login_id', 'password', 'hub_sub', 'nonce'] as $key) {
            if (! isset($data[$key]) || ! is_string($data[$key]) || $data[$key] === '') {
                return null;
            }
        }

        if (strlen($data['login_id']) > 255 || strlen($data['password']) > 1024 || strlen($data['hub_sub']) > 64) {
            return null;
        }

        if (preg_match('/^[A-Za-z0-9_-]{16,128}$/', $data['nonce']) !== 1) {
            return null;
        }

        // 본문의 시각은 헤더와 같아야 한다 (서명은 둘 다 덮지만, 어긋난 요청은 받지 않는다)
        if (! isset($data['timestamp']) || ! is_int($data['timestamp']) || $data['timestamp'] !== $timestamp) {
            return null;
        }

        $email = $data['hub_email'] ?? null;

        if ($email !== null && (! is_string($email) || strlen($email) > 255)) {
            return null;
        }

        return [
            'login_id' => $data['login_id'],
            'password' => $data['password'],
            'hub_sub' => $data['hub_sub'],
            'hub_email' => $email,
            'nonce' => $data['nonce'],
        ];
    }

    private function reject(int $status, string $error, string $detail): VerifyResponse
    {
        $this->log('rejected', ['status' => $status, 'error' => $error, 'detail' => $detail]);

        return new VerifyResponse($status, ['ok' => false, 'error' => $error]);
    }

    /**
     * @param array<string,mixed> $context
     */
    private function log(string $event, array $context, ?Throwable $exception = null): void
    {
        try {
            call_user_func($this->logger, $event, $context, $exception);
        } catch (Throwable $ignored) {
            // 로그 실패로 응답이 바뀌지 않게 한다
        }
    }

    private function now(): int
    {
        return (int) call_user_func($this->clock);
    }
}
