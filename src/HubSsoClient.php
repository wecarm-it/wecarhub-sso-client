<?php

namespace Wecar\HubSso;

use Wecar\HubSso\Cache\ArrayCache;
use Wecar\HubSso\Cache\CacheInterface;
use Wecar\HubSso\Cache\FileCache;
use Wecar\HubSso\Exception\ConfigurationException;
use Wecar\HubSso\Exception\HttpRequestException;
use Wecar\HubSso\Exception\HubErrorException;
use Wecar\HubSso\Exception\HubSsoException;
use Wecar\HubSso\Exception\InvalidCallbackException;
use Wecar\HubSso\Exception\InvalidIdTokenException;
use Wecar\HubSso\Exception\InvalidStateException;
use Wecar\HubSso\Exception\MissingAccountIdException;
use Wecar\HubSso\Exception\TokenRequestException;
use Wecar\HubSso\Http\CurlHttpClient;
use Wecar\HubSso\Http\HttpClientInterface;
use Wecar\HubSso\Jwt\Base64Url;
use Wecar\HubSso\Jwt\IdTokenVerifier;
use Wecar\HubSso\State\NativeSessionStateStore;
use Wecar\HubSso\State\StateStoreInterface;

/**
 * 위카 허브 SSO(OIDC) 클라이언트 — 서비스 쪽 연동 코드 한 벌.
 *
 * 흐름:
 *   1) 로그인 진입:  header('Location: ' . $client->authorizationUrl('/원래/가려던/곳'));
 *   2) 콜백:        $hubUser = $client->handleCallback($_GET);  → $hubUser->getAccountId() 로 기존 방식 로그인
 *   3) 로그아웃:     $client->logoutUrl($저장해둔IdToken)  (허브 세션까지 끝낼 때)
 *
 * 계정 연결(첫 연결)은 허브 화면에서 한다: 직원이 허브에 이 서비스의 아이디·비밀번호를 입력하면 허브가 서비스의
 * 확인 엔드포인트(AccountVerify\AccountVerifyEndpoint)에 물어보고 연결을 만든다. 이 클래스는 관여하지 않는다.
 *
 * 옵션 (생성자 첫 인자, 키는 camelCase):
 *   issuer                 (필수) 예 https://hub.wecarmobility.co.kr/sso — 끝의 / 없이
 *   clientId               (필수) 허브 관리자에게 받은 client_id
 *   clientSecret           (기밀 클라이언트면 필수) 허브 관리자에게 받은 client_secret
 *   redirectUri            (필수) 허브에 등록한 콜백 주소와 정확히 같은 값
 *   postLogoutRedirectUri  (선택) 허브에 등록한 로그아웃 후 이동 주소
 *   scopes                 (선택) 기본 ['openid', 'profile', 'email']. openid 는 항상 포함된다
 *   tokenAuthMethod        (선택) 'client_secret_basic'(기본) | 'client_secret_post'
 *   clockSkew              (선택) 허용 시계 오차(초), 기본 60
 *   httpTimeout            (선택) 허브 요청 시간 제한(초), 기본 10
 *   cacheTtl               (선택) discovery·JWKS 캐시 시간(초), 기본 3600
 *   cacheDir               (선택) 파일 캐시 디렉터리(전용 디렉터리). 없고 $cache 도 안 주면 요청 단위 메모리 캐시
 *   stateTtl               (선택) 로그인 시작~콜백 허용 시간(초), 기본 600
 *   defaultReturnTo        (선택) return_to 가 없거나 허용되지 않을 때 쓸 경로, 기본 null(서비스가 정함)
 *   sessionKey             (선택) 상태 저장 키, 기본 '_hub_sso'
 *   allowInsecureHttp      (선택) true 면 http issuer 허용 — 개발(http://localhost:8230/sso) 전용. 운영 금지
 *   caBundle               (선택) 사설 CA 파일 경로 (기본 curl 클라이언트용)
 */
class HubSsoClient
{
    const DEFAULT_SCOPES = ['openid', 'profile', 'email'];

    /** 한 세션에 동시에 진행 중일 수 있는 로그인 시도 수 (탭 여러 개) */
    const MAX_PENDING = 5;

    /** @var array<string,mixed> */
    private $options;

    /** @var StateStoreInterface */
    private $stateStore;

    /** @var CacheInterface */
    private $cache;

    /** @var HttpClientInterface */
    private $http;

    /** @var callable */
    private $clock;

    /**
     * @param array<string,mixed>      $options    위 설명 참고
     * @param StateStoreInterface|null $stateStore 기본: PHP 세션($_SESSION)
     * @param CacheInterface|null      $cache      기본: cacheDir 이 있으면 FileCache, 없으면 메모리
     * @param HttpClientInterface|null $http       기본: curl
     * @param callable|null            $clock      function (): int — 현재 시각(테스트용)
     *
     * @throws ConfigurationException
     */
    public function __construct(
        array $options,
        ?StateStoreInterface $stateStore = null,
        ?CacheInterface $cache = null,
        ?HttpClientInterface $http = null,
        ?callable $clock = null
    ) {
        $this->options = self::normalizeOptions($options);
        $this->stateStore = $stateStore ?? new NativeSessionStateStore();
        $this->cache = $cache ?? ($this->options['cacheDir'] !== null ? new FileCache($this->options['cacheDir']) : new ArrayCache());
        $this->http = $http ?? new CurlHttpClient($this->options['httpTimeout'], $this->options['caBundle']);
        $this->clock = $clock ?? static function (): int {
            return time();
        };
    }

    /**
     * 허브 로그인 주소를 만든다. state·nonce·PKCE code_verifier 와 return_to 를 세션에 저장한다.
     *
     * @param string|null $returnTo 로그인 후 돌아갈 서비스 내부 경로 ('/admin/x?y=1' 형태만 허용, 아니면 무시)
     *
     * @throws HubSsoException discovery 를 받지 못했을 때
     */
    public function authorizationUrl(?string $returnTo = null): string
    {
        $discovery = $this->discovery();

        $state = self::randomToken();
        $nonce = self::randomToken();
        $codeVerifier = self::randomToken(48);

        $pending = $this->pendingRequests();
        $pending[$state] = [
            'nonce' => $nonce,
            'code_verifier' => $codeVerifier,
            'return_to' => self::safeReturnTo($returnTo),
            'created_at' => $this->now(),
        ];

        // 오래된 것부터 버려 개수를 제한한다
        while (count($pending) > self::MAX_PENDING) {
            array_shift($pending);
        }

        $this->savePendingRequests($pending);

        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => $this->options['clientId'],
            'redirect_uri' => $this->options['redirectUri'],
            'scope' => implode(' ', $this->options['scopes']),
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => Base64Url::encode(hash('sha256', $codeVerifier, true)),
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);

        $endpoint = $discovery['authorization_endpoint'];

        return $endpoint . (strpos($endpoint, '?') === false ? '?' : '&') . $query;
    }

    /**
     * authorizationUrl() 로 302 리다이렉트 헤더를 보낸다. 호출한 쪽에서 바로 exit 할 것.
     *
     * @return string 보낸 주소
     */
    public function redirectToHub(?string $returnTo = null): string
    {
        $url = $this->authorizationUrl($returnTo);

        header('Location: ' . $url, true, 302);
        header('Cache-Control: no-store');

        return $url;
    }

    /**
     * 콜백 처리: state 확인(일회용) → code 교환 → id_token 검증 → account_id 확인.
     *
     * @param array<string,mixed> $query 콜백 쿼리 ($_GET 또는 $request->query())
     *
     * @throws HubErrorException         허브가 error 를 돌려줌
     * @throws InvalidStateException     state 없음·불일치·재사용·만료
     * @throws InvalidCallbackException  code 없음
     * @throws TokenRequestException     토큰 교환 실패
     * @throws InvalidIdTokenException   id_token 검증 실패
     * @throws MissingAccountIdException account_id 없음 (이 서비스 계정과 연결되지 않은 허브 사용자)
     * @throws HttpRequestException      허브 통신 실패
     */
    public function handleCallback(array $query): HubUser
    {
        $state = isset($query['state']) && is_string($query['state']) ? $query['state'] : null;
        $pendingRequest = $state !== null ? $this->pullPendingRequest($state) : null;

        if (isset($query['error'])) {
            throw new HubErrorException(
                is_string($query['error']) ? $query['error'] : 'unknown_error',
                isset($query['error_description']) && is_string($query['error_description']) ? $query['error_description'] : null
            );
        }

        if ($state === null) {
            throw new InvalidStateException('콜백에 state 가 없습니다.');
        }

        if ($pendingRequest === null) {
            throw new InvalidStateException('콜백의 state 가 이 세션에서 시작한 로그인 요청과 맞지 않습니다(불일치·재사용·세션 없음).');
        }

        if ($pendingRequest['created_at'] + $this->options['stateTtl'] < $this->now()) {
            throw new InvalidStateException('로그인 요청이 만료되었습니다 (' . $this->options['stateTtl'] . '초 초과).');
        }

        if (! isset($query['code']) || ! is_string($query['code']) || $query['code'] === '') {
            throw new InvalidCallbackException('콜백에 code 가 없습니다.');
        }

        $tokens = $this->exchangeCode($query['code'], $pendingRequest['code_verifier']);

        $verifier = new IdTokenVerifier($this->options['issuer'], $this->options['clientId'], $this->options['clockSkew']);
        $claims = $verifier->verify(
            $tokens['id_token'],
            function (bool $forceRefresh): array {
                return $this->jwks($forceRefresh);
            },
            $pendingRequest['nonce'],
            $this->now()
        );

        $accountId = $claims['account_id'] ?? null;
        if (is_int($accountId)) {
            $claims['account_id'] = $accountId = (string) $accountId;
        }

        if (! is_string($accountId) || trim($accountId) === '') {
            throw new MissingAccountIdException(isset($claims['sub']) ? (string) $claims['sub'] : null);
        }

        $returnTo = self::safeReturnTo(isset($pendingRequest['return_to']) && is_string($pendingRequest['return_to']) ? $pendingRequest['return_to'] : null);

        $hubUser = new HubUser($claims, $tokens['id_token'], $returnTo ?? $this->options['defaultReturnTo']);

        return $hubUser;
    }

    /**
     * 허브 로그아웃(end_session_endpoint) 주소. 서비스 세션을 끝낸 뒤 이 주소로 보내면 허브 세션도 끝난다.
     *
     * @param string|null $idTokenHint 로그인 때 받은 id_token (HubUser::getIdToken()). 있으면 확인 화면 없이 바로 로그아웃
     * @param string|null $state       돌아올 때 그대로 붙여 받을 값
     *
     * @throws HubSsoException
     */
    public function logoutUrl(?string $idTokenHint = null, ?string $state = null): string
    {
        $discovery = $this->discovery();

        if (! isset($discovery['end_session_endpoint']) || ! is_string($discovery['end_session_endpoint'])) {
            throw new HttpRequestException('허브 discovery 문서에 end_session_endpoint 가 없습니다.');
        }

        $endpoint = $discovery['end_session_endpoint'];
        $this->assertAllowedUrl($endpoint, 'end_session_endpoint');

        $params = ['client_id' => $this->options['clientId']];

        if ($idTokenHint !== null && $idTokenHint !== '') {
            $params['id_token_hint'] = $idTokenHint;
        }

        if ($this->options['postLogoutRedirectUri'] !== null) {
            $params['post_logout_redirect_uri'] = $this->options['postLogoutRedirectUri'];
        }

        if ($state !== null && $state !== '') {
            $params['state'] = $state;
        }

        return $endpoint . (strpos($endpoint, '?') === false ? '?' : '&') . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * discovery 문서 (캐시). issuer 와 엔드포인트 주소를 검증한다. $forceRefresh 면 캐시를 무시하고 다시 받는다.
     *
     * @return array<string,mixed>
     *
     * @throws HubSsoException
     */
    public function discovery(bool $forceRefresh = false): array
    {
        $cacheKey = 'discovery:' . $this->options['issuer'];
        $document = $forceRefresh ? null : $this->cache->get($cacheKey);

        if ($document === null) {
            $document = $this->getJson($this->options['issuer'] . '/.well-known/openid-configuration', 'discovery');

            if (($document['issuer'] ?? null) !== $this->options['issuer']) {
                throw new ConfigurationException('허브 discovery 의 issuer(' . json_encode($document['issuer'] ?? null) . ')가 설정한 issuer(' . $this->options['issuer'] . ')와 다릅니다.');
            }

            foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $name) {
                if (! isset($document[$name]) || ! is_string($document[$name])) {
                    throw new HttpRequestException('허브 discovery 문서에 ' . $name . ' 가 없습니다.');
                }

                $this->assertAllowedUrl($document[$name], $name);
            }

            $this->cache->set($cacheKey, $document, $this->options['cacheTtl']);
        }

        return $document;
    }

    /**
     * 허브 JWKS (캐시). $forceRefresh 면 캐시를 무시하고 다시 받는다.
     *
     * @return array<string,mixed>
     *
     * @throws HubSsoException
     */
    public function jwks(bool $forceRefresh = false): array
    {
        $cacheKey = 'jwks:' . $this->options['issuer'];
        $jwks = $forceRefresh ? null : $this->cache->get($cacheKey);

        if ($jwks === null) {
            $jwks = $this->getJson($this->discovery()['jwks_uri'], 'jwks');

            if (! isset($jwks['keys']) || ! is_array($jwks['keys'])) {
                throw new HttpRequestException('허브 JWKS 에 keys 가 없습니다.');
            }

            $this->cache->set($cacheKey, $jwks, $this->options['cacheTtl']);
        }

        return $jwks;
    }

    /**
     * return_to 로 허용되는 값인지: 같은 사이트의 상대 경로('/'로 시작, '//'·'/\'·제어문자·백슬래시 금지)만.
     * 허용되면 그 값을, 아니면 null 을 돌려준다.
     */
    public static function safeReturnTo(?string $returnTo): ?string
    {
        if ($returnTo === null || $returnTo === '' || strlen($returnTo) > 2000) {
            return null;
        }

        if ($returnTo[0] !== '/' || (isset($returnTo[1]) && ($returnTo[1] === '/' || $returnTo[1] === '\\'))) {
            return null;
        }

        if (strpos($returnTo, '\\') !== false || preg_match('/[\x00-\x20\x7f]/', $returnTo) === 1) {
            return null;
        }

        $parts = parse_url($returnTo);

        if ($parts === false || isset($parts['scheme']) || isset($parts['host']) || isset($parts['user'])) {
            return null;
        }

        return $returnTo;
    }

    /**
     * @return array<string,mixed>
     */
    public function getOptions(): array
    {
        $options = $this->options;
        $options['clientSecret'] = $options['clientSecret'] === null ? null : '***';

        return $options;
    }

    /**
     * @return array{id_token: string}
     */
    private function exchangeCode(string $code, string $codeVerifier): array
    {
        $discovery = $this->discovery();

        $body = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->options['redirectUri'],
            'code_verifier' => $codeVerifier,
        ];
        $headers = [
            'Content-Type' => 'application/x-www-form-urlencoded',
            'Accept' => 'application/json',
        ];

        $headers = $this->authenticate($body, $headers);

        $response = $this->http->request('POST', $discovery['token_endpoint'], $headers, http_build_query($body, '', '&'));
        $data = json_decode($response->getBody(), true);

        if ($response->getStatus() !== 200) {
            $error = is_array($data) && isset($data['error']) && is_string($data['error']) ? $data['error'] : null;
            $description = is_array($data) && isset($data['error_description']) && is_string($data['error_description']) ? $data['error_description'] : null;

            throw new TokenRequestException(
                '허브 토큰 교환 실패 (HTTP ' . $response->getStatus() . ($error !== null ? ', ' . $error : '') . ($description !== null ? ': ' . $description : '') . ')',
                $response->getStatus(),
                $error,
                $description
            );
        }

        if (! is_array($data) || ! isset($data['id_token']) || ! is_string($data['id_token'])) {
            throw new TokenRequestException('허브 토큰 응답에 id_token 이 없습니다 (scope 에 openid 가 있는지 확인).', $response->getStatus());
        }

        return $data;
    }

    /**
     * 클라이언트 인증을 본문 또는 헤더에 넣는다 (토큰 엔드포인트).
     *
     * @param array<string,string> $body    (참조로 고친다)
     * @param array<string,string> $headers
     *
     * @return array<string,string> 헤더
     */
    private function authenticate(array &$body, array $headers): array
    {
        if ($this->options['clientSecret'] === null) {
            // 공개 클라이언트: client_id + PKCE 만
            $body['client_id'] = $this->options['clientId'];
        } elseif ($this->options['tokenAuthMethod'] === 'client_secret_post') {
            $body['client_id'] = $this->options['clientId'];
            $body['client_secret'] = $this->options['clientSecret'];
        } else {
            /*
             * client_secret_basic. 허브(league/oauth2-server)는 Basic 값을 URL 디코딩하지 않으므로 그대로 붙인다.
             * 허브가 발급하는 client_id(UUID)·secret(영숫자)에는 인코딩이 필요한 문자가 없다.
             */
            $headers['Authorization'] = 'Basic ' . base64_encode($this->options['clientId'] . ':' . $this->options['clientSecret']);
        }

        return $headers;
    }

    /**
     * @return array<string,mixed>
     */
    private function getJson(string $url, string $what): array
    {
        $response = $this->http->request('GET', $url, ['Accept' => 'application/json']);

        if ($response->getStatus() !== 200) {
            throw new HttpRequestException('허브 ' . $what . ' 요청 실패 (HTTP ' . $response->getStatus() . '): ' . $url);
        }

        return $response->json();
    }

    /**
     * @return array<string, array<string,mixed>>
     */
    private function pendingRequests(): array
    {
        $stored = $this->stateStore->get($this->options['sessionKey']);

        return isset($stored['pending']) && is_array($stored['pending']) ? $stored['pending'] : [];
    }

    /**
     * @param array<string, array<string,mixed>> $pending
     */
    private function savePendingRequests(array $pending): void
    {
        if ($pending === []) {
            $this->stateStore->forget($this->options['sessionKey']);

            return;
        }

        $this->stateStore->put($this->options['sessionKey'], ['pending' => $pending]);
    }

    /**
     * state 에 해당하는 요청을 꺼내고 지운다(일회용). 비교는 hash_equals.
     *
     * @return array{nonce: string, code_verifier: string, return_to: string|null, created_at: int}|null
     */
    private function pullPendingRequest(string $state): ?array
    {
        $pending = $this->pendingRequests();
        $found = null;

        foreach ($pending as $storedState => $request) {
            if (is_string($storedState) && hash_equals($storedState, $state)) {
                $found = $request;
                unset($pending[$storedState]);
                break;
            }
        }

        if ($found === null) {
            return null;
        }

        $this->savePendingRequests($pending);

        if (! isset($found['nonce'], $found['code_verifier'], $found['created_at'])) {
            return null;
        }

        return $found;
    }

    private function assertAllowedUrl(string $url, string $name): void
    {
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));

        if ($scheme === 'https' || ($scheme === 'http' && $this->options['allowInsecureHttp'])) {
            return;
        }

        throw new ConfigurationException('허브 ' . $name . ' 주소가 https 가 아닙니다: ' . $url . ' (개발용 http 는 allowInsecureHttp 옵션 필요)');
    }

    private function now(): int
    {
        return (int) call_user_func($this->clock);
    }

    private static function randomToken(int $bytes = 32): string
    {
        return Base64Url::encode(random_bytes($bytes));
    }

    /**
     * @param array<string,mixed> $options
     *
     * @return array<string,mixed>
     */
    private static function normalizeOptions(array $options): array
    {
        $string = static function (string $name, bool $required) use ($options): ?string {
            $value = $options[$name] ?? null;

            if ($value === null || $value === '') {
                if ($required) {
                    throw new ConfigurationException('허브 SSO 설정 ' . $name . ' 가 비어 있습니다.');
                }

                return null;
            }

            if (! is_string($value)) {
                throw new ConfigurationException('허브 SSO 설정 ' . $name . ' 는 문자열이어야 합니다.');
            }

            return trim($value);
        };

        $normalized = [
            'issuer' => rtrim((string) $string('issuer', true), '/'),
            'clientId' => $string('clientId', true),
            'clientSecret' => $string('clientSecret', false),
            'redirectUri' => $string('redirectUri', true),
            'postLogoutRedirectUri' => $string('postLogoutRedirectUri', false),
            'tokenAuthMethod' => $string('tokenAuthMethod', false) ?? 'client_secret_basic',
            'defaultReturnTo' => self::safeReturnTo($string('defaultReturnTo', false)),
            'sessionKey' => $string('sessionKey', false) ?? '_hub_sso',
            'cacheDir' => $string('cacheDir', false),
            'caBundle' => $string('caBundle', false),
            'allowInsecureHttp' => ($options['allowInsecureHttp'] ?? false) === true,
            'clockSkew' => (int) ($options['clockSkew'] ?? 60),
            'httpTimeout' => (int) ($options['httpTimeout'] ?? 10),
            'cacheTtl' => max(0, (int) ($options['cacheTtl'] ?? 3600)),
            'stateTtl' => max(60, (int) ($options['stateTtl'] ?? 600)),
        ];

        if (! in_array($normalized['tokenAuthMethod'], ['client_secret_basic', 'client_secret_post'], true)) {
            throw new ConfigurationException('tokenAuthMethod 는 client_secret_basic 또는 client_secret_post 여야 합니다.');
        }

        if ($normalized['clockSkew'] < 0 || $normalized['clockSkew'] > 600) {
            throw new ConfigurationException('clockSkew 는 0~600 초 사이여야 합니다.');
        }

        $scopes = $options['scopes'] ?? self::DEFAULT_SCOPES;
        if (is_string($scopes)) {
            $scopes = preg_split('/\s+/', trim($scopes)) ?: [];
        }
        if (! is_array($scopes)) {
            throw new ConfigurationException('scopes 는 배열 또는 공백으로 구분한 문자열이어야 합니다.');
        }
        $scopes = array_values(array_unique(array_merge(['openid'], array_filter(array_map('strval', $scopes), 'strlen'))));
        $normalized['scopes'] = $scopes;

        foreach (['issuer', 'redirectUri', 'postLogoutRedirectUri'] as $name) {
            if ($normalized[$name] === null) {
                continue;
            }

            $scheme = strtolower((string) parse_url($normalized[$name], PHP_URL_SCHEME));
            $host = parse_url($normalized[$name], PHP_URL_HOST);

            if (! is_string($host) || $host === '' || ! in_array($scheme, ['http', 'https'], true)) {
                throw new ConfigurationException('허브 SSO 설정 ' . $name . ' 가 올바른 URL 이 아닙니다: ' . $normalized[$name]);
            }

            if ($name === 'issuer' && $scheme !== 'https' && ! $normalized['allowInsecureHttp']) {
                throw new ConfigurationException('issuer 는 https 여야 합니다. 개발 환경의 http 허브(http://localhost:8230/sso 등)는 allowInsecureHttp => true 로만 허용됩니다.');
            }
        }

        return $normalized;
    }
}
