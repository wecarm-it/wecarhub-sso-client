<?php

namespace Wecar\HubSso\Laravel;

use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Log;
use Throwable;
use Wecar\HubSso\AccountVerify\AccountVerifyEndpoint;
use Wecar\HubSso\AccountVerify\HubVerifyResult;
use Wecar\HubSso\Exception\ConfigurationException;

/**
 * POST {path} (기본 /sso/hub/verify-account) — 허브가 직원의 아이디·비밀번호를 확인해 달라고 보내는 요청.
 *
 * 서명·시각·nonce 검사는 AccountVerifyEndpoint 가 하고, 아이디·비밀번호 확인은 config('hub-sso.account_verifier') 클래스가 한다.
 * 이 요청은 세션·CSRF 와 무관한 서버 간 호출이다 (HubSsoRoutes::registerAccountVerify() 가 CSRF 검사를 뺀다).
 */
class HubAccountVerifyController
{
    public function __invoke(Request $request, Container $container): Response
    {
        $verifier = $this->verifier($container);

        $endpoint = new AccountVerifyEndpoint(
            (string) config('hub-sso.link_verify_secret'),
            [
                'clientId' => config('hub-sso.client_id'),
                'tolerance' => (int) config('hub-sso.link_verify_tolerance', 300),
                'logger' => static function (string $event, array $context, ?Throwable $exception = null): void {
                    // 예외 객체는 넘기지 않는다 — 추적 정보의 인자에 비밀번호가 들어 있을 수 있다
                    Log::warning('[hub-sso] 계정 확인 ' . $event, $context);
                },
            ],
            new LaravelCache($container->make('cache')->store(config('hub-sso.link_verify_nonce_store'))),
        );

        $result = $endpoint->handle(
            $request->getContent(),
            $request->headers->all(),
            static function (string $loginId, string $password, array $hub) use ($verifier): HubVerifyResult {
                return $verifier->verify($loginId, $password, $hub);
            }
        );

        return new Response($result->getBody(), $result->getStatus(), $result->getHeaders());
    }

    protected function verifier(Container $container): HubAccountVerifier
    {
        $class = config('hub-sso.account_verifier');

        if (is_string($class) && $class !== '') {
            $verifier = $container->make($class);
        } elseif ($container->bound(HubAccountVerifier::class)) {
            $verifier = $container->make(HubAccountVerifier::class);
        } else {
            throw new ConfigurationException('config/hub-sso.php 의 account_verifier 가 비어 있습니다.');
        }

        if (! $verifier instanceof HubAccountVerifier) {
            throw new ConfigurationException(get_class($verifier) . ' 는 ' . HubAccountVerifier::class . ' 를 구현해야 합니다.');
        }

        return $verifier;
    }
}
