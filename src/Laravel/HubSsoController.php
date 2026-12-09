<?php

namespace Wecar\HubSso\Laravel;

use Illuminate\Contracts\Container\Container;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Wecar\HubSso\Exception\ConfigurationException;
use Wecar\HubSso\Exception\HubSsoException;
use Wecar\HubSso\HubSsoClient;

/**
 * GET {prefix}          → 허브 authorize 로 리다이렉트 (허브 바로가기 launch_url 도 여기)
 * GET {prefix}/callback → code 교환·id_token 검증 → HubLoginHandler 로 기존 방식 로그인
 */
class HubSsoController
{
    /** 로그인 때 받은 id_token (허브 로그아웃의 id_token_hint 용) */
    const ID_TOKEN_SESSION_KEY = 'hub_sso_id_token';

    /** 실패 안내 문구 (failure_redirect 로 보낼 때 flash) */
    const ERROR_SESSION_KEY = 'hub_sso_error';

    public function redirect(Request $request, Container $container): RedirectResponse
    {
        $returnTo = $request->query('return_to');

        try {
            $url = $container->make(HubSsoClient::class)->authorizationUrl(is_string($returnTo) ? $returnTo : null);
        } catch (HubSsoException $exception) {
            return $this->failed($exception);
        }

        $response = new RedirectResponse($url);
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }

    public function callback(Request $request, Container $container): RedirectResponse
    {
        try {
            $client = $container->make(HubSsoClient::class);
            $hubUser = $client->handleCallback($request->query());
            $handler = $this->loginHandler($container);
        } catch (HubSsoException $exception) {
            return $this->failed($exception);
        }

        $result = $handler->login($hubUser, $request);

        if (! $result->isSuccessful()) {
            Log::info('[hub-sso] 서비스가 허브 로그인을 거부했습니다.', [
                'sub' => $hubUser->getSubject(),
                'account_id' => $hubUser->getAccountId(),
                'reason' => $result->getMessage(),
            ]);

            return $this->failureRedirect((string) $result->getMessage());
        }

        $request->session()->put(self::ID_TOKEN_SESSION_KEY, $hubUser->getIdToken());

        return new RedirectResponse(
            $result->getRedirectTo() ?? $hubUser->getReturnTo() ?? (string) config('hub-sso.default_return_to', '/')
        );
    }

    protected function loginHandler(Container $container): HubLoginHandler
    {
        $class = config('hub-sso.login_handler');

        if (is_string($class) && $class !== '') {
            $handler = $container->make($class);
        } elseif ($container->bound(HubLoginHandler::class)) {
            $handler = $container->make(HubLoginHandler::class);
        } else {
            throw new ConfigurationException('config/hub-sso.php 의 login_handler 가 비어 있습니다.');
        }

        if (! $handler instanceof HubLoginHandler) {
            throw new ConfigurationException(get_class($handler) . ' 는 ' . HubLoginHandler::class . ' 를 구현해야 합니다.');
        }

        return $handler;
    }

    protected function failed(HubSsoException $exception): RedirectResponse
    {
        Log::warning('[hub-sso] ' . get_class($exception) . ': ' . $exception->getMessage());

        return $this->failureRedirect($exception->userMessage());
    }

    protected function failureRedirect(string $message): RedirectResponse
    {
        return redirect()->to((string) config('hub-sso.failure_redirect', '/login'))
            ->with(self::ERROR_SESSION_KEY, $message);
    }
}
