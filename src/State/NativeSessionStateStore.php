<?php

namespace Wecar\HubSso\State;

use Wecar\HubSso\Exception\ConfigurationException;

/**
 * PHP 기본 세션($_SESSION) 저장소 (기본값). 호출 전에 session_start() 가 되어 있어야 한다.
 */
final class NativeSessionStateStore implements StateStoreInterface
{
    public function get(string $key): ?array
    {
        $this->assertSessionStarted();

        return isset($_SESSION[$key]) && is_array($_SESSION[$key]) ? $_SESSION[$key] : null;
    }

    public function put(string $key, array $value): void
    {
        $this->assertSessionStarted();

        $_SESSION[$key] = $value;
    }

    public function forget(string $key): void
    {
        $this->assertSessionStarted();

        unset($_SESSION[$key]);
    }

    private function assertSessionStarted(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new ConfigurationException('PHP 세션이 시작되지 않았습니다. 허브 로그인 코드보다 먼저 session_start() 를 호출하세요.');
        }
    }
}
