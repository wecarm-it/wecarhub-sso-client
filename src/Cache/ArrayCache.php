<?php

namespace Wecar\HubSso\Cache;

/**
 * 요청 하나 동안만 유지되는 메모리 캐시 (기본값).
 *
 * PHP 요청마다 새로 시작하므로 로그인 콜백마다 discovery·jwks 를 한 번씩 받는다(로그인은 드물어 보통 충분하다).
 * 줄이고 싶으면 FileCache 나 프레임워크 캐시를 쓴다.
 */
final class ArrayCache implements CacheInterface
{
    /** @var array<string, array{expires: int, value: array<string,mixed>}> */
    private $items = [];

    public function get(string $key): ?array
    {
        if (! isset($this->items[$key])) {
            return null;
        }

        if ($this->items[$key]['expires'] < time()) {
            unset($this->items[$key]);

            return null;
        }

        return $this->items[$key]['value'];
    }

    public function set(string $key, array $value, int $ttlSeconds): void
    {
        $this->items[$key] = ['expires' => time() + $ttlSeconds, 'value' => $value];
    }

    public function delete(string $key): void
    {
        unset($this->items[$key]);
    }
}
