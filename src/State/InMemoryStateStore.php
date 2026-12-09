<?php

namespace Wecar\HubSso\State;

/**
 * 메모리 저장소 — 테스트·CLI 용. 웹 요청 사이에 유지되지 않으므로 실제 로그인에는 쓸 수 없다.
 */
final class InMemoryStateStore implements StateStoreInterface
{
    /** @var array<string, array<string,mixed>> */
    private $items = [];

    public function get(string $key): ?array
    {
        return $this->items[$key] ?? null;
    }

    public function put(string $key, array $value): void
    {
        $this->items[$key] = $value;
    }

    public function forget(string $key): void
    {
        unset($this->items[$key]);
    }
}
