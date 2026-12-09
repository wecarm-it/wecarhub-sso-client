<?php

namespace Wecar\HubSso\Cache;

/**
 * discovery 문서·JWKS 캐시. 값은 JSON 으로 표현 가능한 배열이다.
 *
 * 주의: 캐시에 든 JWKS 를 믿고 서명을 검증하므로, 다른 사람이 쓸 수 있는 위치(공용 /tmp 등)를 쓰면 안 된다.
 */
interface CacheInterface
{
    /**
     * @return array<string,mixed>|null 없거나 만료되었으면 null
     */
    public function get(string $key): ?array;

    /**
     * @param array<string,mixed> $value
     */
    public function set(string $key, array $value, int $ttlSeconds): void;

    public function delete(string $key): void;
}
