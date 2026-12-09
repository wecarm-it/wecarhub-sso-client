<?php

namespace Wecar\HubSso\Laravel;

use Illuminate\Contracts\Cache\Repository;
use Wecar\HubSso\Cache\CacheInterface;

/**
 * Laravel 캐시 저장소 (discovery·JWKS).
 */
final class LaravelCache implements CacheInterface
{
    /** @var Repository */
    private $cache;

    public function __construct(Repository $cache)
    {
        $this->cache = $cache;
    }

    public function get(string $key): ?array
    {
        $value = $this->cache->get($this->key($key));

        return is_array($value) ? $value : null;
    }

    public function set(string $key, array $value, int $ttlSeconds): void
    {
        $this->cache->put($this->key($key), $value, $ttlSeconds);
    }

    public function delete(string $key): void
    {
        $this->cache->forget($this->key($key));
    }

    private function key(string $key): string
    {
        return 'hub-sso:' . sha1($key);
    }
}
