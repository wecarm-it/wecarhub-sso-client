<?php

namespace Wecar\HubSso\Laravel;

use Illuminate\Contracts\Session\Session;
use Wecar\HubSso\State\StateStoreInterface;

/**
 * Laravel 세션 저장소.
 */
final class LaravelSessionStateStore implements StateStoreInterface
{
    /** @var Session */
    private $session;

    public function __construct(Session $session)
    {
        $this->session = $session;
    }

    public function get(string $key): ?array
    {
        $value = $this->session->get($key);

        return is_array($value) ? $value : null;
    }

    public function put(string $key, array $value): void
    {
        $this->session->put($key, $value);
    }

    public function forget(string $key): void
    {
        $this->session->forget($key);
    }
}
