<?php

namespace Wecar\HubSso\State;

/**
 * 로그인 시작 ~ 콜백 사이에 state·nonce·code_verifier·return_to 를 보관하는 곳 (사용자 세션).
 * 값은 배열이다.
 */
interface StateStoreInterface
{
    /**
     * @return array<string,mixed>|null
     */
    public function get(string $key): ?array;

    /**
     * @param array<string,mixed> $value
     */
    public function put(string $key, array $value): void;

    public function forget(string $key): void;
}
