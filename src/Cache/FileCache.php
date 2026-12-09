<?php

namespace Wecar\HubSso\Cache;

use Wecar\HubSso\Exception\ConfigurationException;

/**
 * 파일 캐시. 디렉터리는 웹 서버 사용자만 쓸 수 있는 전용 위치여야 한다(예: 서비스의 storage/cache/hub-sso).
 * 공용 /tmp 는 쓰지 말 것 — 같은 서버의 다른 사용자가 JWKS 를 바꿔 넣으면 위조 토큰이 통과한다.
 *
 * 파일은 JSON(만료 시각 포함)으로 저장하고, 임시 파일에 쓴 뒤 rename 해서 반쯤 쓰인 파일을 읽지 않게 한다.
 */
final class FileCache implements CacheInterface
{
    /** @var string */
    private $directory;

    public function __construct(string $directory)
    {
        $directory = rtrim($directory, '/\\');

        if ($directory === '') {
            throw new ConfigurationException('FileCache 디렉터리가 비어 있습니다.');
        }

        if (! is_dir($directory) && ! @mkdir($directory, 0700, true) && ! is_dir($directory)) {
            throw new ConfigurationException('FileCache 디렉터리를 만들 수 없습니다: ' . $directory);
        }

        $this->directory = $directory;
    }

    public function get(string $key): ?array
    {
        $file = $this->path($key);

        if (! is_file($file)) {
            return null;
        }

        $data = json_decode((string) @file_get_contents($file), true);

        if (! is_array($data) || ! isset($data['expires'], $data['value']) || ! is_array($data['value'])) {
            return null;
        }

        if ((int) $data['expires'] < time()) {
            @unlink($file);

            return null;
        }

        return $data['value'];
    }

    public function set(string $key, array $value, int $ttlSeconds): void
    {
        $file = $this->path($key);
        $temporary = $file . '.' . bin2hex(random_bytes(6)) . '.tmp';
        $payload = json_encode(['expires' => time() + $ttlSeconds, 'value' => $value]);

        if ($payload === false || @file_put_contents($temporary, $payload, LOCK_EX) === false) {
            return;
        }

        @chmod($temporary, 0600);

        if (! @rename($temporary, $file)) {
            @unlink($temporary);
        }
    }

    public function delete(string $key): void
    {
        @unlink($this->path($key));
    }

    private function path(string $key): string
    {
        return $this->directory . '/hub-sso-' . hash('sha256', $key) . '.json';
    }
}
