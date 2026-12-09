<?php

namespace Wecar\HubSso\Jwt;

final class Base64Url
{
    public static function encode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * @return string|null 올바른 base64url 이 아니면 null
     */
    public static function decode(string $data): ?string
    {
        if (preg_match('/^[A-Za-z0-9_-]*$/', $data) !== 1) {
            return null;
        }

        $decoded = base64_decode(strtr($data, '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }
}
