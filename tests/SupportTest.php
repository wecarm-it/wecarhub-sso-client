<?php

namespace Wecar\HubSso\Tests;

use PHPUnit\Framework\TestCase;
use Wecar\HubSso\Cache\ArrayCache;
use Wecar\HubSso\Cache\FileCache;
use Wecar\HubSso\Exception\ConfigurationException;
use Wecar\HubSso\Exception\InvalidIdTokenException;
use Wecar\HubSso\Jwt\Base64Url;
use Wecar\HubSso\Jwt\JwkConverter;
use Wecar\HubSso\State\NativeSessionStateStore;

/**
 * 캐시·세션 저장소·JWK 변환.
 */
final class SupportTest extends TestCase
{
    public function test_jwk_is_converted_to_the_same_public_key(): void
    {
        $resource = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $details = openssl_pkey_get_details($resource);

        $pem = JwkConverter::rsaToPem(['kty' => 'RSA', 'n' => Base64Url::encode($details['rsa']['n']), 'e' => Base64Url::encode($details['rsa']['e'])]);

        $this->assertSame(
            preg_replace('/\s+/', '', $details['key']),
            preg_replace('/\s+/', '', $pem)
        );
    }

    public function test_short_rsa_key_is_rejected(): void
    {
        $this->expectException(InvalidIdTokenException::class);
        JwkConverter::rsaToPem(['kty' => 'RSA', 'n' => Base64Url::encode(str_repeat("\xff", 128)), 'e' => 'AQAB']);
    }

    public function test_file_cache_round_trip_and_expiry(): void
    {
        $directory = sys_get_temp_dir() . '/hub-sso-test-' . bin2hex(random_bytes(4));
        $cache = new FileCache($directory);

        $this->assertNull($cache->get('k'));
        $cache->set('k', ['a' => 1], 60);
        $this->assertSame(['a' => 1], $cache->get('k'));
        $this->assertSame(0600, fileperms((string) current(glob($directory . '/*.json'))) & 0777);

        $cache->set('k', ['a' => 2], -1);
        $this->assertNull($cache->get('k'));

        $cache->set('k', ['a' => 3], 60);
        $cache->delete('k');
        $this->assertNull($cache->get('k'));

        array_map('unlink', glob($directory . '/*') ?: []);
        rmdir($directory);
    }

    public function test_array_cache_expiry(): void
    {
        $cache = new ArrayCache();
        $cache->set('k', ['v'], 60);
        $this->assertSame(['v'], $cache->get('k'));
        $cache->set('k', ['v'], -1);
        $this->assertNull($cache->get('k'));
    }

    public function test_native_session_store_requires_started_session(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            $this->markTestSkipped('세션이 이미 시작된 환경');
        }

        $this->expectException(ConfigurationException::class);
        (new NativeSessionStateStore())->get('x');
    }
}
