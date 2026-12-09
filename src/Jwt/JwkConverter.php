<?php

namespace Wecar\HubSso\Jwt;

use Wecar\HubSso\Exception\InvalidIdTokenException;

/**
 * RSA JWK(n, e) → PEM 공개키 (SubjectPublicKeyInfo DER 를 직접 조립). 외부 라이브러리 없이 openssl_verify 에 쓰기 위함.
 */
final class JwkConverter
{
    /** RSA 키 최소 길이 (비트) */
    const MIN_RSA_BITS = 2048;

    /**
     * @param array<string,mixed> $jwk
     *
     * @throws InvalidIdTokenException
     */
    public static function rsaToPem(array $jwk): string
    {
        if (($jwk['kty'] ?? null) !== 'RSA' || ! isset($jwk['n'], $jwk['e']) || ! is_string($jwk['n']) || ! is_string($jwk['e'])) {
            throw new InvalidIdTokenException('JWKS 의 키가 RSA 공개키 형식(kty=RSA, n, e)이 아닙니다.');
        }

        $modulus = Base64Url::decode($jwk['n']);
        $exponent = Base64Url::decode($jwk['e']);

        if ($modulus === null || $exponent === null || $modulus === '' || $exponent === '') {
            throw new InvalidIdTokenException('JWKS 의 RSA 키 n/e 값이 올바른 base64url 이 아닙니다.');
        }

        $modulus = ltrim($modulus, "\x00");
        if (strlen($modulus) * 8 < self::MIN_RSA_BITS) {
            throw new InvalidIdTokenException('JWKS 의 RSA 키가 너무 짧습니다 (' . (strlen($modulus) * 8) . '비트).');
        }

        $rsaPublicKey = self::sequence(self::integer($modulus) . self::integer($exponent));

        // AlgorithmIdentifier: rsaEncryption (1.2.840.113549.1.1.1) + NULL
        $algorithm = self::sequence("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" . "\x05\x00");
        $subjectPublicKeyInfo = self::sequence($algorithm . "\x03" . self::length(strlen($rsaPublicKey) + 1) . "\x00" . $rsaPublicKey);

        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($subjectPublicKeyInfo), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    private static function integer(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");

        if ($bytes === '' || ord($bytes[0]) > 0x7f) {
            $bytes = "\x00" . $bytes;
        }

        return "\x02" . self::length(strlen($bytes)) . $bytes;
    }

    private static function sequence(string $contents): string
    {
        return "\x30" . self::length(strlen($contents)) . $contents;
    }

    private static function length(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }

        $bytes = ltrim(pack('N', $length), "\x00");

        return chr(0x80 | strlen($bytes)) . $bytes;
    }
}
