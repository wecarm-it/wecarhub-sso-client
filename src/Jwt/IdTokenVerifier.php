<?php

namespace Wecar\HubSso\Jwt;

use Wecar\HubSso\Exception\HubSsoException;
use Wecar\HubSso\Exception\InvalidIdTokenException;

/**
 * id_token(JWS, RS256) 검증.
 *
 * - alg 는 RS256 만 허용한다 (none, HS256 등은 무조건 거부 — 공개키를 HMAC 비밀로 쓰는 혼동 공격 차단).
 * - 서명 키는 JWKS 에서 header 의 kid 로 고른다. 모르는 kid 면 JWKS 를 한 번만 다시 받아 본다(키 교체 대응).
 * - 클레임: iss(정확히 일치), aud(문자열 또는 배열에 client_id 포함, azp 가 있으면 client_id), exp, iat, nbf, nonce, sub.
 */
final class IdTokenVerifier
{
    /** @var string */
    private $issuer;

    /** @var string */
    private $clientId;

    /** @var int */
    private $leeway;

    public function __construct(string $issuer, string $clientId, int $leewaySeconds)
    {
        $this->issuer = $issuer;
        $this->clientId = $clientId;
        $this->leeway = max(0, $leewaySeconds);
    }

    /**
     * @param callable $jwksLoader function (bool $forceRefresh): array — JWKS 문서({"keys": [...]})를 돌려준다
     *
     * @return array<string,mixed> 검증된 클레임
     *
     * @throws InvalidIdTokenException
     * @throws HubSsoException JWKS 를 받지 못했을 때
     */
    public function verify(string $jwt, callable $jwksLoader, ?string $expectedNonce, int $now): array
    {
        $parts = explode('.', $jwt);

        if (count($parts) !== 3) {
            throw new InvalidIdTokenException('id_token 형식이 JWS(header.payload.signature)가 아닙니다.');
        }

        list($encodedHeader, $encodedPayload, $encodedSignature) = $parts;

        $header = $this->decodeJson($encodedHeader, 'header');
        $claims = $this->decodeJson($encodedPayload, 'payload');
        $signature = Base64Url::decode($encodedSignature);

        if (($header['alg'] ?? null) !== 'RS256') {
            throw new InvalidIdTokenException('id_token 의 alg 가 RS256 이 아닙니다: ' . json_encode($header['alg'] ?? null));
        }

        if ($signature === null || $signature === '') {
            throw new InvalidIdTokenException('id_token 서명이 비어 있거나 형식이 잘못되었습니다.');
        }

        $kid = isset($header['kid']) && is_string($header['kid']) ? $header['kid'] : null;
        $jwk = $this->findKey($jwksLoader(false), $kid);

        if ($jwk === null) {
            $jwk = $this->findKey($jwksLoader(true), $kid);
        }

        if ($jwk === null) {
            throw new InvalidIdTokenException('id_token 의 서명 키(kid=' . json_encode($kid) . ')를 허브 JWKS 에서 찾을 수 없습니다.');
        }

        $publicKey = openssl_pkey_get_public(JwkConverter::rsaToPem($jwk));

        if ($publicKey === false) {
            throw new InvalidIdTokenException('JWKS 의 RSA 키를 읽을 수 없습니다.');
        }

        $verified = openssl_verify($encodedHeader . '.' . $encodedPayload, $signature, $publicKey, OPENSSL_ALGO_SHA256);

        if ($verified !== 1) {
            throw new InvalidIdTokenException('id_token 서명이 올바르지 않습니다.');
        }

        $this->verifyClaims($claims, $expectedNonce, $now);

        return $claims;
    }

    /**
     * @param array<string,mixed> $claims
     */
    private function verifyClaims(array $claims, ?string $expectedNonce, int $now): void
    {
        if (($claims['iss'] ?? null) !== $this->issuer) {
            throw new InvalidIdTokenException('id_token 의 iss 가 설정한 issuer 와 다릅니다: ' . json_encode($claims['iss'] ?? null));
        }

        $audience = $claims['aud'] ?? null;
        $audiences = is_array($audience) ? $audience : [$audience];

        if (! in_array($this->clientId, $audiences, true)) {
            throw new InvalidIdTokenException('id_token 의 aud 에 이 서비스의 client_id 가 없습니다.');
        }

        if (isset($claims['azp']) && $claims['azp'] !== $this->clientId) {
            throw new InvalidIdTokenException('id_token 의 azp 가 이 서비스의 client_id 가 아닙니다.');
        }

        $expiresAt = $this->timeClaim($claims, 'exp', true);
        if ($now > $expiresAt + $this->leeway) {
            throw new InvalidIdTokenException('id_token 이 만료되었습니다 (exp=' . $expiresAt . ', now=' . $now . '). 서버 시계를 확인하세요.');
        }

        $issuedAt = $this->timeClaim($claims, 'iat', true);
        if ($issuedAt > $now + $this->leeway) {
            throw new InvalidIdTokenException('id_token 의 iat 가 미래입니다 (iat=' . $issuedAt . ', now=' . $now . '). 서버 시계를 확인하세요.');
        }

        $notBefore = $this->timeClaim($claims, 'nbf', false);
        if ($notBefore !== null && $notBefore > $now + $this->leeway) {
            throw new InvalidIdTokenException('id_token 이 아직 유효하지 않습니다 (nbf=' . $notBefore . ', now=' . $now . '). 서버 시계를 확인하세요.');
        }

        if (! isset($claims['sub']) || ! is_string($claims['sub']) || $claims['sub'] === '') {
            throw new InvalidIdTokenException('id_token 에 sub 가 없습니다.');
        }

        if ($expectedNonce !== null) {
            if (! isset($claims['nonce']) || ! is_string($claims['nonce']) || ! hash_equals($expectedNonce, $claims['nonce'])) {
                throw new InvalidIdTokenException('id_token 의 nonce 가 로그인 요청과 다릅니다.');
            }
        }
    }

    /**
     * 시각 클레임(초). 정수 또는 소수(마이크로초 포함)를 받아 정수 초로 돌려준다.
     *
     * @param array<string,mixed> $claims
     */
    private function timeClaim(array $claims, string $name, bool $required): ?int
    {
        if (! array_key_exists($name, $claims)) {
            if ($required) {
                throw new InvalidIdTokenException('id_token 에 ' . $name . ' 가 없습니다.');
            }

            return null;
        }

        if (! is_int($claims[$name]) && ! is_float($claims[$name])) {
            throw new InvalidIdTokenException('id_token 의 ' . $name . ' 가 숫자가 아닙니다.');
        }

        return (int) floor($claims[$name]);
    }

    /**
     * @param array<string,mixed> $jwks
     *
     * @return array<string,mixed>|null
     */
    private function findKey(array $jwks, ?string $kid): ?array
    {
        $candidates = [];

        foreach (isset($jwks['keys']) && is_array($jwks['keys']) ? $jwks['keys'] : [] as $key) {
            if (! is_array($key) || ($key['kty'] ?? null) !== 'RSA') {
                continue;
            }

            if (isset($key['use']) && $key['use'] !== 'sig') {
                continue;
            }

            if (isset($key['alg']) && $key['alg'] !== 'RS256') {
                continue;
            }

            $candidates[] = $key;
        }

        if ($kid === null) {
            // kid 가 없는 토큰은 서명 키가 하나뿐일 때만 받아 준다.
            return count($candidates) === 1 ? $candidates[0] : null;
        }

        foreach ($candidates as $key) {
            if (isset($key['kid']) && is_string($key['kid']) && hash_equals($key['kid'], $kid)) {
                return $key;
            }
        }

        return null;
    }

    /**
     * @return array<string,mixed>
     */
    private function decodeJson(string $segment, string $name): array
    {
        $json = Base64Url::decode($segment);
        $data = $json === null ? null : json_decode($json, true);

        if (! is_array($data)) {
            throw new InvalidIdTokenException('id_token ' . $name . ' 를 해석할 수 없습니다.');
        }

        return $data;
    }
}
