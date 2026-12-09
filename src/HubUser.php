<?php

namespace Wecar\HubSso;

use Wecar\HubSso\Exception\MissingAccountIdException;

/**
 * 허브 로그인 결과 (검증된 id_token 의 내용). account_id 가 있는 경우만 만들어진다(없으면 handleCallback 이 MissingAccountIdException).
 *
 * getAccountId() 로 자기 회원을 찾아 기존 방식대로 로그인시키면 된다.
 */
final class HubUser
{
    /** @var array<string,mixed> */
    private $claims;

    /** @var string */
    private $idToken;

    /** @var string|null */
    private $returnTo;

    /**
     * @param array<string,mixed> $claims 검증된 id_token 클레임
     */
    public function __construct(array $claims, string $idToken, ?string $returnTo)
    {
        $this->claims = $claims;
        $this->idToken = $idToken;
        $this->returnTo = $returnTo;
    }

    /**
     * 이 서비스의 계정 ID (연결된 값, 문자열). 예: 위카옥션이면 users.id 를 문자열로.
     *
     * @throws MissingAccountIdException account_id 클레임이 없을 때 (handleCallback 을 거쳤다면 일어나지 않는다)
     */
    public function getAccountId(): string
    {
        $accountId = $this->claims['account_id'] ?? null;

        if (! is_string($accountId) || trim($accountId) === '') {
            throw new MissingAccountIdException(isset($this->claims['sub']) ? (string) $this->claims['sub'] : null);
        }

        return $accountId;
    }

    /**
     * 허브 사용자 ID (sub). 로그·감사용. 서비스 회원을 찾는 데는 getAccountId() 를 쓴다.
     */
    public function getSubject(): string
    {
        return (string) $this->claims['sub'];
    }

    /**
     * 이름 (profile scope). 서비스 회원 정보를 덮어쓰는 데 쓰지 말고 표시·로그용으로만.
     */
    public function getName(): ?string
    {
        return isset($this->claims['name']) && is_string($this->claims['name']) ? $this->claims['name'] : null;
    }

    /**
     * 허브 이메일 (email scope). 서비스 계정을 이메일로 찾지 말 것 — 계정 연결은 account_id 로만.
     */
    public function getEmail(): ?string
    {
        return isset($this->claims['email']) && is_string($this->claims['email']) ? $this->claims['email'] : null;
    }

    public function isEmailVerified(): bool
    {
        return ($this->claims['email_verified'] ?? false) === true;
    }

    /**
     * id_token 원문. 로그아웃 때 허브에 id_token_hint 로 보내려면 세션에 보관한다.
     */
    public function getIdToken(): string
    {
        return $this->idToken;
    }

    /**
     * 로그인 후 돌아갈 서비스 내부 경로 (authorizationUrl() 에 넘긴 값, 검증된 상대 경로). 없으면 null.
     */
    public function getReturnTo(): ?string
    {
        return $this->returnTo;
    }

    /**
     * @return array<string,mixed>
     */
    public function getClaims(): array
    {
        return $this->claims;
    }

    /**
     * @return mixed|null
     */
    public function getClaim(string $name)
    {
        return $this->claims[$name] ?? null;
    }
}
