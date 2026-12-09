<?php

namespace Wecar\HubSso\Laravel;

/**
 * HubLoginHandler 의 결과.
 */
final class HubLoginResult
{
    /** @var bool */
    private $successful;

    /** @var string|null */
    private $redirectTo;

    /** @var string|null */
    private $message;

    private function __construct(bool $successful, ?string $redirectTo, ?string $message)
    {
        $this->successful = $successful;
        $this->redirectTo = $redirectTo;
        $this->message = $message;
    }

    /**
     * 로그인 성공. $redirectTo 가 null 이면 return_to → config default_return_to 순서로 보낸다.
     */
    public static function success(?string $redirectTo = null): self
    {
        return new self(true, $redirectTo, null);
    }

    /**
     * 로그인 거부. $message 는 로그인 화면에 보일 문구.
     */
    public static function failure(string $message): self
    {
        return new self(false, null, $message);
    }

    public function isSuccessful(): bool
    {
        return $this->successful;
    }

    public function getRedirectTo(): ?string
    {
        return $this->redirectTo;
    }

    public function getMessage(): ?string
    {
        return $this->message;
    }
}
