<?php

namespace Wecar\HubSso\Exception;

/**
 * 토큰 엔드포인트가 code 교환을 거부함 (invalid_client, invalid_grant 등) 또는 응답에 id_token 이 없음.
 * invalid_client = client_id/secret 불일치, invalid_grant = code 만료·재사용·redirect_uri 불일치·code_verifier 불일치.
 */
class TokenRequestException extends HubSsoException
{
    /** @var string|null */
    private $error;

    /** @var string|null */
    private $errorDescription;

    /** @var int */
    private $statusCode;

    public function __construct(string $message, int $statusCode = 0, ?string $error = null, ?string $errorDescription = null)
    {
        $this->statusCode = $statusCode;
        $this->error = $error;
        $this->errorDescription = $errorDescription;

        parent::__construct($message);
    }

    public function getError(): ?string
    {
        return $this->error;
    }

    public function getErrorDescription(): ?string
    {
        return $this->errorDescription;
    }

    public function getStatusCode(): int
    {
        return $this->statusCode;
    }
}
