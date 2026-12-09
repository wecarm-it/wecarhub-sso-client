<?php

namespace Wecar\HubSso\Exception;

/**
 * 허브가 콜백으로 error 파라미터를 돌려줌 (예: access_denied, invalid_request).
 */
class HubErrorException extends HubSsoException
{
    /** @var string */
    private $error;

    /** @var string|null */
    private $errorDescription;

    public function __construct(string $error, ?string $errorDescription = null)
    {
        $this->error = $error;
        $this->errorDescription = $errorDescription;

        parent::__construct('허브가 오류를 돌려주었습니다: ' . $error . ($errorDescription !== null ? ' (' . $errorDescription . ')' : ''));
    }

    public function getError(): string
    {
        return $this->error;
    }

    public function getErrorDescription(): ?string
    {
        return $this->errorDescription;
    }

    public function userMessage(): string
    {
        if ($this->error === 'access_denied') {
            return '허브에서 로그인이 거부되었습니다.';
        }

        return '허브 로그인 중 오류가 발생했습니다. 다시 시도해 주세요.';
    }
}
