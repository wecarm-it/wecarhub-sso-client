<?php

namespace Wecar\HubSso\AccountVerify;

/**
 * 확인 엔드포인트가 허브에 돌려줄 HTTP 응답 (상태 코드, 헤더, JSON 본문).
 *
 * 순수 PHP 면 send() 로 내보내고 exit, 프레임워크면 getStatus()/getHeaders()/getBody() 로 응답을 만든다.
 */
final class VerifyResponse
{
    /** @var int */
    private $status;

    /** @var array<string,mixed> */
    private $data;

    /**
     * @param array<string,mixed> $data
     */
    public function __construct(int $status, array $data)
    {
        $this->status = $status;
        $this->data = $data;
    }

    public function getStatus(): int
    {
        return $this->status;
    }

    /**
     * @return array<string,mixed>
     */
    public function getData(): array
    {
        return $this->data;
    }

    public function getBody(): string
    {
        return (string) json_encode($this->data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * @return array<string,string>
     */
    public function getHeaders(): array
    {
        return [
            'Content-Type' => 'application/json; charset=utf-8',
            'Cache-Control' => 'no-store',
        ];
    }

    /**
     * 순수 PHP 용: 상태 코드·헤더·본문을 내보낸다. 호출한 쪽에서 exit.
     */
    public function send(): void
    {
        http_response_code($this->status);

        foreach ($this->getHeaders() as $name => $value) {
            header($name . ': ' . $value);
        }

        echo $this->getBody();
    }
}
