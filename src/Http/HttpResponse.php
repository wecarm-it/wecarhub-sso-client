<?php

namespace Wecar\HubSso\Http;

use Wecar\HubSso\Exception\HttpRequestException;

final class HttpResponse
{
    /** @var int */
    private $status;

    /** @var string */
    private $body;

    public function __construct(int $status, string $body)
    {
        $this->status = $status;
        $this->body = $body;
    }

    public function getStatus(): int
    {
        return $this->status;
    }

    public function getBody(): string
    {
        return $this->body;
    }

    /**
     * 본문을 JSON 객체(연관 배열)로 해석한다.
     *
     * @return array<string,mixed>
     *
     * @throws HttpRequestException JSON 객체가 아닐 때
     */
    public function json(): array
    {
        $data = json_decode($this->body, true);

        if (! is_array($data)) {
            throw new HttpRequestException('허브 응답이 JSON 객체가 아닙니다 (HTTP ' . $this->status . ').');
        }

        return $data;
    }
}
