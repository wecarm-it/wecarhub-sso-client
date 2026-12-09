<?php

namespace Wecar\HubSso\Exception;

/**
 * 허브(discovery·jwks)와 통신 실패: 접속 오류, 시간 초과, TLS 오류, 200 이 아닌 응답, JSON 아님, 형식 오류.
 */
class HttpRequestException extends HubSsoException
{
    public function userMessage(): string
    {
        return '허브에 연결하지 못했습니다. 잠시 후 다시 시도해 주세요.';
    }
}
