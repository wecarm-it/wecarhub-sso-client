<?php

namespace Wecar\HubSso\Exception;

/**
 * 콜백의 state 가 없거나, 이 브라우저 세션이 시작한 요청이 아니거나, 이미 쓰였거나, 만료됨.
 * 흔한 원인: 로그인 버튼을 누른 뒤 오래 지남, 뒤로 가기·새로고침으로 콜백을 다시 엶, 세션 쿠키가 전달되지 않음(SameSite=Strict 등).
 */
class InvalidStateException extends HubSsoException
{
    public function userMessage(): string
    {
        return '로그인 요청이 만료되었거나 올바르지 않습니다. 처음부터 다시 시도해 주세요.';
    }
}
