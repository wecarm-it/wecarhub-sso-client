<?php

namespace Wecar\HubSso\Exception;

use RuntimeException;

/**
 * 이 라이브러리가 던지는 모든 예외의 부모.
 *
 * getMessage() 는 개발자용(로그용) 상세 내용이고, userMessage() 는 화면에 보여도 되는 짧은 문구다.
 */
class HubSsoException extends RuntimeException
{
    public function userMessage(): string
    {
        return '허브 로그인에 실패했습니다. 잠시 후 다시 시도해 주세요.';
    }
}
