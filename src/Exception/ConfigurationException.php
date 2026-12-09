<?php

namespace Wecar\HubSso\Exception;

/**
 * 설정값이 빠졌거나 잘못됨 (issuer, client_id, redirect_uri, http issuer 등).
 */
class ConfigurationException extends HubSsoException
{
    public function userMessage(): string
    {
        return '허브 로그인 설정이 올바르지 않습니다. 관리자에게 문의해 주세요.';
    }
}
