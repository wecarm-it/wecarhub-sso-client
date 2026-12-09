<?php

namespace Wecar\HubSso\Exception;

/**
 * id_token 에 account_id 가 없음 = 허브에 이 사용자의 이 서비스 계정 연결이 아직 없음.
 *
 * 허브는 연결이 없는 사용자에게 code 를 주지 않으므로(허브 화면에서 연결하거나 안내 화면에서 멈춘다) 정상 흐름에서는 생기지 않는다.
 * 허브 설정이 어긋났거나 연결이 해제된 직후 등에 대비한 방어용이다.
 */
class MissingAccountIdException extends HubSsoException
{
    /** @var string|null */
    private $subject;

    public function __construct(?string $subject)
    {
        $this->subject = $subject;

        parent::__construct('id_token 에 account_id 클레임이 없습니다 (허브 사용자 sub=' . ($subject ?? '?') . ').');
    }

    /**
     * 허브 사용자 ID (로그·관리자 문의용).
     */
    public function getSubject(): ?string
    {
        return $this->subject;
    }

    public function userMessage(): string
    {
        return '이 서비스에 연결된 계정이 없습니다. 위카 허브의 서비스 바로가기에서 계정을 연결하거나 허브 관리자에게 문의해 주세요.';
    }
}
