<?php

namespace Wecar\HubSso\AccountVerify;

use InvalidArgumentException;

/**
 * 계정 확인 결과 — 서비스의 확인 함수가 돌려준다.
 *
 *     return HubVerifyResult::success((string) $user->id, $user->name);   // 아이디·비밀번호가 맞고 허브 연결을 허용
 *     return HubVerifyResult::success((string) $user->id, $user->name, $user->login_id); // + 허브 화면에 보일 로그인 아이디 (선택, v2.1.0~)
 *     return HubVerifyResult::invalidCredentials();                         // 아이디가 없거나 비밀번호가 틀림 (둘을 구분하지 말 것)
 *     return HubVerifyResult::notAllowed();                                 // 비밀번호는 맞지만 허브 연결을 허용하지 않는 계정 (예: 직원 아님)
 *     return HubVerifyResult::inactive();                                   // 비밀번호는 맞지만 정지·탈퇴·승인 대기
 *     return HubVerifyResult::locked();                                     // 비밀번호는 맞지만 잠긴 계정
 *
 * inactive·locked·not_allowed 는 비밀번호가 맞았을 때만 쓴다. 비밀번호가 틀렸으면 항상 invalidCredentials()
 * (아이디가 있는지·상태가 어떤지를 비밀번호 없이 알아낼 수 없게).
 */
final class HubVerifyResult
{
    const INVALID_CREDENTIALS = 'invalid_credentials';

    const NOT_ALLOWED = 'not_allowed';

    const INACTIVE = 'inactive';

    const LOCKED = 'locked';

    const REASONS = [self::INVALID_CREDENTIALS, self::NOT_ALLOWED, self::INACTIVE, self::LOCKED];

    /** @var string|null */
    private $accountId;

    /** @var string|null */
    private $display;

    /** @var string|null */
    private $loginId;

    /** @var string|null */
    private $reason;

    private function __construct(?string $accountId, ?string $display, ?string $reason, ?string $loginId = null)
    {
        $this->accountId = $accountId;
        $this->display = $display;
        $this->reason = $reason;
        $this->loginId = $loginId;
    }

    /**
     * @param string      $accountId 이 서비스의 불변·유일한 계정 ID (보통 기본키). 1~191자, 제어문자 불가
     * @param string|null $display   허브 화면에 보여 줄 이름(선택, 최대 100자). 개인정보는 최소로
     * @param string|null $loginId   이 서비스의 로그인 아이디(선택, 최대 255자, v2.1.0~). 허브가 연결 목록에
     *                               "로그인 아이디 (표시 이름)" 으로 보여 준다. 생략하면 허브는 직원이 입력한 아이디를 쓴다.
     *                               표시용일 뿐 토큰의 account_id 는 항상 $accountId 다.
     *
     * @throws InvalidArgumentException 계정 ID 형식 오류
     */
    public static function success(string $accountId, ?string $display = null, ?string $loginId = null): self
    {
        $accountId = trim($accountId);

        if (! self::isValidAccountId($accountId)) {
            throw new InvalidArgumentException('계정 ID 는 1~191자 문자열이어야 하고 제어문자를 넣을 수 없습니다.');
        }

        if ($display !== null) {
            $display = trim(preg_replace('/[\x00-\x1F\x7F]/u', '', $display) ?? '');
            $display = $display === '' ? null : self::cut($display, 100);
        }

        if ($loginId !== null) {
            $loginId = trim(preg_replace('/[\x00-\x1F\x7F]/u', '', $loginId) ?? '');
            $loginId = $loginId === '' ? null : self::cut($loginId, 255);
        }

        return new self($accountId, $display, null, $loginId);
    }

    public static function invalidCredentials(): self
    {
        return new self(null, null, self::INVALID_CREDENTIALS);
    }

    public static function notAllowed(): self
    {
        return new self(null, null, self::NOT_ALLOWED);
    }

    public static function inactive(): self
    {
        return new self(null, null, self::INACTIVE);
    }

    public static function locked(): self
    {
        return new self(null, null, self::LOCKED);
    }

    /**
     * @param string $reason invalid_credentials | not_allowed | inactive | locked
     *
     * @throws InvalidArgumentException 정해지지 않은 사유
     */
    public static function failure(string $reason): self
    {
        if (! in_array($reason, self::REASONS, true)) {
            throw new InvalidArgumentException('실패 사유는 ' . implode(', ', self::REASONS) . ' 중 하나여야 합니다.');
        }

        return new self(null, null, $reason);
    }

    public function isSuccess(): bool
    {
        return $this->accountId !== null;
    }

    public function getAccountId(): ?string
    {
        return $this->accountId;
    }

    public function getDisplay(): ?string
    {
        return $this->display;
    }

    /**
     * 허브에 알려 줄 로그인 아이디 (success() 의 세 번째 인자). 없으면 null.
     */
    public function getLoginId(): ?string
    {
        return $this->loginId;
    }

    public function getReason(): ?string
    {
        return $this->reason;
    }

    /**
     * 허브에 돌려줄 응답 본문.
     *
     * @return array<string,mixed>
     */
    public function toArray(): array
    {
        if ($this->isSuccess()) {
            $body = ['ok' => true, 'account_id' => $this->accountId];

            if ($this->display !== null) {
                $body['display'] = $this->display;
            }

            if ($this->loginId !== null) {
                $body['login_id'] = $this->loginId;
            }

            return $body;
        }

        return ['ok' => false, 'reason' => $this->reason];
    }

    public static function isValidAccountId(string $accountId): bool
    {
        $length = function_exists('mb_strlen') ? mb_strlen($accountId, 'UTF-8') : strlen($accountId);

        return $accountId !== '' && $length <= 191 && preg_match('/[\x00-\x1F\x7F]/', $accountId) !== 1;
    }

    private static function cut(string $value, int $length): string
    {
        return function_exists('mb_substr') ? mb_substr($value, 0, $length, 'UTF-8') : substr($value, 0, $length);
    }
}
