<?php

namespace Wecar\HubSso\Laravel;

use Wecar\HubSso\AccountVerify\HubVerifyResult;

/**
 * 서비스가 구현하는 계정 확인 — "아이디·비밀번호가 맞으면 계정 ID 를 돌려준다".
 *
 * config/hub-sso.php 의 account_verifier 에 클래스 이름을 넣는다. 반드시 서비스의 기존 로그인 검증(비밀번호 해시 비교,
 * 계정 상태, 권한)을 그대로 쓰고, 로그인 세션은 만들지 않는다(Auth::validate 처럼 확인만).
 * 비밀번호를 로그·예외 메시지에 넣지 말 것.
 */
interface HubAccountVerifier
{
    /**
     * @param string                                                  $loginId  직원이 허브 화면에 입력한 이 서비스의 아이디
     * @param string                                                  $password 직원이 입력한 비밀번호 (확인에만 쓰고 저장·로그 금지)
     * @param array{sub: string, email: string|null, client_id: string|null} $hub 허브 사용자 정보 (로그·감사용)
     *
     * 성공이면 HubVerifyResult::success(계정 ID, 표시 이름, 로그인 아이디) — 표시 이름·로그인 아이디는 허브 화면 표시용(선택).
     */
    public function verify(string $loginId, string $password, array $hub): HubVerifyResult;
}
