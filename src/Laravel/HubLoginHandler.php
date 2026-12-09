<?php

namespace Wecar\HubSso\Laravel;

use Illuminate\Http\Request;
use Wecar\HubSso\HubUser;

/**
 * 서비스가 구현하는 단 하나의 접점: "허브가 확인해 준 account_id 의 회원을 기존 방식대로 로그인시키기".
 *
 * 구현에서 할 일:
 *  1. $hubUser->getAccountId() 로 회원 조회 (없으면 실패)
 *  2. 기존 로그인과 같은 조건 검사 (상태·권한 등. 허브 로그인을 허용할 회원인지)
 *  3. 기존 로그인과 같은 방식으로 로그인 (Auth::login 등) + session()->regenerate() + 기존 로그인 후처리
 *  4. HubLoginResult::success(이동할 주소 또는 null) / HubLoginResult::failure('화면에 보일 문구')
 *
 * config/hub-sso.php 의 login_handler 에 클래스 이름을 넣거나, 컨테이너에 이 인터페이스를 바인딩한다.
 */
interface HubLoginHandler
{
    public function login(HubUser $hubUser, Request $request): HubLoginResult;
}
