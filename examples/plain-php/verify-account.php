<?php

/*
 * 계정 연결 확인 엔드포인트 — 허브 관리자에게 "계정 확인 주소"로 알리는 곳 (예: https://서비스/sso/hub/verify-account.php).
 *
 * 허브 화면에서 직원이 이 서비스의 아이디·비밀번호를 입력하면 허브 서버가 여기로 POST 한다(브라우저가 아니라 서버 간).
 * 이 파일이 하는 일: 서명 확인(라이브러리) → 기존 로그인과 같은 방식으로 아이디·비밀번호·상태·권한 확인 → 계정 ID 응답.
 * 로그인 세션은 만들지 않는다(확인만). 비밀번호는 로그·응답에 남기지 않는다.
 * 세션(session_start)이 필요 없으므로 bootstrap.php 대신 autoload 만 불러온다.
 */

require __DIR__ . '/../../autoload.php';   // ★ 라이브러리 위치

use Wecar\HubSso\AccountVerify\AccountVerifyEndpoint;
use Wecar\HubSso\AccountVerify\HubVerifyResult;
use Wecar\HubSso\Cache\FileCache;

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    exit;
}

$endpoint = new AccountVerifyEndpoint(
    (string) getenv('HUB_SSO_LINK_VERIFY_SECRET'),                 // ★ 허브에서 받은 "연결 확인 키" (client_secret 과 다름)
    ['clientId' => (string) getenv('HUB_SSO_CLIENT_ID')],
    new FileCache(__DIR__ . '/../storage/hub-sso-nonce')             // ★ 재전송 방지 nonce 저장 — 웹 서버만 쓰는 전용 디렉터리
);

$response = $endpoint->handle(
    (string) file_get_contents('php://input'),
    AccountVerifyEndpoint::headersFromServer($_SERVER),
    function (string $loginId, string $password, array $hub): HubVerifyResult {
        // ★ 기존 로그인과 "같은 검증" — 회원 조회, 비밀번호 해시 비교, 상태·권한 검사. 새 규칙을 만들지 말 것.
        $pdo = new PDO(getenv('DB_DSN'), getenv('DB_USER'), getenv('DB_PASSWORD'));
        $statement = $pdo->prepare('SELECT id, login_id, name, password_hash, status, level FROM members WHERE login_id = ?');
        $statement->execute([$loginId]);
        $member = $statement->fetch(PDO::FETCH_ASSOC);

        // 아이디가 없든 비밀번호가 틀리든 같은 답 (아이디 존재 여부를 흘리지 않음)
        if (! $member || ! password_verify($password, $member['password_hash'])) {
            return HubVerifyResult::invalidCredentials();
        }

        // 아래는 비밀번호가 맞았을 때만
        if ($member['status'] === 'locked') {
            return HubVerifyResult::locked();
        }

        if ($member['status'] !== 'active') {
            return HubVerifyResult::inactive();
        }

        if ($member['level'] !== 'staff') {          // ★ 허브 로그인을 허용할 계정만 (예: 직원)
            return HubVerifyResult::notAllowed();
        }

        error_log('[hub-sso] 허브 계정 연결 확인 성공: member_id=' . $member['id'] . ' hub_sub=' . $hub['sub']);

        // 불변·유일한 계정 ID (기본키). 이 값이 다음부터 허브 로그인의 account_id 로 온다
        // 두 번째·세 번째 인자(표시 이름, 로그인 아이디)는 허브 화면 표시용 (선택). 로그인 아이디를 주면 허브가 "아이디 (이름)" 으로 보여 준다
        return HubVerifyResult::success((string) $member['id'], $member['name'], $member['login_id']);
    }
);

$response->send();
exit;
