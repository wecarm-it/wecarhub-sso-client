<?php

/*
 * 허브 콜백 — 허브에 등록한 redirect URI.
 * 허브가 확인해 준 account_id 로 회원을 찾아 "기존 로그인과 똑같이" 세션을 만든다.
 */

require __DIR__ . '/bootstrap.php';

use Wecar\HubSso\Exception\HubSsoException;

function fail_login(string $message): void
{
    $_SESSION['login_error'] = $message;
    header('Location: /login.php');   // ★ 기존 로그인 화면 (login_error 를 보여 주게)
    exit;
}

try {
    $hubUser = hub_sso_client()->handleCallback($_GET);
} catch (HubSsoException $exception) {
    error_log('[hub-sso] ' . get_class($exception) . ': ' . $exception->getMessage());
    fail_login($exception->userMessage());
}

// ★ 1. 회원 조회 — account_id 는 연결된 "이 서비스의 회원 기본키"(문자열)
$pdo = new PDO(getenv('DB_DSN'), getenv('DB_USER'), getenv('DB_PASSWORD'));
$statement = $pdo->prepare('SELECT id, name, status, level FROM members WHERE id = ?');
$statement->execute([$hubUser->getAccountId()]);
$member = $statement->fetch(PDO::FETCH_ASSOC);

if (! $member) {
    error_log('[hub-sso] 매핑된 회원이 없습니다: account_id=' . $hubUser->getAccountId() . ' sub=' . $hubUser->getSubject());
    fail_login('연결된 계정을 찾을 수 없습니다. 허브 관리자에게 문의해 주세요.');
}

// ★ 2. 기존 로그인과 같은 조건 검사 (정지·탈퇴·승인 대기, 허브 로그인을 허용할 권한 등)
if ($member['status'] !== 'active') {
    fail_login('사용할 수 없는 계정입니다.');
}

// 3. 세션 고정 방지 — 로그인 직전에 세션 ID 재발급 (필수)
session_regenerate_id(true);

// ★ 4. 기존 로그인과 같은 세션 값 + 기존 로그인 후처리(마지막 로그인 시각, 로그 등)
$_SESSION['member_id'] = (int) $member['id'];
$_SESSION['member_name'] = $member['name'];
$_SESSION['member_level'] = $member['level'];

// 5. 허브 로그아웃용 id_token 보관 (허브까지 로그아웃할 때 id_token_hint 로 보냄)
$_SESSION['hub_id_token'] = $hubUser->getIdToken();

header('Location: ' . ($hubUser->getReturnTo() ?? '/'));
exit;
