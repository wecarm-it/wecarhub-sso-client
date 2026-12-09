<?php

/*
 * 로그아웃 — 두 가지 중 선택.
 *   /logout.php            서비스만 로그아웃 (허브는 로그인 유지 → 바로가기로 다시 들어오면 즉시 재로그인)
 *   /logout.php?hub=1      허브까지 로그아웃 (허브에 등록한 "로그아웃 후 이동 주소"로 돌아옴)
 * 실제로는 기존 로그아웃 파일에 아래 흐름을 넣는다.
 */

require __DIR__ . '/bootstrap.php';

use Wecar\HubSso\Exception\HubSsoException;

$idToken = $_SESSION['hub_id_token'] ?? null;

// 1. 서비스 세션 끝내기 (★ 기존 로그아웃 처리)
$_SESSION = [];
if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
}
session_destroy();

// 2. 허브까지 로그아웃 (허브 로그인으로 들어온 경우에만 의미 있음)
if (! empty($_GET['hub']) && is_string($idToken)) {
    try {
        header('Location: ' . hub_sso_client()->logoutUrl($idToken));
        exit;
    } catch (HubSsoException $exception) {
        error_log('[hub-sso] ' . $exception->getMessage());
    }
}

header('Location: /login.php');
exit;
