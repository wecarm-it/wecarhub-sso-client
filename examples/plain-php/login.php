<?php

/*
 * 허브 로그인 진입 — 로그인 화면의 "허브로 로그인" 버튼과 허브 바로가기(launch_url)가 가리키는 주소.
 *   <a href="/sso/hub/login.php">위카 허브로 로그인</a>
 *   <a href="/sso/hub/login.php?return_to=/admin/orders">  (돌아갈 곳 지정, 같은 사이트 경로만 허용)
 */

require __DIR__ . '/bootstrap.php';

use Wecar\HubSso\Exception\HubSsoException;

// 이미 서비스에 로그인되어 있으면 허브에 갈 필요 없음 (★ 서비스의 로그인 확인 방식으로)
if (! empty($_SESSION['member_id'])) {
    header('Location: /');
    exit;
}

try {
    hub_sso_client()->redirectToHub(isset($_GET['return_to']) ? (string) $_GET['return_to'] : null);
} catch (HubSsoException $exception) {
    error_log('[hub-sso] ' . get_class($exception) . ': ' . $exception->getMessage());
    $_SESSION['login_error'] = $exception->userMessage();
    header('Location: /login.php');
}

exit;
