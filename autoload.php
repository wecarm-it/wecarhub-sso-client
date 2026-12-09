<?php

/*
 * composer 를 쓰지 않는 서비스용 자동 로더.
 *
 *     require '/경로/hub-sso-client/autoload.php';
 *
 * Wecar\HubSso\* 클래스를 src/ 에서 찾는다. composer 로 설치했다면 이 파일은 필요 없다.
 */

spl_autoload_register(function ($class) {
    $prefix = 'Wecar\\HubSso\\';

    if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
        return;
    }

    $file = __DIR__ . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';

    if (is_file($file)) {
        require $file;
    }
});
