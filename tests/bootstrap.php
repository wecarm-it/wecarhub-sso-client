<?php

require dirname(__DIR__) . '/autoload.php';

spl_autoload_register(function ($class) {
    $prefix = 'Wecar\\HubSso\\Tests\\';

    if (strncmp($class, $prefix, strlen($prefix)) === 0) {
        $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';

        if (is_file($file)) {
            require $file;
        }
    }
});
