#!/bin/sh
# PHP 7.3 에서 라이브러리가 실제로 읽히고 도는지 확인한다 (docker 의 php:7.3-cli 사용, 설치되는 것 없음).
#   sh packages/hub-sso-client/bin/check-php73.sh
# 모든 PHP 파일을 php -l 로 확인한 뒤 tests/smoke.php 를 실행한다. 문제가 있으면 0 이 아닌 코드로 끝난다.
set -e
cd "$(dirname "$0")/.."
docker run --rm -v "$PWD":/pkg:ro -w /pkg php:7.3-cli sh -c '
    php -v | head -1
    fail=0
    for f in autoload.php $(find src examples tests config -name "*.php"); do
        php -l "$f" > /dev/null 2> /tmp/lint-error || { echo "문법 오류: $f"; cat /tmp/lint-error; fail=1; }
    done
    [ "$fail" -eq 0 ] || exit 1
    echo "php -l 통과"
    php tests/smoke.php
'
