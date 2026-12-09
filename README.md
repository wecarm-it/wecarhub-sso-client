# wecar/hub-sso-client

위카 허브 SSO(OIDC) 연동 서비스용 PHP 클라이언트. 순수 PHP(7.3 이상, 확장 `curl`·`openssl`·`json`)로 동작하고, Laravel 어댑터(`Wecar\HubSso\Laravel\*`)를 함께 담고 있다. 다른 composer 패키지에 의존하지 않는다.

연동 방법 전체는 허브 저장소의 `docs/sso-integration.md` 를 본다.

## 설치

composer 를 쓰는 서비스:

```json
{
    "repositories": [
        { "type": "vcs", "url": "https://github.com/wecarm-it/wecarhub-sso-client.git", "no-api": true }
    ],
    "require": {
        "wecar/hub-sso-client": "^2.0"
    }
}
```

비공개 저장소라 서버에 이 저장소를 읽을 수 있는 git https 인증이 필요하다(조직 정책상 deploy key 는 쓸 수 없다 — 허브 문서 3.1 참고).

composer 를 쓰지 않는 서비스: 태그를 내려받아 둔 뒤 `require '/경로/wecarhub-sso-client/autoload.php';`

## 버전

버전은 git 태그(`v2.0.2` 형식)로 관리한다. `composer.json` 에 version 을 적지 않는다.

## 계정 확인 응답

`HubVerifyResult::success($accountId, $display = null, $loginId = null)` — `$accountId` 는 토큰의 `account_id` 가 되는 내부 키(보통 기본키), `$display`(≤100자)·`$loginId`(≤255자, v2.1.0~)는 허브 연결 목록에 "로그인 아이디 (표시 이름)" 으로 보일 값이다(선택). `$loginId` 를 생략하면 허브는 직원이 입력한 아이디를 보여 준다.

## 확인

- `php tests/smoke.php` — 서비스 서버의 PHP·확장에서 도는지 확인 (의존성 없음)
- `sh bin/check-php73.sh` — docker 의 `php:7.3-cli` 로 전체 파일 문법 검사 + smoke
- PHPUnit: `phpunit.xml.dist` 머리말 참고

PHP 7.3 문법만 쓴다(타입 지정 속성, 화살표 함수, `??=`, 배열 안 spread, 숫자 구분자 금지).
