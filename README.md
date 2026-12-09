# wecar/hub-sso-client

위카 허브 SSO(OIDC) 연동 서비스용 PHP 클라이언트. 서비스의 기존 로그인은 그대로 두고 「위카 허브로 로그인」을 하나 더 붙일 때 쓴다.

- 순수 PHP 7.3 이상, 확장 `curl`·`openssl`·`json`. 다른 composer 패키지에 의존하지 않는다.
- Laravel 어댑터(`Wecar\HubSso\Laravel\*`, Laravel 10~13)를 함께 담고 있다.
- 파이썬 서비스는 [wecarhub-sso-client-python](https://github.com/wecarm-it/wecarhub-sso-client-python) 을 쓴다.

하는 일: authorization code + PKCE 로그인, id_token(RS256) 검증, `account_id` 추출, 허브의 계정 확인 요청(HMAC 서명) 검증.

## 설치

composer 를 쓰는 서비스:

```json
{
    "repositories": [
        { "type": "vcs", "url": "https://github.com/wecarm-it/wecarhub-sso-client.git" }
    ],
    "require": {
        "wecar/hub-sso-client": "^2.0"
    }
}
```

공개 저장소라 인증 없이 받는다. Packagist 에는 올리지 않았으므로 `repositories` 항목이 필요하다.

composer 를 쓰지 않는 서비스: 태그를 내려받아 둔 뒤 `require '/경로/wecarhub-sso-client/autoload.php';`

```sh
git clone --depth 1 --branch v2.1.0 https://github.com/wecarm-it/wecarhub-sso-client.git
```

## 붙이는 순서

1. 허브 관리자에게 서비스 등록을 요청하고 값을 받는다: `client_id`, `client_secret`, "연결 확인 키".
   알려 줄 것: 콜백 주소(`https://서비스/sso/hub/callback`), 계정 확인 주소(`https://서비스/sso/hub/verify-account`), 바로가기 주소(`https://서비스/sso/hub`), 로그아웃 후 이동 주소.
2. 서버의 `.env` 에 아래 값을 넣는다. 저장소에 커밋하지 않는다.
3. 서비스에 **두 가지**를 만든다: 허브가 확인해 준 회원을 로그인시키는 것, 아이디·비밀번호가 맞는지 확인해 주는 것.
4. 로그인 화면에 버튼을 넣는다: `<a href="/sso/hub">위카 허브로 로그인</a>`

| 이름 | 필수 | 설명 |
|---|---|---|
| `HUB_SSO_ISSUER` | 필수 | 허브 issuer. 운영 `https://hub.wecarmobility.co.kr/sso` (끝의 `/` 없이) |
| `HUB_SSO_CLIENT_ID` | 필수 | 허브에서 받은 client_id |
| `HUB_SSO_CLIENT_SECRET` | 필수 | 허브에서 받은 client_secret |
| `HUB_SSO_REDIRECT_URI` | 필수 | 허브에 등록한 콜백 주소와 글자 하나까지 같은 값. 요청 호스트로 만들지 않는다 |
| `HUB_SSO_LINK_VERIFY_SECRET` | 계정 확인에 필수 | 허브에서 받은 "연결 확인 키" (client_secret 과 다른 값) |
| `HUB_SSO_POST_LOGOUT_REDIRECT_URI` | 선택 | 허브까지 로그아웃할 때 돌아올 주소 |

### Laravel

composer 로 설치하면 서비스 프로바이더가 자동 등록된다. 설정 파일은 `php artisan vendor:publish --tag=hub-sso-config` 로 `config/hub-sso.php` 에 복사한다.

```php
// routes/web.php
Route::middleware('guest')->group(function () {
    \Wecar\HubSso\Laravel\HubSsoRoutes::register();            // GET /sso/hub, GET /sso/hub/callback
});
\Wecar\HubSso\Laravel\HubSsoRoutes::registerAccountVerify();   // POST /sso/hub/verify-account (guest 그룹 밖에)
```

```php
// config/hub-sso.php
'login_handler' => App\Sso\HubLogin::class,            // Wecar\HubSso\Laravel\HubLoginHandler 구현
'account_verifier' => App\Sso\HubAccountCheck::class,  // Wecar\HubSso\Laravel\HubAccountVerifier 구현
'failure_redirect' => '/login',
```

- `HubLoginHandler::login($hubUser, $request)`: `$hubUser->getAccountId()` 로 회원을 찾아 기존 로그인과 같은 조건·같은 방식으로 로그인시키고 `HubLoginResult::success()` 또는 `HubLoginResult::failure('화면에 보일 문구')` 를 돌려준다. 회원은 반드시 `account_id` 로 찾는다(이메일·이름으로 찾지 않는다).
- `HubAccountVerifier::verify($loginId, $password, $hub)`: 기존 로그인 검증을 그대로 써서 확인만 한다. 로그인 세션을 만들지 않고, 비밀번호를 로그에 남기지 않는다.
- 실패 안내 문구는 세션 flash `hub_sso_error` 에 담긴다. 로그인 화면에서 보여 준다.

### 순수 PHP · 그 밖의 프레임워크

`examples/plain-php/` 에 진입(`login.php`)·콜백(`callback.php`)·로그아웃(`logout.php`)·계정 확인(`verify-account.php`) 예제가 있다. ★ 표시한 곳만 서비스에 맞게 바꾼다.

```php
$client = new Wecar\HubSso\HubSsoClient([
    'issuer' => getenv('HUB_SSO_ISSUER'),
    'clientId' => getenv('HUB_SSO_CLIENT_ID'),
    'clientSecret' => getenv('HUB_SSO_CLIENT_SECRET'),
    'redirectUri' => getenv('HUB_SSO_REDIRECT_URI'),
]);

$client->redirectToHub($returnTo);            // 로그인 시작
$hubUser = $client->handleCallback($_GET);    // 콜백: 실패하면 HubSsoException (userMessage() 가 화면용 문구)
```

## 계정 확인 응답

`HubVerifyResult::success($accountId, $display = null, $loginId = null)` — `$accountId` 는 토큰의 `account_id` 가 되는 내부 키(보통 기본키), `$display`(≤100자)·`$loginId`(≤255자, v2.1.0~)는 허브 연결 목록에 "로그인 아이디 (표시 이름)" 으로 보일 값이다(선택). `$loginId` 를 생략하면 허브는 사용자가 입력한 아이디를 보여 준다.

| 상황 | 돌려줄 값 |
|---|---|
| 아이디·비밀번호가 맞음 | `HubVerifyResult::success(...)` |
| 아이디가 없거나 비밀번호가 틀림 (둘을 구분하지 않는다) | `HubVerifyResult::invalidCredentials()` |
| 비밀번호는 맞지만 정지·탈퇴 | `HubVerifyResult::inactive()` |
| 비밀번호는 맞지만 잠김 | `HubVerifyResult::locked()` |
| 비밀번호는 맞지만 허브 연결 불가 | `HubVerifyResult::notAllowed()` |

요청 검사(서명, 시각 ±300초, 같은 요청 재전송)는 라이브러리가 한다.

## 주의할 것

- **세션 쿠키는 `SameSite=Lax`** 여야 허브에서 돌아오는 요청에 실린다. `Strict` 로 두면 안 된다.
- **계정 확인 주소는 CSRF 검사에서 뺀다.** 서버 간 호출이고 HMAC 서명으로 인증한다. Laravel 은 `registerAccountVerify()` 가 처리한다.
- **`curl_exec` 를 막아 둔 서버**(php.ini `disable_functions`)에서는 기본 통신 구현(`CurlHttpClient`)이 동작하지 않는다. `Wecar\HubSso\Http\HttpClientInterface` 를 구현해 넘긴다. Laravel 은 컨테이너에 바인딩하면 된다.

  ```php
  $this->app->bind(\Wecar\HubSso\Http\HttpClientInterface::class, \App\Sso\HubHttpClient::class);
  ```

  구현은 리다이렉트를 따라가지 않고 https 인증서를 반드시 검증해야 한다.
- 비밀값(`client_secret`, 연결 확인 키)은 `.env` 에만 둔다.

## 버전

버전은 git 태그(`v2.1.0` 형식)로 관리한다. `composer.json` 에 version 을 적지 않는다.

## 확인

- `php tests/smoke.php` — 서비스 서버의 PHP·확장에서 도는지 확인 (의존성 없음)
- `sh bin/check-php73.sh` — docker 의 `php:7.3-cli` 로 전체 파일 문법 검사 + smoke
- PHPUnit: `phpunit.xml.dist` 머리말 참고

PHP 7.3 문법만 쓴다(타입 지정 속성, 화살표 함수, `??=`, 배열 안 spread, 숫자 구분자 금지).

## 라이선스

위카모빌리티 서비스 연동용으로 공개한 코드다. 별도 허락 없이 다른 용도로 쓰거나 재배포할 수 없다(proprietary).
