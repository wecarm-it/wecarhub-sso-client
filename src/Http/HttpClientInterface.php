<?php

namespace Wecar\HubSso\Http;

use Wecar\HubSso\Exception\HttpRequestException;

/**
 * 허브와의 서버 간 HTTP 통신 (discovery, jwks, token).
 *
 * 기본 구현은 CurlHttpClient. 테스트에서는 가짜 구현을 주입한다.
 * 구현은 리다이렉트를 따라가지 않아야 하고, https 면 인증서를 반드시 검증해야 한다.
 */
interface HttpClientInterface
{
    /**
     * @param string               $method  GET | POST
     * @param array<string,string> $headers 헤더 이름 => 값
     *
     * @throws HttpRequestException 접속 자체가 실패했을 때 (HTTP 상태 코드가 오류인 것은 예외가 아니다)
     */
    public function request(string $method, string $url, array $headers = [], ?string $body = null): HttpResponse;
}
