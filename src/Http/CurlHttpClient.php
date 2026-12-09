<?php

namespace Wecar\HubSso\Http;

use Wecar\HubSso\Exception\HttpRequestException;

/**
 * ext-curl 기반 기본 HTTP 클라이언트.
 *
 * - TLS 인증서·호스트 검증은 항상 켠다(끄는 옵션 없음). 사설 CA 를 써야 하면 $caBundle 에 CA 파일 경로를 준다.
 * - 리다이렉트를 따라가지 않는다. http/https 외 프로토콜은 막는다.
 */
final class CurlHttpClient implements HttpClientInterface
{
    /** @var int */
    private $timeout;

    /** @var string|null */
    private $caBundle;

    public function __construct(int $timeoutSeconds = 10, ?string $caBundle = null)
    {
        $this->timeout = max(1, $timeoutSeconds);
        $this->caBundle = $caBundle;
    }

    public function request(string $method, string $url, array $headers = [], ?string $body = null): HttpResponse
    {
        $handle = curl_init($url);

        if ($handle === false) {
            throw new HttpRequestException('curl 초기화 실패: ' . $url);
        }

        $headerLines = [];
        foreach ($headers as $name => $value) {
            $headerLines[] = $name . ': ' . $value;
        }

        $options = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => $this->timeout,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_USERAGENT => 'wecar-hub-sso-client',
        ];

        if ($this->caBundle !== null) {
            $options[CURLOPT_CAINFO] = $this->caBundle;
        }

        if ($body !== null) {
            $options[CURLOPT_POSTFIELDS] = $body;
        }

        curl_setopt_array($handle, $options);

        $responseBody = curl_exec($handle);

        if ($responseBody === false) {
            $error = curl_error($handle);
            curl_close($handle);

            throw new HttpRequestException('허브 요청 실패 (' . $method . ' ' . $url . '): ' . $error);
        }

        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        curl_close($handle);

        return new HttpResponse($status, (string) $responseBody);
    }
}
