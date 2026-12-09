<?php

namespace Wecar\HubSso\Tests;

use Wecar\HubSso\Exception\HttpRequestException;
use Wecar\HubSso\Http\HttpClientInterface;
use Wecar\HubSso\Http\HttpResponse;

/**
 * 가짜 HTTP: "METHOD url" → 응답(또는 요청을 받아 응답을 돌려주는 callable). 보낸 요청을 기록한다.
 */
final class FakeHttpClient implements HttpClientInterface
{
    /** @var array<string, HttpResponse|callable> */
    public $routes = [];

    /** @var array<int, array{method: string, url: string, headers: array<string,string>, body: string|null}> */
    public $requests = [];

    /**
     * @param HttpResponse|callable $response
     */
    public function on(string $method, string $url, $response): void
    {
        $this->routes[$method . ' ' . $url] = $response;
    }

    public function request(string $method, string $url, array $headers = [], ?string $body = null): HttpResponse
    {
        $request = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body];
        $this->requests[] = $request;

        if (! isset($this->routes[$method . ' ' . $url])) {
            throw new HttpRequestException('가짜 HTTP 에 없는 요청: ' . $method . ' ' . $url);
        }

        $response = $this->routes[$method . ' ' . $url];

        return is_callable($response) ? $response($request) : $response;
    }

    public function count(string $method, string $url): int
    {
        $count = 0;
        foreach ($this->requests as $request) {
            if ($request['method'] === $method && $request['url'] === $url) {
                $count++;
            }
        }

        return $count;
    }
}
