<?php

namespace Wecar\HubSso\Exception;

/**
 * id_token 검증 실패: 형식, alg(RS256 아님), 모르는 kid, 서명, iss, aud, exp, iat, nonce, sub.
 * "만료"·"아직 유효하지 않음"이 서버 시간이 맞는데도 자주 나면 서비스 서버 시계(NTP)를 확인한다.
 */
class InvalidIdTokenException extends HubSsoException
{
}
