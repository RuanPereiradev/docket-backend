package com.pm.docket.auth.dto.response;

public record TokenPair(
        String accessToken,
        String refreshToken,
        Long accessTokenExpirationMs,
        Long refreshTokenExpirationMs
) {}
