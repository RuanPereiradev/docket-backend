package com.pm.docket.auth.dto;

public record TokenPair(
        String accessToken,
        String refreshToken,
        Long accessTokenExpirationMs,
        Long refreshTokenExpirationMs
) {}
