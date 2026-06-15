package com.pm.docket.auth.dto.response;

public record AuthenticationResponse(
        String accessToken,
        String refreshToken,
        String mfaToken,
        Boolean mfaRequired,
        Boolean mfaVerified
) {}
