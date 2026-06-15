package com.pm.docket.auth.dto.response;

public record MfaSetupResponse(
        String secret,
        String qrCodeUri,
        String qrCodeImage
) {}
