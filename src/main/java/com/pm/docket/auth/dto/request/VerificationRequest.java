package com.pm.docket.auth.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record VerificationRequest(

        @NotBlank(message = "Mfa token cannot be blank")
        String mfaToken,

        @NotBlank(message = "Verification code cannot be blank")
        @Pattern(regexp = "\\d{6}", message = "Verification code must be a 6-digit number")
        String code
) {
}
