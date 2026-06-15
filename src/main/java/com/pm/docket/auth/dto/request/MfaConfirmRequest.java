package com.pm.docket.auth.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record MfaConfirmRequest(
    @NotBlank(message = "Mfa code cannot be blank")
    @Pattern(regexp = "\\d{6}", message = "Mfa code must be a 6-digit number")
    String code
) {}
