package com.pm.docket.auth.dto.request;

import com.pm.docket.auth.domain.Role;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public record RegistrationRequest(
        @NotBlank String username,
        @NotBlank String password,
        @NotNull Role role,
        @NotBlank String email
) {}
