package com.pm.docket.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import com.pm.docket.auth.domain.User;

public record RegisterRequest(

        @NotBlank(message = "Username is required")
        String username,

        @NotBlank(message = "Email is required")
        @Email(message = "Invalid email format")
        String email,

        @NotBlank(message = "Password is required")
        @Size(min = 6, message = "Password must be at least 6 characters long")
        String password
) {
    public User toEntity(String encodedPassword) {
        return User.builder()
                .username(this.username)
                .email(this.email)
                .password(encodedPassword)
                .build();
    }
}
