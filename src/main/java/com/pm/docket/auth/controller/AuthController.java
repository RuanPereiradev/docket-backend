package com.pm.docket.auth.controller;

import com.pm.docket.auth.dto.request.LoginRequest;
import com.pm.docket.auth.dto.request.RefreshTokenRequest;
import com.pm.docket.auth.dto.request.RegistrationRequest;
import com.pm.docket.auth.dto.request.VerificationRequest;
import com.pm.docket.auth.dto.response.AuthenticationResponse;
import com.pm.docket.auth.security.JwtTokenProvider;
import com.pm.docket.auth.service.AuthService;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
@Tag(name = "Authentication", description = "Login, resister, logout and refresh Endpoints")
@Slf4j
public class AuthController {

    private final AuthService authService;
    private final JwtTokenProvider jwtTokenProvider;

    @PostMapping("/register")
    public ResponseEntity<?> registerNewUser(@Valid @RequestBody RegistrationRequest registrationRequest){
        return ResponseEntity.ok(authService.register(registrationRequest));
    }

    @PostMapping("/login")
    public ResponseEntity<?> authenticateUser(@Valid @RequestBody LoginRequest loginRequest){
        return ResponseEntity.ok(authService.login(loginRequest));
    }

    @PostMapping("/verify/mfa")
    public ResponseEntity<AuthenticationResponse> verifyMfa(
            @Valid @RequestBody VerificationRequest verificationRequest){
        AuthenticationResponse response = authService.verifyMfa(verificationRequest);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(@RequestHeader("Authorization") String authHeader){
        authService.logout(authHeader);
        return ResponseEntity.ok("Logged out successfully");
    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refreshToken(@Valid @RequestBody RefreshTokenRequest request){
        String refreshToken = request.refreshToken();
        return authService.refreshToken(refreshToken);
    }
}
