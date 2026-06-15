package com.pm.docket.auth.service;

import com.pm.docket.auth.domain.User;
import com.pm.docket.auth.dto.request.LoginRequest;
import com.pm.docket.auth.dto.request.RegistrationRequest;
import com.pm.docket.auth.dto.request.VerificationRequest;
import com.pm.docket.auth.dto.response.AuthenticationResponse;
import com.pm.docket.auth.dto.response.TokenPair;
import com.pm.docket.auth.repository.TokenRepository;
import com.pm.docket.auth.repository.UserRepository;
import com.pm.docket.auth.security.JwtTokenProvider;
import com.pm.docket.auth.util.TotpUtil;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Slf4j
@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final JwtTokenProvider jwtTokenProvider;
    private final UserDetailsService userDetailsService;
    private final PasswordEncoder passwordEncoder;
    private final UserRepository userRepository;
    private final TotpUtil totpUtil;
    private final EncryptionService encryptionService;
    private final TokenRepository tokenRepository;

    @Value("${jwt.expiration}")
    private long jwtExpirationMs;

    @Value("${jwt.refreshExpiration}")
    private long refreshTokenExpirationMs;

    public AuthService(
            AuthenticationManager authenticationManager,
            TokenRepository tokenRepository,
            JwtTokenProvider jwtTokenProvider,
            UserDetailsService userDetailsService,
            PasswordEncoder passwordEncoder,
            UserRepository userRepository,
            TotpUtil totpUtil,
            EncryptionService encryptionService
    ) {
        this.authenticationManager = authenticationManager;
        this.tokenRepository = tokenRepository;
        this.jwtTokenProvider = jwtTokenProvider;
        this.userDetailsService = userDetailsService;
        this.passwordEncoder = passwordEncoder;
        this.userRepository = userRepository;
        this.totpUtil = totpUtil;
        this.encryptionService = encryptionService;
    }

    public AuthenticationResponse register(RegistrationRequest registration){
        userRepository.findByUsername(registration.username())
                .ifPresent(user -> {
            throw new RuntimeException("Username already exists");
        });

        User user = new User();
        user.setUsername(registration.username());
        user.setPassword(passwordEncoder.encode(registration.password()));
        user.setRole(registration.role());
        user.setEmail(registration.email());

        userRepository.save(user);

        return authenticateUser(registration.username(), registration.password());
    }
    //ok

    public AuthenticationResponse login(LoginRequest loginRequest) {
        return authenticateUser(loginRequest.username(), loginRequest.password());
    }

    //ok
    private AuthenticationResponse authenticateUser(String username, String password) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        username,
                        password
                )
        );

        //ok

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        if(user.isMfaEnable()) {
            //generate uuid
            String mfaToken = UUID.randomUUID().toString();
            // store it to redis cache
            tokenRepository.storeMfaToken(mfaToken, user.getUsername());

            //response
            return new AuthenticationResponse(
                    null,
                    null,
                    mfaToken,
                    true,
                    false
            );

        } else {
            // Set authentication in security context
            SecurityContextHolder.getContext().setAuthentication(authentication);

            //Generate Jwt token pair (access + refresh)
            TokenPair tokenPair = jwtTokenProvider.generateTokenPair(authentication);

            //Store token in redis
            UserDetails userDetails = (UserDetails) authentication.getPrincipal();

            tokenRepository.storeTokens(
                    userDetails.getUsername(),
                    tokenPair.accessToken(),
                    tokenPair.refreshToken(),
                    tokenPair.accessTokenExpirationMs(),
                    tokenPair.refreshTokenExpirationMs()
            );

            return new AuthenticationResponse(
                    tokenPair.refreshToken(),
                    tokenPair.accessToken(),
                    null,
                    false,
                    false
            );
        }
    }

    public void logout() {
        //Get Current authenticated User
        var userDetails = (UserDetails) SecurityContextHolder.getContext().getAuthentication().getPrincipal();
        //Remove all tokens for this user
        tokenRepository.removeAllTokens(userDetails.getUsername() );
    }

    public ResponseEntity<?> refreshToken(String refreshToken){
        //Validate the refresh token
        if(!jwtTokenProvider.validateToken(refreshToken)){
            return ResponseEntity.badRequest().body("Invalid refresh token");
        }

            //check if token blacklisted
        if(tokenRepository.isRefreshTokenBlackListed(refreshToken)){
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Refresh token has been revoked");
        }

            //Extract the username from refresh token
            String username = jwtTokenProvider.getUsernameFromToken(refreshToken);

            //Verify token matches stored token for user
            String storedRefreshToken = tokenRepository.getRefreshToken(username);

            if(storedRefreshToken == null || !storedRefreshToken.equals(refreshToken)){
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body("Refresh token mismatch");
            }

            UserDetails userDetails = userDetailsService.loadUserByUsername(username);
            //Create new authentication object
            UsernamePasswordAuthenticationToken authToken =
                    new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());

            String newAccessToken = jwtTokenProvider.generateAccessToken(authToken);

            //Update access token in redis
            tokenRepository.removeAccessToken(username);
            tokenRepository.storeTokens(
                    username,
                    newAccessToken,
                    refreshToken,
                    jwtExpirationMs,
                    refreshTokenExpirationMs
            );

            return ResponseEntity.ok(new AuthenticationResponse(
                    newAccessToken,
                    refreshToken,
                    null,
                    false,
                    false
            ));
    }
        public AuthenticationResponse verifyMfa(VerificationRequest verificationRequest){
            String username = tokenRepository.getMfaToken(verificationRequest.mfaToken());

            User user = userRepository.findByUsername(username)
                    .orElseThrow(() -> new UsernameNotFoundException("User not found"));

            if(!user.isMfaEnable()){
                throw new RuntimeException("MFA is disabled for user: "+ username);
            }
            if(user.getMfaSecret() == null){
                throw new RuntimeException("MFA secret is disabled for user: "+ username);
            }

            String decryptedSecret = encryptionService.decrypt(user.getMfaSecret());
            //secret, code
            if(!totpUtil.verifyCode(decryptedSecret, verificationRequest.code())){
                throw new RuntimeException("Invalid MFA code for user: "+ username);
            }

            //1. Authenticate the user
            UserDetails u = org.springframework.security.core.userdetails.User
                    .withUsername(user.getUsername())
                    .password(user.getPassword())
                    .authorities(user.getRole().name())
                    .build();

            Authentication auth = new UsernamePasswordAuthenticationToken(
                    u,
                    null,
                    u.getAuthorities()
            );

            //2. Generate the token pair
            TokenPair tokenPair = jwtTokenProvider.generateTokenPair(auth);
            //3. Store the token in the redis
            tokenRepository.storeTokens(
                    u.getUsername(),
                    tokenPair.accessToken(),
                    tokenPair.refreshToken(),
                    tokenPair.accessTokenExpirationMs(),
                    tokenPair.refreshTokenExpirationMs()
            );

            //4. Remove the mfa token from redis
            tokenRepository.removeMfaToken(verificationRequest.mfaToken());

            return new AuthenticationResponse(
                    tokenPair.refreshToken(),
                    tokenPair.accessToken(),
                    null,
                    true,
                    true
            );
        }
}


