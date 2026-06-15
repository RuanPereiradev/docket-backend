package com.pm.docket.auth.security;

import com.pm.docket.auth.dto.response.TokenPair;
import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.Map;

@Component
@Slf4j
public class JwtTokenProvider {

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.issuer}")
    private String jwtIssuer;

    @Value("${jwt.expiration}")
    private long jwtExpirationMs;

    @Value("${jwt.refreshExpiration}")
    private long refreshTokenExpirationMs;

    public TokenPair generateTokenPair(Authentication authentication){
        String accessToken = generateAccessToken(authentication);
        String refreshToken = generateRefreshToken(authentication);
        return new TokenPair(accessToken, refreshToken, jwtExpirationMs, refreshTokenExpirationMs);
    }

    public String generateAccessToken(Authentication authentication){
        UserDetails userPrincipal = (UserDetails) authentication.getPrincipal();
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + jwtExpirationMs);

        assert userPrincipal != null;
        return generateToken(userPrincipal.getUsername(), jwtExpirationMs, null);
    }

    public String generateRefreshToken(Authentication authentication){
        UserDetails userPrincipal = (UserDetails) authentication.getPrincipal();
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + jwtExpirationMs);

        Map<String, Object> claims = Map.of("type", "refresh");

        return generateToken(userPrincipal.getUsername(), refreshTokenExpirationMs, claims);
    }

    private String generateToken(String username, long expiration, Map<String, Object> claims) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expiration);

        JwtBuilder builder = Jwts.builder()
                .issuer(jwtIssuer)
                .subject(username)
                .issuedAt(now)
                .expiration(expiryDate)
                .signWith(getSecretKey());

        if(claims != null){
            builder.claims(claims);
        }

        return builder.compact();
    }

    public String getUsernameFromToken(String token) {
        return getClaimsFromToken(token).getSubject();
    }

    public boolean validateToken(String token) {
       try{
           Jwts.parser()
                   .verifyWith(getSecretKey())
                   .build()
                   .parseSignedClaims(token);
           return true;
       } catch (SignatureException e) {
              log.error("Invalid JWT signature: {}", e.getMessage());
       } catch (MalformedJwtException e) {
              log.error("JWT validation error: {}", e.getMessage());
       } catch (ExpiredJwtException e) {
              log.error("JWT token is expired: {}", e.getMessage());
       } catch (IllegalArgumentException e) {
              log.error("JWT claims string is empty: {}", e.getMessage());
       } catch (UnsupportedJwtException e) {
           log.error("JWT token is unsupported");
       }
       return false;
    }

    private Claims getClaimsFromToken(String token) {
        return Jwts.parser()
                .verifyWith(getSecretKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public String extractTokenFromHeader(String bearerToken) {
        if(bearerToken != null && bearerToken.startsWith("Bearer ")){
            return bearerToken.substring(7);
        }
        return null;
    }

    SecretKey getSecretKey() {
        return Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));
    }

}
