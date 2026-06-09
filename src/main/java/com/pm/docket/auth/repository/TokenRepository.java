package com.pm.docket.auth.repository;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.stereotype.Repository;

import java.util.concurrent.TimeUnit;

@Repository
public class TokenRepository {

    private final RedisTemplate<String, Object> redisTemplate;

    private static final String ACCESS_TOKEN_KEY_PREFIX = "access_token";
    private static final String REFRESH_TOKEN_KEY_PREFIX = "refresh_token";

    private static final String ACCESS_BLACKLIST_PREFIX = "backlist:access:";
    private static final String REFRESH_BLACKLIST_PREFIX = "backlist:refresh:";
    private static final String MFA_PENDING_PREFIX = "mfa:pending:";

    @Value("${jwt.expiration}")
    private long jwtExpirationMs;

    @Value("${jwt.refreshExpiration}")
    private long refreshTokenExpirationMs;

    @Value("${jwt.mfaTokenExpiration}")
    private long mfaTokenExpirationMs;

    public TokenRepository (RedisTemplate<String, Object> redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public void storeTokens(
            String username,
            String accessToken,
            String refreshToken,
            long accessTokenExpiration,
            long refreshTokenExpiration) {
        String accessKey = ACCESS_TOKEN_KEY_PREFIX + ":" + username;
        redisTemplate.opsForValue().set(accessKey, accessToken);
        redisTemplate.expire(accessKey, accessTokenExpiration, TimeUnit.MILLISECONDS);

        String refreshKey = ACCESS_TOKEN_KEY_PREFIX + ":" + username;
        redisTemplate.opsForValue().set(refreshKey, refreshToken);
        redisTemplate.expire(refreshKey, refreshTokenExpiration, TimeUnit.MILLISECONDS);
    }

    public String getAccessToken(String username) {
        String accessKey = ACCESS_TOKEN_KEY_PREFIX + ":" + username;
        return getToken(accessKey);
    }

    public String getRefreshToken(String username) {
        String refreshKey = ACCESS_TOKEN_KEY_PREFIX + ":" + username;
        return getToken(refreshKey);
    }

    private String getToken(String accessKey) {
        Object accessToken = redisTemplate.opsForValue().get(accessKey);
        return accessToken != null ? accessToken.toString() : null;
    }

    public void removeAllTokens(String username) {
        String accessKey = getAccessToken(username);
        String refreshToken = getRefreshToken(username);

        String accessToken = ACCESS_TOKEN_KEY_PREFIX + ":" + username;
    }

}
