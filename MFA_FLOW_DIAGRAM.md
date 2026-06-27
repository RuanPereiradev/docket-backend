# Sequence Diagram - MFA Flow (TOTP)

## Login with MFA Enabled

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (HTTP)
    participant AC as AuthController
    participant AS as AuthService
    participant UM as UserManager
    participant DB as PostgreSQL
    participant TR as TokenRepository (Redis)
    participant MC as MFAController
    participant MS as MfaService
    participant TU as TotpUtil
    participant TP as JwtTokenProvider

    %% Initial login
    C->>AC: POST /api/auth/login<br>{username, password}
    AC->>AS: login(request)
    AS->>UM: authenticate(username, password)
    UM->>DB: SELECT * FROM tb_users WHERE username=?
    DB-->>UM: User (mfa_enable=true, mfa_secret=...)
    UM-->>AS: Authentication (authorized)
    AS->>TR: storeMfaToken(UUID, username)
    TR-->>AS: OK (TTL 5 min)
    AS-->>AC: {mfaToken: UUID, mfaRequired: true}
    AC-->>C: HTTP 200<br>{mfaToken, mfaRequired: true}

    %% User opens Google Authenticator
    Note over C: User opens app<br>and reads 6-digit code

    %% MFA verification
    C->>AC: POST /api/auth/verify/mfa<br>{mfaToken, code}
    AC->>AS: verifyMfa(request)
    AS->>TR: getMfaToken(UUID)
    TR-->>AS: username
    AS->>DB: SELECT * FROM tb_users WHERE username=?
    DB-->>AS: User (encrypted mfaSecret)
    AS->>AS: decrypt(secret)
    AS->>TU: verifyCode(secret, code)
    TU-->>AS: true (valid code)
    AS->>TP: generateTokenPair(auth)
    TP-->>AS: {accessToken, refreshToken}
    AS->>TR: storeTokens(username, access, refresh)
    AS->>TR: removeMfaToken(UUID)
    AS-->>AC: {accessToken, refreshToken, mfaVerified: true}
    AC-->>C: HTTP 200<br>{accessToken, refreshToken}

    %% Protected request
    C->>AC: GET /api/protected<br>Authorization: Bearer {accessToken}
    AC->>TR: getAccessToken(username)
    TR-->>AC: accessToken (validated)
    AC-->>C: HTTP 200<br>"Authorized access"

    %% Logout
    C->>AC: POST /api/auth/logout<br>Authorization: Bearer {accessToken}
    AC->>AS: logout(authHeader)
    AS->>TP: extractToken + getUsername
    AS->>TR: removeAllTokens(username)
    TR-->>AS: OK
    AS-->>AC: "Signed out"
    AC-->>C: HTTP 200
```

---

## MFA Activation (First time)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant MC as MFAController
    participant MS as MfaService
    participant ES as EncryptionService
    participant DB as PostgreSQL
    participant TR as TokenRepository
    participant TU as TotpUtil

    C->>MC: POST /api/mfa/setup<br>Authorization: Bearer {accessToken}
    MC->>MS: setupMfa(username)
    MS->>TU: generateSecret()
    TU-->>MS: secret (base32)
    MS->>ES: encrypt(secret)
    ES-->>MS: encrypted secret
    MS->>DB: UPDATE tb_users SET mfa_secret=?, mfa_enable=false
    DB-->>MS: OK
    MS->>TU: generateQRCode(secret, "Docket MFA", username)
    TU-->>MS: qrCodeUrl, qrCodeImage
    MS-->>MC: {secret, qrCodeUrl, qrCodeImage}
    MC-->>C: HTTP 200<br>QR Code to scan

    Note over C: User scans QR<br>with Google Authenticator

    C->>MC: POST /api/mfa/confirm<br>Authorization: Bearer {accessToken}<br>{code}
    MC->>MS: confirmMfa(username, code)
    MS->>DB: SELECT mfa_secret FROM tb_users WHERE username=?
    DB-->>MS: encrypted secret
    MS->>ES: decrypt(secret)
    ES-->>MS: secret
    MS->>TU: verifyCode(secret, code)
    TU-->>MS: true
    MS->>DB: UPDATE tb_users SET mfa_enable=true
    DB-->>MS: OK
    MC->>AS: logout(accessToken)
    MS-->>MC: true
    MC-->>C: HTTP 200<br>"MFA confirmed"
```

---

## HTTP Status Legend

| Status | Meaning |
|--------|---------|
| 200 | Success |
| 201 | Created (registration) |
| 400 | Bad request |
| 401 | Unauthorized (expired/invalid token) |
| 403 | Forbidden (no permission) |
| 404 | Resource not found |

---

## Token Lifespan

| Token | Duration | Storage |
|-------|----------|---------|
| accessToken | 15 minutes | Redis |
| refreshToken | 7 days | Redis |
| mfaToken | 5 minutes | Redis (temporary) |
| TOTP Code | 30 seconds | Google Authenticator |