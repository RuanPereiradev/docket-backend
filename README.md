# Docket Auth API

Authentication API with Multi-Factor Authentication (MFA/TOTP) using Spring Boot, PostgreSQL, and Redis.

---

## Stack

| Layer | Technology |
|-------|------------|
| Framework | Spring Boot 4.0.6 |
| Language | Java 21 |
| Database | PostgreSQL 16 |
| Cache / Session | Redis 7 |
| Security | Spring Security + JWT (HS512) |
| MFA | TOTP (Google Authenticator) |
| Documentation | SpringDoc OpenAPI 2.6 |

---

## Prerequisites

- Java 21+
- Maven 3.9+
- Docker & Docker Compose
- Google Authenticator (or any TOTP-compatible app)

---

## Quick Start

### 1. Start infrastructure

```bash
docker-compose up -d
```

Services started:
- PostgreSQL on port `5432`
- Redis on port `6380`

### 2. Run the application

```bash
./mvnw clean compile
./mvnw spring-boot:run
```

### 3. Open API documentation

- Swagger UI: http://localhost:8080/swagger-ui.html
- OpenAPI JSON: http://localhost:8080/api-docs

---

## Authentication Flow

### Without MFA (first login)

```
POST /api/auth/register
POST /api/auth/login
→ accessToken + refreshToken
```

### With MFA enabled

```
POST /api/auth/login
→ mfaToken (valid for 5 minutes)

POST /api/auth/verify/mfa
  Body: { mfaToken, code (6 digits from app) }
→ accessToken + refreshToken
```

---

## Endpoints

### Authentication (`/api/auth`)

| Method | Endpoint | Description | Public |
|--------|----------|-------------|--------|
| POST | `/register` | Register a new user | ✅ Yes |
| POST | `/login` | Login (returns tokens or mfaToken) | ✅ Yes |
| POST | `/verify/mfa` | Validate TOTP code and issue tokens | ✅ Yes |
| POST | `/refresh` | Renew accessToken with refreshToken | ✅ Yes |
| POST | `/logout` | Invalidate all user tokens | 🔒 Bearer |

### MFA (`/api/mfa`)

| Method | Endpoint | Description | Authentication |
|--------|----------|-------------|----------------|
| POST | `/setup` | Generate QR Code + secret to enable MFA | 🔒 Bearer |
| POST | `/confirm` | Confirm activation with app code | 🔒 Bearer |

---

## Request Models

### Register
```json
{
  "username": "john",
  "email": "john@email.com",
  "password": "password123",
  "role": "USER"
}
```

### Login
```json
{
  "username": "john",
  "password": "password123"
}
```

### Verify MFA
```json
{
  "mfaToken": "uuid-generated-on-login",
  "code": "123456"
}
```

### Refresh Token
```json
{
  "refreshToken": "eyJhbGciOiJIUzUxMiJ9..."
}
```

---

## Response Models

### Login without MFA
```json
{
  "accessToken": "eyJ...",
  "refreshToken": "eyJ...",
  "mfaToken": null,
  "mfaRequired": false,
  "mfaVerified": false
}
```

### Login with MFA enabled
```json
{
  "accessToken": null,
  "refreshToken": null,
  "mfaToken": "uuid-here",
  "mfaRequired": true,
  "mfaVerified": false
}
```

### After MFA verification
```json
{
  "accessToken": "eyJ...",
  "refreshToken": "eyJ...",
  "mfaToken": null,
  "mfaRequired": false,
  "mfaVerified": true
}
```

---

## Configuration

### application.yml

```yaml
spring:
  datasource:
    url: jdbc:postgresql://localhost:5432/docket_db
  data:
    redis:
      host: localhost
      port: 6380
      password: docket_redis_password

jwt:
  secret: <base64-secret>
  expiration: 900000          # 15 min
  refreshExpiration: 604800000  # 7 days
  mfaTokenExpiration: 300000    # 5 min
```

---

## Security

- Passwords encrypted with **BCrypt**
- MFA secrets encrypted with **AES-256**
- JWT tokens signed with **HS512**
- Tokens stored in **Redis** with TTL
- Refresh tokens with **blacklist** on logout
- MFA based on **TOTP (RFC 6238)** compatible with Google Authenticator

---

## Docker Compose

```yaml
services:
  postgres:
    image: postgres:16-alpine
    container_name: docket-postgres
    environment:
      POSTGRES_DB: docket_db
      POSTGRES_USER: docket_user
      POSTGRES_PASSWORD: docket_password
    ports:
      - "5432:5432"

  redis:
    image: redis:7-alpine
    container_name: docket-redis
    ports:
      - "6380:6379"
    command: redis-server --appendonly yes --requirepass docket_redis_password
```

---

## License

Internal Docket project.