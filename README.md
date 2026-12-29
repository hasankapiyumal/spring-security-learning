# Spring Security Learning — Industry-Standard Reference Project

A clean, production-inspired **Spring Boot 3.4 + Spring Security 6 (Java 21)** project built specifically for learning how real-world enterprise API security works from end to end.

Every class and configuration block includes detailed educational comments explaining **what** Spring Security does, **why** industry projects follow that pattern, and **how** each component fits into the request lifecycle.

---

## Security Capabilities Implemented

| Security Pillar | Industry Pattern Implemented | Where to Study |
|---|---|---|
| **Stateless Architecture** | `SessionCreationPolicy.STATELESS`, no `HttpSession`, Lambda DSL `SecurityFilterChain` | [`SecurityConfig.java`](src/main/java/com/hasanka/security/security/SecurityConfig.java) |
| **Password Hashing** | `BCryptPasswordEncoder(12)` with per-user salt & 72-byte input bound | [`SecurityConfig.java`](src/main/java/com/hasanka/security/security/SecurityConfig.java) |
| **Access JWT (HS256)** | Short-lived JWT (15 min) with `iss`, `sub`, `jti`, `uid`, `role`, `authorities`, `type=ACCESS` | [`JwtService.java`](src/main/java/com/hasanka/security/security/jwt/JwtService.java) |
| **JWT Request Filter** | `OncePerRequestFilter` verifying signature, blacklist, account state, and `passwordChangedAt` | [`JwtAuthenticationFilter.java`](src/main/java/com/hasanka/security/security/jwt/JwtAuthenticationFilter.java) |
| **Refresh Token Rotation** | 512-bit opaque tokens stored as **SHA-256 hashes** + automatic **Reuse Detection** (revokes entire token family) | [`AuthService.java`](src/main/java/com/hasanka/security/auth/service/AuthService.java) |
| **Immediate Logout Revocation** | JTI blacklisting (`TokenBlacklist`) + refresh revocation + hourly `@Scheduled` cleanup | [`TokenRevocationService.java`](src/main/java/com/hasanka/security/security/service/TokenRevocationService.java) |
| **Brute-Force Protection** | Consecutive failed-login tracking (`REQUIRES_NEW`), automatic temporary lockout (HTTP 423), auto-unlock after cooldown, and Admin unlock | [`LoginAttemptService.java`](src/main/java/com/hasanka/security/security/service/LoginAttemptService.java) |
| **RBAC + Granular Permissions** | Roles (`USER`, `MANAGER`, `ADMIN`) mapped to permissions (`user:read`, `manager:write`, `admin:write`, `audit:read`) | [`Role.java`](src/main/java/com/hasanka/security/domain/entity/Role.java), [`Permission.java`](src/main/java/com/hasanka/security/domain/entity/Permission.java) |
| **Method Security & IDOR Prevention** | `@EnableMethodSecurity` + `@PreAuthorize` + SpEL ownership check (`#email == authentication.name or hasRole('ADMIN')`) | [`UserController.java`](src/main/java/com/hasanka/security/api/controller/UserController.java) |
| **Standardized 401 / 403 JSON** | Custom `AuthenticationEntryPoint`, `AccessDeniedHandler`, and `@RestControllerAdvice` | [`CustomAuthenticationEntryPoint.java`](src/main/java/com/hasanka/security/security/handler/CustomAuthenticationEntryPoint.java), [`GlobalExceptionHandler.java`](src/main/java/com/hasanka/security/common/exception/GlobalExceptionHandler.java) |
| **OWASP HTTP Headers & CORS** | Strict allowlist CORS, `nosniff`, `X-Frame-Options`, `CSP`, `Referrer-Policy`, `Cache-Control` | [`SecurityConfig.java`](src/main/java/com/hasanka/security/security/SecurityConfig.java) |
| **Mass Assignment & Anti-Enumeration** | Immutable DTO `record`s, forced `Role.USER` on signup, generic `BadCredentials` errors, UUID primary keys | [`RegisterRequest.java`](src/main/java/com/hasanka/security/auth/dto/RegisterRequest.java), [`User.java`](src/main/java/com/hasanka/security/domain/entity/User.java) |

---

## Architecture Overview

```mermaid
flowchart LR
    Client["HTTP Client / SPA"] -->|Authorization: Bearer JWT| CORS["CORS & Security Headers"]
    CORS --> JwtFilter["JwtAuthenticationFilter"]
    JwtFilter -->|1. Verify HS256 & claims| JwtSvc["JwtService"]
    JwtFilter -->|2. Check JTI revoked?| Blacklist["TokenRevocationService"]
    JwtFilter -->|3. Load fresh UserDetails| UDS["CustomUserDetailsService"]
    JwtFilter -->|4. Populate Principal| SecCtx["SecurityContextHolder"]
    SecCtx --> Authz["AuthorizationFilter (URL Rules)"]
    Authz -->|401 Unauthenticated| EntryPoint["CustomAuthenticationEntryPoint (JSON)"]
    Authz -->|403 Forbidden| Denied["CustomAccessDeniedHandler (JSON)"]
    Authz -->|Authorized| MethodSec["@PreAuthorize (Method Security)"]
    MethodSec --> Controller["REST Controllers"]
```

> For a step-by-step deep dive with sequence diagrams for Login, JWT Verification, and Refresh Token Reuse Detection, read **[`docs/SECURITY_FLOW.md`](docs/SECURITY_FLOW.md)**.

---

## Recommended Study Order

If you are studying Spring Security from scratch, read the code in this exact order:

1. **Configuration & Properties:** [`application.yml`](src/main/resources/application.yml) & [`SecurityProperties.java`](src/main/java/com/hasanka/security/config/SecurityProperties.java)
2. **Domain & Authorities:** [`Permission.java`](src/main/java/com/hasanka/security/domain/entity/Permission.java) -> [`Role.java`](src/main/java/com/hasanka/security/domain/entity/Role.java) -> [`User.java`](src/main/java/com/hasanka/security/domain/entity/User.java) -> [`RefreshToken.java`](src/main/java/com/hasanka/security/domain/entity/RefreshToken.java)
3. **Spring Security Bridge:** [`CustomUserDetails.java`](src/main/java/com/hasanka/security/security/CustomUserDetails.java) -> [`CustomUserDetailsService.java`](src/main/java/com/hasanka/security/security/CustomUserDetailsService.java)
4. **Filter Chain & JWT Pipeline:** [`JwtService.java`](src/main/java/com/hasanka/security/security/jwt/JwtService.java) -> [`JwtAuthenticationFilter.java`](src/main/java/com/hasanka/security/security/jwt/JwtAuthenticationFilter.java) -> [`SecurityConfig.java`](src/main/java/com/hasanka/security/security/SecurityConfig.java)
5. **Authentication Lifecycle:** [`AuthService.java`](src/main/java/com/hasanka/security/auth/service/AuthService.java) -> [`AuthController.java`](src/main/java/com/hasanka/security/auth/controller/AuthController.java)
6. **RBAC & Method Security:** [`UserController.java`](src/main/java/com/hasanka/security/api/controller/UserController.java), [`ManagerController.java`](src/main/java/com/hasanka/security/api/controller/ManagerController.java), [`AdminController.java`](src/main/java/com/hasanka/security/api/controller/AdminController.java)
7. **Error Handling & Tests:** [`GlobalExceptionHandler.java`](src/main/java/com/hasanka/security/common/exception/GlobalExceptionHandler.java) -> [`AuthFlowIntegrationTest.java`](src/test/java/com/hasanka/security/integration/AuthFlowIntegrationTest.java) -> [`AuthorizationIntegrationTest.java`](src/test/java/com/hasanka/security/integration/AuthorizationIntegrationTest.java)

---

## Role & Permission Matrix

| Role | Granted Role Authority | Granted Permissions |
|---|---|---|
| `USER` | `ROLE_USER` | `user:read`, `user:write` |
| `MANAGER` | `ROLE_MANAGER` | `user:read`, `user:write`, `manager:read`, `manager:write` |
| `ADMIN` | `ROLE_ADMIN` | `user:read`, `user:write`, `manager:read`, `manager:write`, `admin:read`, `admin:write`, `audit:read` |

---

## API Endpoints

### Public Endpoints (No Token Required)
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/public/info` | Public API info (inspect OWASP response headers) |
| `GET` | `/actuator/health` | Public health check |
| `POST` | `/api/v1/auth/register` | Register a new `USER` account |
| `POST` | `/api/v1/auth/login` | Authenticate and receive Access JWT + Refresh Token |
| `POST` | `/api/v1/auth/refresh` | Rotate refresh token and mint a new Access JWT |

### Authenticated & Role-Protected Endpoints (`Authorization: Bearer <token>`)
| Method | Endpoint | Access Rule | Description |
|---|---|---|---|
| `GET` | `/api/v1/auth/me` | Authenticated | Current principal profile from `SecurityContextHolder` |
| `POST` | `/api/v1/auth/logout` | Authenticated | Blacklists Access JWT JTI + revokes refresh token |
| `POST` | `/api/v1/auth/logout-all` | Authenticated | Revokes all active refresh tokens across all devices |
| `POST` | `/api/v1/auth/change-password` | Authenticated | Updates password & invalidates all active sessions |
| `GET` | `/api/v1/users/profile` | `user:read` | Authenticated user profile |
| `GET` | `/api/v1/users/by-email/{email}` | Self OR `ROLE_ADMIN` | Demonstrates SpEL resource ownership (IDOR prevention) |
| `GET` | `/api/v1/manager/reports` | `manager:read` | Manager & Admin reports |
| `POST` | `/api/v1/manager/approvals` | `manager:write` | Manager & Admin approval action |
| `GET` | `/api/v1/admin/users` | `admin:read` | Lists all registered users |
| `PATCH` | `/api/v1/admin/users/{id}/role` | `admin:write` | Updates a user's RBAC role |
| `POST` | `/api/v1/admin/users/{id}/unlock` | `admin:write` | Unlocks a brute-force locked account |
| `POST` | `/api/v1/admin/users/{id}/revoke-sessions` | `admin:write` | Force-revokes all sessions for a user |
| `GET` | `/api/v1/admin/audit-summary` | `audit:read` | Security store metrics (users, refresh tokens, blacklist) |

---

## Getting Started

### Prerequisites
- **Java 21** (JDK 21)
- **Maven 3.9+** (or open directly in IntelliJ IDEA, which includes Maven)

### Run Locally (Dev Profile — Zero Setup with H2)
```bash
mvn spring-boot:run
```

On startup in dev mode, [`DataInitializer`](src/main/java/com/hasanka/security/config/DataInitializer.java) seeds three demo accounts:

| Role | Email | Password |
|---|---|---|
| `USER` | `user@example.com` | `User@1234` |
| `MANAGER` | `manager@example.com` | `Manager@1234` |
| `ADMIN` | `admin@example.com` | `Admin@1234` |

- **H2 Database Console (dev only):** `http://localhost:8080/h2-console` (JDBC URL: `jdbc:h2:mem:securitydb`, User: `sa`, Password: *(empty)*). Inspect `USERS`, `REFRESH_TOKENS`, and `TOKEN_BLACKLIST` live as you test!
- **Interactive Request Collection:** Open [`requests/security-api.http`](requests/security-api.http) in IntelliJ IDEA to execute every auth & RBAC flow with one click.
- **Filter Chain Trace Logging:** Uncomment `org.springframework.security: TRACE` in `application.yml` to watch every Spring Security filter execute in real time.

### Run Automated Tests
```bash
mvn test
```

### Production Profile (`prod`)
See [`.env.example`](.env.example) and [`application-prod.yml`](src/main/resources/application-prod.yml) for PostgreSQL, fail-fast `JWT_SECRET_KEY` enforcement, disabled H2 console, and disabled demo seeding:
```bash
# Generate a strong 256-bit Base64 signing key
openssl rand -base64 64

# Run with prod profile (after exporting env vars from .env.example)
java -jar target/spring-security-learning-1.0.0-SNAPSHOT.jar --spring.profiles.active=prod
```

---

## Next Topics to Explore After Mastering This Project
1. **Asymmetric JWT Signing (RS256 / ES256 + JWKS)** for multi-microservice architectures where only the Auth Service holds the private key.
2. **OAuth 2.0 / OpenID Connect (OIDC)** social/SSO login with `spring-boot-starter-oauth2-client` and `spring-boot-starter-oauth2-resource-server`.
3. **Redis-Backed Token Blacklist & Distributed Rate Limiting** (Bucket4j / API Gateway).
4. **Multi-Factor Authentication (TOTP / WebAuthn Passkeys)**.
