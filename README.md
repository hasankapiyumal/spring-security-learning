# Spring Security Learning — Industry-Standard Reference Project

A clean, production-inspired **Spring Boot 3.4 + Spring Security 6 (Java 21)** project built specifically for learning how real-world enterprise API and web security works from end to end.

Every class and configuration block includes detailed educational comments explaining **what** Spring Security does, **why** industry projects follow that pattern, and **how** each component fits into the request lifecycle.

---

## Complete 12-Topic Security Checklist Implemented

| # | Topic | Industry-Standard Implementation | Where to Study |
|---|---|---|---|
| 1 | **Access Tokens** | Short-lived HS256 JWT (15 min) with `jti`, `iss`, `aud`, `sub`, `uid`, `role`, `authorities`, `type=ACCESS`, `nbf`, `iat`, `exp` + immediate JTI blacklist revocation | [`JwtService.java`](src/main/java/com/hasanka/security/security/jwt/JwtService.java) |
| 2 | **Refresh Tokens** | 512-bit opaque tokens (higher security than raw JWT refresh tokens), stored as **SHA-256 hashes**, single-use **rotation**, and automatic **token family reuse detection** (RFC 9700) | [`AuthService.java`](src/main/java/com/hasanka/security/auth/service/AuthService.java), [`RefreshToken.java`](src/main/java/com/hasanka/security/domain/entity/RefreshToken.java) |
| 3 | **JWT Validation** | Cryptographic HS256 verification + RFC 8725 **`iss`, `aud`, `nbf`, `exp`**, clock skew, `type=ACCESS`, JTI blacklist check, live DB account check, and `passwordChangedAt` check | [`JwtService.java`](src/main/java/com/hasanka/security/security/jwt/JwtService.java), [`JwtAuthenticationFilter.java`](src/main/java/com/hasanka/security/security/jwt/JwtAuthenticationFilter.java) |
| 4 | **Roles** | `USER`, `MANAGER`, `ADMIN` emitted with Spring's `ROLE_*` convention | [`Role.java`](src/main/java/com/hasanka/security/domain/entity/Role.java) |
| 5 | **Authorities** | Fine-grained permissions (`user:read`, `user:write`, `manager:read`, `manager:write`, `admin:read`, `admin:write`, `audit:read`) decoupled from role names | [`Permission.java`](src/main/java/com/hasanka/security/domain/entity/Permission.java) |
| 6 | **Method-Level Security** | `@EnableMethodSecurity`, `@PreAuthorize` (role, authority, SpEL email ownership), and `@PostAuthorize` (post-fetch UUID ownership / IDOR prevention) | [`UserController.java`](src/main/java/com/hasanka/security/api/controller/UserController.java), [`AdminController.java`](src/main/java/com/hasanka/security/api/controller/AdminController.java) |
| 7 | **CORS** | Strict origin/method/header allowlist (`X-XSRF-TOKEN` & `Authorization`), credentials control, preflight caching — no wildcard `*` | [`SecurityConfig.java`](src/main/java/com/hasanka/security/security/SecurityConfig.java), [`SecurityProperties.java`](src/main/java/com/hasanka/security/config/SecurityProperties.java) |
| 8 | **CSRF** | **Dual `SecurityFilterChain`**: disabled ONLY on stateless Bearer `/api/**` chain; **ENABLED** on stateful `/web/**` & `/oauth2/**` chain with `CookieCsrfTokenRepository` + BREACH-safe `SpaCsrfTokenRequestHandler` | [`SecurityConfig.java`](src/main/java/com/hasanka/security/security/SecurityConfig.java), [`SpaCsrfTokenRequestHandler.java`](src/main/java/com/hasanka/security/security/csrf/SpaCsrfTokenRequestHandler.java), [`WebSessionCsrfController.java`](src/main/java/com/hasanka/security/web/controller/WebSessionCsrfController.java) |
| 9 | **Session Security** | Strict `STATELESS` API chain + hardened `IF_REQUIRED` Web chain: `sessionFixation().changeSessionId()`, `maximumSessions(1)` + `HttpSessionEventPublisher`, `HttpOnly`, `SameSite=Lax`, `Secure` (prod), `tracking-modes: cookie` (no `;jsessionid=` URL leaks) | [`SecurityConfig.java`](src/main/java/com/hasanka/security/security/SecurityConfig.java), [`application.yml`](src/main/resources/application.yml), [`application-prod.yml`](src/main/resources/application-prod.yml) |
| 10 | **Password Hashing** | **Upgraded to `DelegatingPasswordEncoder` defaulting to OWASP #1 `Argon2id`** (memory-hard vs GPU/ASIC, 128-char NIST passphrases) with seamless `{bcrypt}` legacy hash verification | [`SecurityConfig.java`](src/main/java/com/hasanka/security/security/SecurityConfig.java) |
| 11 | **OAuth 2.0 Basics** | Authorization Code flow (`state` CSRF defense) for **GitHub** (non-OIDC UserInfo API), `CustomOAuth2UserService`, unverified-email takeover defense, bridging into our local RBAC + JWT | [`CustomOAuth2UserService.java`](src/main/java/com/hasanka/security/security/oauth2/CustomOAuth2UserService.java), [`OAuth2UserProvisioningService.java`](src/main/java/com/hasanka/security/security/oauth2/OAuth2UserProvisioningService.java) |
| 12 | **OpenID Connect (OIDC) Basics** | OIDC 1.0 flow (`openid` scope + `nonce` + JWKS-verified **ID Token JWT**) for **Google**, `CustomOidcUserService` enforcing `email_verified=true`, and runtime OIDC vs OAuth2 comparison | [`CustomOidcUserService.java`](src/main/java/com/hasanka/security/security/oauth2/CustomOidcUserService.java), [`OAuth2AuthenticationSuccessHandler.java`](src/main/java/com/hasanka/security/security/oauth2/OAuth2AuthenticationSuccessHandler.java) |

Plus: **Brute-Force Lockout** (`LoginAttemptService` with `Propagation.REQUIRES_NEW`), **OWASP HTTP Headers**, **Standardized JSON 401/403 Error Handling**, and **Mass Assignment / User Enumeration Prevention**.

---

## Dual `SecurityFilterChain` Architecture

```mermaid
flowchart TD
    Req["Incoming HTTP Request"] --> Router{"Path Match?"}
    Router -->|"/api/** or /actuator/**"| Chain1["@Order(1) Stateless API Chain"]
    Router -->|"/web/**, /oauth2/**, /login/**"| Chain2["@Order(2) Stateful Web & OAuth2/OIDC Chain"]

    subgraph Chain1 ["Chain 1: Stateless REST API"]
        C1_CORS["CORS + OWASP Headers"] --> C1_JWT["JwtAuthenticationFilter (HS256, iss, aud, jti blacklist)"]
        C1_JWT --> C1_AUTHZ["URL Rules + @PreAuthorize / @PostAuthorize"]
    end

    subgraph Chain2 ["Chain 2: Browser, CSRF, Sessions, OAuth2 & OIDC"]
        C2_CSRF["CSRF Filter (CookieCsrfTokenRepository + BREACH XOR)"] --> C2_SESS["Session Fixation Defense + Max 1 Session"]
        C2_SESS --> C2_OAUTH["OAuth2 (GitHub) / OIDC ID Token (Google)"]
    end
```

> For step-by-step sequence diagrams covering Login Lockout, JWT Verification, Refresh Token Reuse Detection, CSRF Double-Submit Cookie, and OAuth 2.0 vs. OpenID Connect, read **[`docs/SECURITY_FLOW.md`](docs/SECURITY_FLOW.md)**.

---

## Recommended Study Order

1. **Configuration & Properties:** [`application.yml`](src/main/resources/application.yml) & [`SecurityProperties.java`](src/main/java/com/hasanka/security/config/SecurityProperties.java)
2. **Domain & Authorities:** [`Permission.java`](src/main/java/com/hasanka/security/domain/entity/Permission.java) -> [`Role.java`](src/main/java/com/hasanka/security/domain/entity/Role.java) -> [`AuthProvider.java`](src/main/java/com/hasanka/security/domain/entity/AuthProvider.java) -> [`User.java`](src/main/java/com/hasanka/security/domain/entity/User.java) -> [`RefreshToken.java`](src/main/java/com/hasanka/security/domain/entity/RefreshToken.java)
3. **Dual Filter Chain, Argon2id, CSRF & Sessions:** [`SecurityConfig.java`](src/main/java/com/hasanka/security/security/SecurityConfig.java) -> [`SpaCsrfTokenRequestHandler.java`](src/main/java/com/hasanka/security/security/csrf/SpaCsrfTokenRequestHandler.java)
4. **JWT Pipeline:** [`JwtService.java`](src/main/java/com/hasanka/security/security/jwt/JwtService.java) -> [`JwtAuthenticationFilter.java`](src/main/java/com/hasanka/security/security/jwt/JwtAuthenticationFilter.java)
5. **Authentication Lifecycle:** [`AuthService.java`](src/main/java/com/hasanka/security/auth/service/AuthService.java) -> [`AuthController.java`](src/main/java/com/hasanka/security/auth/controller/AuthController.java)
6. **OAuth 2.0 & OpenID Connect (OIDC):** [`CustomOAuth2UserService.java`](src/main/java/com/hasanka/security/security/oauth2/CustomOAuth2UserService.java) -> [`CustomOidcUserService.java`](src/main/java/com/hasanka/security/security/oauth2/CustomOidcUserService.java) -> [`OAuth2UserProvisioningService.java`](src/main/java/com/hasanka/security/security/oauth2/OAuth2UserProvisioningService.java)
7. **RBAC, `@PreAuthorize`, `@PostAuthorize`, & Stateful Web Demos:** [`UserController.java`](src/main/java/com/hasanka/security/api/controller/UserController.java), [`ManagerController.java`](src/main/java/com/hasanka/security/api/controller/ManagerController.java), [`AdminController.java`](src/main/java/com/hasanka/security/api/controller/AdminController.java), [`WebSessionCsrfController.java`](src/main/java/com/hasanka/security/web/controller/WebSessionCsrfController.java)
8. **Automated Security Tests:** [`JwtServiceTest.java`](src/test/java/com/hasanka/security/security/jwt/JwtServiceTest.java), [`AuthFlowIntegrationTest.java`](src/test/java/com/hasanka/security/integration/AuthFlowIntegrationTest.java), [`AuthorizationIntegrationTest.java`](src/test/java/com/hasanka/security/integration/AuthorizationIntegrationTest.java), [`WebCsrfSessionOAuth2OidcIntegrationTest.java`](src/test/java/com/hasanka/security/integration/WebCsrfSessionOAuth2OidcIntegrationTest.java)

---

## API & Web Endpoints

### Stateless REST API (`@Order(1)` — `Authorization: Bearer <token>`)
| Method | Endpoint | Access Rule | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/public/info` | Public (`permitAll`) | Public API info + OWASP headers + CORS |
| `POST` | `/api/v1/auth/register` | Public | Register a `USER` (hashed with Argon2id) |
| `POST` | `/api/v1/auth/login` | Public | Authenticate + brute-force lockout protection |
| `POST` | `/api/v1/auth/refresh` | Public | Rotate opaque refresh token + reuse detection |
| `GET` | `/api/v1/auth/me` | Authenticated | Current `@AuthenticationPrincipal` profile |
| `POST` | `/api/v1/auth/logout` | Authenticated | Blacklists Access JWT JTI + revokes refresh token |
| `POST` | `/api/v1/auth/logout-all` | Authenticated | Revokes all sessions across all devices |
| `POST` | `/api/v1/auth/change-password` | Authenticated | Updates Argon2id password & invalidates sessions |
| `GET` | `/api/v1/users/profile` | `user:read` | Authenticated user profile |
| `GET` | `/api/v1/users/by-email/{email}` | `@PreAuthorize` self OR `ADMIN` | Pre-invocation ownership check (IDOR defense) |
| `GET` | `/api/v1/users/{userId}` | `@PostAuthorize` self OR `ADMIN` | Post-invocation ownership check (IDOR defense) |
| `GET` | `/api/v1/manager/reports` | `manager:read` | Manager & Admin reports |
| `POST` | `/api/v1/manager/approvals` | `manager:write` | Manager & Admin approvals |
| `GET` | `/api/v1/admin/users` | `admin:read` | Lists all users |
| `PATCH` | `/api/v1/admin/users/{id}/role` | `admin:write` | Updates user role |
| `POST` | `/api/v1/admin/users/{id}/unlock` | `admin:write` | Unlocks a brute-force locked account |
| `POST` | `/api/v1/admin/users/{id}/revoke-sessions` | `admin:write` | Revokes all active sessions for a user |
| `GET` | `/api/v1/admin/audit-summary` | `audit:read` | Security store counts |

### Stateful Web, CSRF, Session, OAuth 2.0 & OIDC (`@Order(2)`)
| Method | Endpoint | Access Rule | Purpose |
|---|---|---|---|
| `GET` | `/web/csrf-token` | Public | Issues `XSRF-TOKEN` cookie + token JSON |
| `POST` | `/web/secure-action` | Authenticated + **CSRF Token** | Proves CSRF enforcement (403 without `X-XSRF-TOKEN`) |
| `GET` | `/web/session-info` | Authenticated | Inspects hardened `HttpSession` metadata |
| `GET` | `/web/auth-identity` | Authenticated | Compares `OAuth2User` vs `OidcUser` ID Token claims |
| `GET` | `/oauth2/authorization/github` | Public | Starts **OAuth 2.0** Authorization Code flow (GitHub) |
| `GET` | `/oauth2/authorization/google` | Public | Starts **OpenID Connect (OIDC 1.0)** flow (Google) |

---

## Getting Started

### Prerequisites
- **Java 21** (JDK 21)
- **Maven 3.9+** (or open directly in IntelliJ IDEA)

### Run Locally (Dev Profile — Zero Setup with H2)
```bash
mvn spring-boot:run
```

Dev demo accounts seeded automatically by [`DataInitializer`](src/main/java/com/hasanka/security/config/DataInitializer.java):
- `user@example.com` / `User@1234` (`USER`)
- `manager@example.com` / `Manager@1234` (`MANAGER`)
- `admin@example.com` / `Admin@1234` (`ADMIN`)

To try real GitHub/Google OAuth2/OIDC login locally, set `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, and `GOOGLE_CLIENT_SECRET` (see [`.env.example`](.env.example)), then visit `http://localhost:8080/oauth2/authorization/github` or `/oauth2/authorization/google`.

### Run Automated Tests
```bash
mvn test
```
