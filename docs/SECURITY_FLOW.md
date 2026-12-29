# Deep Dive: How Spring Security Processes Every Request

This companion study guide explains the internal mechanics of all 12 security concepts implemented in this repository.

---

## 1. Dual `SecurityFilterChain` Architecture (`@Order(1)` vs `@Order(2)`)

Real-world enterprise apps often expose **both** a stateless mobile/SPA REST API (`/api/**`) and stateful browser/OAuth2/OIDC login flows (`/web/**`, `/oauth2/**`). Instead of weakening global security (e.g., disabling CSRF everywhere), Spring Security 6 lets you define multiple ordered `SecurityFilterChain` beans:

- **`@Order(1) apiSecurityFilterChain` (`/api/**`, `/actuator/**`):**
  - `SessionCreationPolicy.STATELESS` (zero `HttpSession` / `JSESSIONID`)
  - Authenticates via `JwtAuthenticationFilter` (`Authorization: Bearer <jwt>`)
  - CSRF disabled **only** here because browsers never auto-send `Authorization` headers on cross-site requests.
- **`@Order(2) webAndOAuth2SecurityFilterChain` (`/web/**`, `/oauth2/**`, `/login/**`):**
  - `SessionCreationPolicy.IF_REQUIRED` with `sessionFixation().changeSessionId()` and `maximumSessions(1)`
  - **CSRF ENABLED** via `CookieCsrfTokenRepository.withHttpOnlyFalse()` + `SpaCsrfTokenRequestHandler` (BREACH XOR masking)
  - OAuth 2.0 (GitHub) & OpenID Connect 1.0 (Google) `oauth2Login(...)`

---

## 2. Password Hashing Upgrade: Why Argon2id + `DelegatingPasswordEncoder` Beats BCrypt

- **Argon2id (OWASP #1 Recommendation):** Memory-hard (configurable RAM + iterations + parallelism), making GPU/ASIC password cracking orders of magnitude more expensive than CPU-only BCrypt, and supports long passphrases up to 128+ characters without BCrypt's 72-byte truncation limit.
- **`DelegatingPasswordEncoder`:** Stores an algorithm prefix (`{argon2}$argon2id$...` or `{bcrypt}$2a$12$...`) alongside each hash. When your organization upgrades password algorithms years later, existing users' `{bcrypt}` hashes keep verifying seamlessly without mass password resets.

---

## 3. JWT Validation (RFC 8725) & Stateless Revocation

Every incoming `Bearer` JWT goes through **7 validation gates** in `JwtService` + `JwtAuthenticationFilter`:
1. **Cryptographic Signature (HS256)** verified against our 256-bit `SecretKey`.
2. **Issuer (`iss`)** matches `app.security.jwt.issuer`.
3. **Audience (`aud`)** matches `app.security.jwt.audience` (prevents cross-service token replay).
4. **Temporal Claims (`nbf`, `exp`)** checked with bounded clock skew (`30s`).
5. **Token Type Guard (`type = ACCESS`)** ensures non-access tokens are never accepted.
6. **JTI Blacklist (`TokenBlacklist`)** rejects logged-out tokens immediately.
7. **Live DB State & `passwordChangedAt`** rejects disabled/locked users and tokens minted before a password change.

---

## 4. Refresh Token Rotation & Reuse Detection (RFC 9700)

```mermaid
sequenceDiagram
    participant Victim as Legitimate User
    participant Attacker as Token Thief
    participant API as AuthService

    Victim->>API: POST /login -> RT1 (family F1, stored as SHA-256 hash)
    Note over Attacker: Steals RT1
    Attacker->>API: POST /refresh (RT1)
    API-->>Attacker: 200 OK -> RT2 (family F1), RT1 marked REVOKED
    Victim->>API: POST /refresh (RT1)
    Note over API: RT1 is ALREADY REVOKED -> REUSE DETECTED!
    API->>API: Revoke ALL tokens in family F1 (including RT2!)
    API-->>Victim: 401 AUTH_TOKEN_REUSE_DETECTED
    Attacker->>API: POST /refresh (RT2)
    API-->>Attacker: 401 AUTH_TOKEN_REUSE_DETECTED (Session neutralized!)
```

---

## 5. CSRF Protection & Session Security (Stateful Chain)

### How SPA Double-Submit Cookie + BREACH Protection Works
1. Client calls `GET /web/csrf-token` -> Spring Security writes the `XSRF-TOKEN` cookie (`HttpOnly=false` so the SPA's own same-origin JS can read it) and masks form tokens with `XorCsrfTokenRequestAttributeHandler` (stopping BREACH compression attacks).
2. On every mutating request (`POST`, `PUT`, `PATCH`, `DELETE`), the SPA copies the cookie value into the `X-XSRF-TOKEN` HTTP header.
3. A malicious cross-site page **cannot read** our `XSRF-TOKEN` cookie due to the browser's Same-Origin Policy, so forged requests fail with **403 Forbidden**.

### Session Hardening Checklist (`application.yml` + `application-prod.yml`)
- `sessionFixation().changeSessionId()` -> rotates session ID upon login.
- `maximumSessions(1)` + `HttpSessionEventPublisher` -> limits concurrent sessions per user.
- `tracking-modes: cookie` -> disables insecure `;jsessionid=` URL rewriting.
- `cookie.http-only: true`, `same-site: lax`, and `secure: true` (prod HTTPS-only).

---

## 6. OAuth 2.0 vs. OpenID Connect (OIDC 1.0)

| Aspect | Plain OAuth 2.0 (GitHub in this repo) | OpenID Connect 1.0 (Google in this repo) |
|---|---|---|
| **Purpose** | Delegated **Authorization** to call APIs | Federated **Authentication** built on top of OAuth 2.0 |
| **Scope** | `read:user, user:email` (NO `openid`) | **`openid`**, `profile`, `email` |
| **Tokens Returned** | OAuth2 Access Token (provider-specific) | OAuth2 Access Token **+ signed ID Token (JWT)** |
| **Identity Verification** | App must call provider's REST `/user` UserInfo API | Spring verifies ID Token RS256 signature via provider's JWKS + `iss`, `aud`, `exp`, `nonce` |
| **Spring Hook** | `CustomOAuth2UserService` (`OAuth2User`) | `CustomOidcUserService` (`OidcUser`) |
| **Account Takeover Guard** | Rejects merging unverified email into an existing `LOCAL` account | Enforces `email_verified == true` before provisioning/linking |

---

## 7. Method-Level Security (`@PreAuthorize` vs. `@PostAuthorize`)

- **`@PreAuthorize`** (`GET /api/v1/users/by-email/{email}`): Runs **before** the database query when the ownership identifier (`#email`) is already a method parameter.
- **`@PostAuthorize`** (`GET /api/v1/users/{userId}`): Runs **after** loading the entity by UUID so SpEL can inspect `returnObject.body.email.equalsIgnoreCase(authentication.name) or hasRole('ADMIN')`, preventing Broken Object Level Authorization (IDOR).
