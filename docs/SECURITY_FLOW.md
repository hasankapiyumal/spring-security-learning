# Deep Dive: How Spring Security Processes Every Request

This companion study guide explains the internal mechanics of every security flow implemented in this repository.

---

## 1. The Spring Security Filter Chain (`SecurityFilterChain`)

In Spring Boot, every incoming HTTP request passes through Tomcat's **Servlet Filter Chain** before it ever reaches Spring MVC (`DispatcherServlet`) or your `@RestController`.

Spring Security registers a single bridge filter (`DelegatingFilterProxy` -> `FilterChainProxy`) which delegates to our `SecurityFilterChain` bean in `SecurityConfig.java`:

```text
Incoming HTTP Request
  │
  ├── 1. HeaderWriterFilter            -> Adds X-Content-Type-Options, X-Frame-Options, CSP, Referrer-Policy
  ├── 2. CorsFilter                    -> Validates Origin / preflight OPTIONS against SecurityProperties.cors
  ├── 3. LogoutFilter                  -> (Bypassed; we handle stateless REST logout in AuthController)
  ├── 4. JwtAuthenticationFilter       -> [OUR CUSTOM FILTER] Parses Bearer JWT, verifies signature & blacklist,
  │                                       loads CustomUserDetails, sets SecurityContextHolder
  ├── 5. UsernamePasswordAuthFilter    -> (Not used directly; AuthService invokes AuthenticationManager explicitly)
  ├── 6. ExceptionTranslationFilter    -> Catches AuthenticationException (401 -> CustomAuthenticationEntryPoint)
  │                                       and AccessDeniedException (403 -> CustomAccessDeniedHandler)
  └── 7. AuthorizationFilter           -> Evaluates .authorizeHttpRequests(...) URL rules top-to-bottom
  │
  ▼
Spring MVC DispatcherServlet
  └── AOP Method Security Proxy        -> Evaluates @PreAuthorize(...) BEFORE invoking controller method
  └── Controller Method Executes
```

### Why `JwtAuthenticationFilter` Extends `OncePerRequestFilter`
Servlet containers can forward or dispatch a single HTTP request internally (e.g., error dispatches). Extending `OncePerRequestFilter` guarantees our JWT cryptographic verification and database check run **at most once per request**.

---

## 2. Login & Brute-Force Protection Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant AC as AuthController
    participant AS as AuthService
    participant AM as AuthenticationManager
    participant DAO as DaoAuthenticationProvider
    participant UDS as CustomUserDetailsService
    participant LAS as LoginAttemptService

    C->>AC: POST /api/v1/auth/login (email, password)
    AC->>AS: login(request)
    AS->>LAS: unlockIfCooldownExpired(user)
    alt Account is currently locked
        AS-->>C: 423 Locked (AUTH_ACCOUNT_LOCKED + remaining minutes)
    else Account is unlocked
        AS->>AM: authenticate(UsernamePasswordAuthenticationToken)
        AM->>DAO: authenticate(...)
        DAO->>UDS: loadUserByUsername(email)
        UDS-->>DAO: CustomUserDetails (BCrypt hash + authorities)
        DAO->>DAO: passwordEncoder.matches(raw, hash)
        alt Password Wrong
            DAO-->>AS: throws BadCredentialsException
            AS->>LAS: recordFailedAttempt(email) [REQUIRES_NEW tx]
            LAS->>LAS: Increment counter; lock if >= maxFailedAttempts
            AS-->>C: 401 Unauthorized (Generic "Invalid email or password.")
        else Password Matches
            DAO-->>AS: Authenticated Principal
            AS->>LAS: recordSuccessfulLogin(email) (reset counter to 0)
            AS->>AS: Mint Access JWT + Opaque Refresh Token (store SHA-256 hash)
            AS-->>C: 200 OK (AuthResponse)
        end
    end
```

### Crucial Spring Transactional Insight
Notice in `LoginAttemptService.java`:
```java
@Transactional(propagation = Propagation.REQUIRES_NEW)
public void recordFailedAttempt(String email)
```
Why `REQUIRES_NEW`? Because `AuthService.login()` rethrows `BadCredentialsException` (a `RuntimeException`). Without `REQUIRES_NEW` (and `noRollbackFor`), Spring would roll back the database increment on failed logins and brute-force lockout would silently stop working!

---

## 3. Refresh Token Rotation & Reuse Detection (RFC 9700)

Short-lived Access Tokens (15 minutes) limit the damage of a leaked JWT, while Refresh Tokens (7 days) let users stay signed in seamlessly. However, a long-lived Refresh Token is a high-value target — so we protect it with **three layers**:

1. **Hashed at Rest:** The raw 512-bit opaque token is returned to the client once; only `SHA-256(token)` is persisted in `refresh_tokens`.
2. **Single-Use Rotation:** Every `/api/v1/auth/refresh` revokes the old refresh token and issues a brand-new refresh token in the same `tokenFamily`.
3. **Reuse Detection:** If a previously revoked refresh token is ever presented again, it means either the attacker replayed a stolen token after the victim rotated it, or the victim used their old token after an attacker stole and rotated it. We immediately revoke **every token in that `tokenFamily`**.

```mermaid
sequenceDiagram
    participant Victim as Legitimate User
    participant Attacker as Token Thief
    participant API as AuthService

    Victim->>API: POST /login -> RT1 (family F1)
    Note over Attacker: Steals RT1 from device/network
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

## 4. Stateless JWT Revocation (`TokenBlacklist` + `passwordChangedAt`)

Because JWTs are self-contained, two common security edge cases arise:
1. **User logs out** with 12 minutes left on their Access JWT.
   - **Solution:** `POST /api/v1/auth/logout` stores the JWT's `jti` claim in `token_blacklist` until its natural `exp`. `JwtAuthenticationFilter` rejects any blacklisted `jti` with `401 AUTH_TOKEN_REVOKED`. An hourly `@Scheduled` job prunes expired rows.
2. **User changes their password** (e.g., after suspecting compromise) while another device still holds an active Access JWT.
   - **Solution:** `changePassword()` stamps `user.passwordChangedAt`, blacklists the current JWT's `jti`, and revokes all refresh tokens. Any older Access JWT whose `iat < passwordChangedAt` is rejected by `JwtAuthenticationFilter`.

---

## 5. Defense-in-Depth Authorization (URL Rules + `@PreAuthorize` + Ownership)

This project demonstrates all three authorization levels used in production Spring APIs:

1. **Coarse-Grained URL Rules (`SecurityConfig`):**
   ```java
   auth.requestMatchers("/api/v1/admin/**", "/actuator/**").hasRole("ADMIN");
   ```
2. **Fine-Grained Permission Method Security (`@PreAuthorize`):**
   ```java
   @GetMapping("/audit-summary")
   @PreAuthorize("hasAuthority('audit:read')")
   ```
3. **Object-Level Ownership Check (Preventing IDOR / BOLA):**
   ```java
   @GetMapping("/by-email/{email}")
   @PreAuthorize("#email.equalsIgnoreCase(authentication.name) or hasRole('ADMIN')")
   ```
   Without this check, an authenticated `USER` could change the path parameter from their own email to someone else's email and read another user's private profile (OWASP API Top 10 #1: Broken Object Level Authorization).
