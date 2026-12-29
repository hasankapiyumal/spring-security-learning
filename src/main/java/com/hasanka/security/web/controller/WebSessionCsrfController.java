package com.hasanka.security.web.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Endpoints governed by {@code @Order(2) webAndOAuth2SecurityFilterChain} demonstrating:
 * <ul>
 *   <li><b>CSRF Protection:</b> {@code GET /web/csrf-token} triggers Spring Security 6's deferred
 *       {@link CsrfToken} generation (setting the {@code XSRF-TOKEN} cookie) and {@code POST /web/secure-action}
 *       proves that mutating stateful requests REQUIRE a valid CSRF token (403 without it!).</li>
 *   <li><b>Session Security:</b> {@code GET /web/session-info} inspects the hardened {@link HttpSession}.</li>
 *   <li><b>OAuth 2.0 vs. OpenID Connect (OIDC):</b> {@code GET /web/auth-identity} compares
 *       {@link OAuth2User} (OAuth 2.0) vs. {@link OidcUser} (OIDC ID Token JWT claims).</li>
 * </ul>
 */
@RestController
@RequestMapping("/web")
public class WebSessionCsrfController {

    /**
     * Public endpoint for SPAs/learners to bootstrap the CSRF token.
     * Accessing {@code csrfToken.getToken()} forces Spring Security 6's deferred CsrfToken
     * to materialize and write the {@code XSRF-TOKEN} cookie on the HTTP response.
     */
    @GetMapping("/csrf-token")
    public ResponseEntity<Map<String, String>> csrfToken(CsrfToken csrfToken) {
        return ResponseEntity.ok(Map.of(
                "headerName", csrfToken.getHeaderName(),
                "parameterName", csrfToken.getParameterName(),
                "token", csrfToken.getToken()
        ));
    }

    /**
     * State-changing endpoint protected by BOTH authentication AND Spring Security's CSRF Filter.
     * Calling this POST without a valid {@code X-XSRF-TOKEN} header or {@code _csrf} parameter
     * is automatically rejected with HTTP 403 Forbidden BEFORE this method ever executes.
     */
    @PostMapping("/secure-action")
    public ResponseEntity<Map<String, Object>> performCsrfProtectedAction(Authentication authentication) {
        return ResponseEntity.ok(Map.of(
                "status", "ACCEPTED",
                "message", "CSRF token verified and stateful action succeeded.",
                "performedBy", authentication.getName(),
                "timestamp", Instant.now().toString()
        ));
    }

    /**
     * Inspects the active server-side session (masking most of the session ID for safety)
     * to demonstrate session security properties.
     */
    @GetMapping("/session-info")
    public ResponseEntity<Map<String, Object>> sessionInfo(
            HttpServletRequest request,
            Authentication authentication
    ) {
        HttpSession session = request.getSession(false);
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("authenticatedAs", authentication.getName());
        info.put("hasActiveSession", session != null);
        if (session != null) {
            String id = session.getId();
            String maskedId = id.length() > 6 ? id.substring(0, 4) + "****" + id.substring(id.length() - 2) : "****";
            info.put("maskedSessionId", maskedId);
            info.put("createdAt", Instant.ofEpochMilli(session.getCreationTime()).toString());
            info.put("maxInactiveIntervalSeconds", session.getMaxInactiveInterval());
        }
        return ResponseEntity.ok(info);
    }

    /**
     * Demonstrates the concrete runtime difference between <b>OAuth 2.0</b> ({@link OAuth2User})
     * and <b>OpenID Connect (OIDC 1.0)</b> ({@link OidcUser} with a signed {@link OidcIdToken}).
     */
    @GetMapping("/auth-identity")
    public ResponseEntity<Map<String, Object>> authIdentity(Authentication authentication) {
        Object principal = authentication.getPrincipal();
        List<String> authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("principalName", authentication.getName());
        result.put("authorities", authorities);

        if (principal instanceof OidcUser oidcUser) {
            result.put("protocol", "OpenID Connect (OIDC 1.0)");
            result.put("hasIdToken", oidcUser.getIdToken() != null);
            if (oidcUser.getIdToken() != null) {
                OidcIdToken idToken = oidcUser.getIdToken();
                Map<String, Object> idTokenClaims = new LinkedHashMap<>();
                idTokenClaims.put("iss", idToken.getIssuer() != null ? idToken.getIssuer().toString() : null);
                idTokenClaims.put("sub", idToken.getSubject());
                idTokenClaims.put("aud", idToken.getAudience());
                idTokenClaims.put("email", oidcUser.getEmail());
                idTokenClaims.put("email_verified", oidcUser.getEmailVerified());
                idTokenClaims.put("nonce", idToken.getNonce());
                result.put("idTokenClaims", idTokenClaims);
            }
        } else if (principal instanceof OAuth2User oauth2User) {
            result.put("protocol", "OAuth 2.0");
            result.put("hasIdToken", false);
            result.put("oauth2AttributeKeys", oauth2User.getAttributes().keySet());
        } else {
            result.put("protocol", "Local Authentication");
            result.put("hasIdToken", false);
        }

        return ResponseEntity.ok(result);
    }
}
