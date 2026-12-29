package com.hasanka.security.security.jwt;

import com.hasanka.security.security.CustomUserDetails;
import com.hasanka.security.security.CustomUserDetailsService;
import com.hasanka.security.security.service.TokenRevocationService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

/**
 * Custom Servlet Filter executed ONCE per incoming HTTP request inside Spring Security's
 * {@code SecurityFilterChain} (registered immediately before {@code UsernamePasswordAuthenticationFilter}).
 *
 * <h3>Step-by-Step Execution Flow</h3>
 * <ol>
 *   <li>Inspect the {@code Authorization} header for a {@code Bearer <jwt>} token.
 *       If missing, do nothing and delegate to the remaining filters (public routes proceed;
 *       protected routes hit {@code CustomAuthenticationEntryPoint} with HTTP 401).</li>
 *   <li>Cryptographically verify the JWT signature, issuer, expiration, and {@code type=ACCESS}.</li>
 *   <li>Check {@link TokenRevocationService} to ensure this token's {@code jti} has not been
 *       revoked via Logout or Admin action.</li>
 *   <li>Load fresh {@link CustomUserDetails} so role changes, account locks, or disabling take
 *       effect immediately rather than waiting for token expiration.</li>
 *   <li>Verify the token was NOT issued before {@code passwordChangedAt}.</li>
 *   <li>Create an authenticated {@link UsernamePasswordAuthenticationToken} and store it in
 *       {@link SecurityContextHolder} for the lifetime of this single stateless request.</li>
 * </ol>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    public static final String BEARER_PREFIX = "Bearer ";
    public static final String AUTH_ERROR_CODE_ATTR = "security.auth.error.code";
    public static final String AUTH_ERROR_MESSAGE_ATTR = "security.auth.error.message";

    private final JwtService jwtService;
    private final CustomUserDetailsService userDetailsService;
    private final TokenRevocationService tokenRevocationService;

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {

        // Step 1: Extract the Authorization header
        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authHeader == null || !authHeader.startsWith(BEARER_PREFIX)) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = authHeader.substring(BEARER_PREFIX.length()).trim();
        if (token.isEmpty()) {
            filterChain.doFilter(request, response);
            return;
        }

        // Only populate SecurityContext if not already authenticated in this filter chain
        if (SecurityContextHolder.getContext().getAuthentication() == null) {
            authenticateFromJwt(token, request);
        }

        // Always continue the chain — downstream AuthorizationFilter decides whether this route
        // requires authentication or specific roles/permissions.
        filterChain.doFilter(request, response);
    }

    private void authenticateFromJwt(String token, HttpServletRequest request) {
        try {
            // Step 2: Cryptographically verify signature, issuer, expiry, and token type
            Claims claims = jwtService.parseAndValidateAccessToken(token);
            String jti = claims.getId();
            String username = claims.getSubject();

            // Step 3: Reject immediately if token was explicitly blacklisted (e.g., after logout)
            if (tokenRevocationService.isAccessTokenBlacklisted(jti)) {
                log.debug("Rejected blacklisted JWT jti={} for user={}", jti, username);
                markAuthError(request, "AUTH_TOKEN_REVOKED", "Access token has been revoked. Please log in again.");
                return;
            }

            // Step 4: Load fresh user state from DB (ensures disabled/locked accounts are blocked immediately)
            CustomUserDetails userDetails = (CustomUserDetails) userDetailsService.loadUserByUsername(username);

            if (!userDetails.isEnabled()) {
                markAuthError(request, "AUTH_ACCOUNT_DISABLED", "User account is disabled.");
                return;
            }

            if (!userDetails.isAccountNonLocked()) {
                markAuthError(request, "AUTH_ACCOUNT_LOCKED", "User account is temporarily locked.");
                return;
            }

            // Step 5: Reject tokens issued before the user's latest password change
            if (isIssuedBeforePasswordChange(claims.getIssuedAt(), userDetails.getPasswordChangedAt())) {
                log.debug("Rejected JWT issued prior to password change for user={}", username);
                markAuthError(request, "AUTH_TOKEN_STALE", "Session invalidated due to password change. Please log in again.");
                return;
            }

            // Step 6: Build authenticated principal and attach HTTP request metadata (IP, sessionId)
            UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                    userDetails,
                    null, // Credentials are null after authentication (never keep secrets in SecurityContext)
                    userDetails.getAuthorities()
            );
            authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

            // Use a fresh empty SecurityContext to avoid race conditions across threads
            var context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(authToken);
            SecurityContextHolder.setContext(context);

        } catch (ExpiredJwtException ex) {
            log.debug("Expired JWT received on {}: {}", request.getRequestURI(), ex.getMessage());
            SecurityContextHolder.clearContext();
            markAuthError(request, "AUTH_TOKEN_EXPIRED", "Access token has expired. Use your refresh token to obtain a new one.");
        } catch (JwtException | IllegalArgumentException ex) {
            log.debug("Invalid JWT received on {}: {}", request.getRequestURI(), ex.getMessage());
            SecurityContextHolder.clearContext();
            markAuthError(request, "AUTH_INVALID_TOKEN", "Invalid or malformed access token.");
        } catch (UsernameNotFoundException ex) {
            log.debug("JWT subject no longer exists: {}", ex.getMessage());
            SecurityContextHolder.clearContext();
            markAuthError(request, "AUTH_INVALID_TOKEN", "Invalid authentication credentials.");
        }
    }

    private boolean isIssuedBeforePasswordChange(Date issuedAt, Instant passwordChangedAt) {
        if (issuedAt == null || passwordChangedAt == null) {
            return false;
        }
        // JWT 'iat' has second-level precision; truncate passwordChangedAt to whole seconds for accurate comparison
        Instant tokenIssuedAt = issuedAt.toInstant().truncatedTo(ChronoUnit.SECONDS);
        Instant pwdChangedSec = passwordChangedAt.truncatedTo(ChronoUnit.SECONDS);
        return tokenIssuedAt.isBefore(pwdChangedSec);
    }

    private void markAuthError(HttpServletRequest request, String code, String message) {
        request.setAttribute(AUTH_ERROR_CODE_ATTR, code);
        request.setAttribute(AUTH_ERROR_MESSAGE_ATTR, message);
    }
}
