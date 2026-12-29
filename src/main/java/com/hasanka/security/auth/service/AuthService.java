package com.hasanka.security.auth.service;

import com.hasanka.security.auth.dto.*;
import com.hasanka.security.common.exception.SecurityDomainException;
import com.hasanka.security.domain.entity.RefreshToken;
import com.hasanka.security.domain.entity.Role;
import com.hasanka.security.domain.entity.User;
import com.hasanka.security.domain.repository.RefreshTokenRepository;
import com.hasanka.security.domain.repository.UserRepository;
import com.hasanka.security.security.CustomUserDetails;
import com.hasanka.security.security.jwt.JwtAuthenticationFilter;
import com.hasanka.security.security.jwt.JwtService;
import com.hasanka.security.security.service.LoginAttemptService;
import com.hasanka.security.security.service.TokenRevocationService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

/**
 * Orchestrates the complete end-to-end authentication lifecycle:
 * <ul>
 *   <li>User Registration (with BCrypt hashing & Mass Assignment protection)</li>
 *   <li>Login (delegating to Spring Security's {@link AuthenticationManager} + brute-force lockout)</li>
 *   <li>Refresh Token Rotation with automatic Reuse Detection</li>
 *   <li>Single-session Logout (Access JWT JTI blacklisting + refresh token revocation)</li>
 *   <li>Global Logout from all devices</li>
 *   <li>Authenticated Password Change with automatic session invalidation</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final LoginAttemptService loginAttemptService;
    private final TokenRevocationService tokenRevocationService;

    /**
     * Registers a new standard {@link Role#USER} account and returns an initial token pair.
     */
    @Transactional
    public AuthResponse register(RegisterRequest request) {
        String normalizedEmail = request.email().trim().toLowerCase();

        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw SecurityDomainException.duplicateEmail(normalizedEmail);
        }

        User user = User.builder()
                .firstName(request.firstName().trim())
                .lastName(request.lastName().trim())
                .email(normalizedEmail)
                // Always hash with BCrypt before persisting — never store plaintext passwords!
                .password(passwordEncoder.encode(request.password()))
                // Public registration ALWAYS assigns the least-privileged role (Role.USER)
                .role(Role.USER)
                .enabled(true)
                .accountNonLocked(true)
                .build();

        User savedUser = userRepository.save(user);
        log.info("Registered new user id={} email={}", savedUser.getId(), savedUser.getEmail());

        return issueTokenPair(savedUser, UUID.randomUUID());
    }

    /**
     * Authenticates a user using Spring Security's {@link AuthenticationManager} and enforces
     * brute-force lockout protection.
     *
     * <p>Notice {@code noRollbackFor}: we never roll back security audit updates if login fails.
     */
    @Transactional(noRollbackFor = {SecurityDomainException.class, BadCredentialsException.class, LockedException.class})
    public AuthResponse login(LoginRequest request) {
        String normalizedEmail = request.email().trim().toLowerCase();

        // Pre-check lock status to return an informative 423 Locked response with remaining cooldown
        userRepository.findByEmailIgnoreCase(normalizedEmail).ifPresent(user -> {
            loginAttemptService.unlockIfCooldownExpired(user);
            if (!user.isAccountNonLocked()) {
                long remainingMinutes = loginAttemptService.getRemainingLockMinutes(user);
                throw SecurityDomainException.accountLocked(remainingMinutes);
            }
        });

        try {
            // Delegates to DaoAuthenticationProvider -> CustomUserDetailsService + BCryptPasswordEncoder
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(normalizedEmail, request.password())
            );

            // Authentication succeeded -> reset failed login counter
            loginAttemptService.recordSuccessfulLogin(normalizedEmail);

            CustomUserDetails principal = (CustomUserDetails) authentication.getPrincipal();
            User user = userRepository.findById(principal.getUserId())
                    .orElseThrow(() -> SecurityDomainException.userNotFound(normalizedEmail));

            log.info("Successful login for email={}", normalizedEmail);
            return issueTokenPair(user, UUID.randomUUID());

        } catch (BadCredentialsException ex) {
            // Increment failed login counter in a REQUIRES_NEW transaction so it always persists!
            loginAttemptService.recordFailedAttempt(normalizedEmail);
            log.warn("Failed login attempt for email={}", normalizedEmail);
            throw ex;
        } catch (LockedException ex) {
            long remainingMinutes = userRepository.findByEmailIgnoreCase(normalizedEmail)
                    .map(loginAttemptService::getRemainingLockMinutes)
                    .orElse(15L);
            throw SecurityDomainException.accountLocked(remainingMinutes);
        }
    }

    /**
     * Exchanges a valid opaque Refresh Token for a brand-new Access JWT + rotated Refresh Token.
     *
     * <h3>Why {@code noRollbackFor = SecurityDomainException.class}?</h3>
     * <p>If a revoked refresh token is presented (token reuse attack!), we revoke the ENTIRE
     * {@code tokenFamily} in the database and throw {@code SecurityDomainException}. Without
     * {@code noRollbackFor}, Spring would roll back our emergency revocation!
     */
    @Transactional(noRollbackFor = SecurityDomainException.class)
    public AuthResponse refresh(RefreshTokenRequest request) {
        String incomingHash = jwtService.hashRefreshToken(request.refreshToken());

        RefreshToken storedToken = refreshTokenRepository.findByTokenHash(incomingHash)
                .orElseThrow(() -> SecurityDomainException.invalidToken("Refresh token is invalid or unrecognized."));

        Instant now = Instant.now();

        // CRITICAL SECURITY CHECK: Reuse Detection!
        // If this token was ALREADY used/revoked previously, someone (attacker or legitimate client)
        // is replaying a stolen token. Revoke the entire session family immediately!
        if (storedToken.isRevoked()) {
            int revokedCount = refreshTokenRepository.revokeAllByTokenFamily(storedToken.getTokenFamily(), now);
            log.error("SECURITY ALERT: Refresh token reuse detected for userId={} family={}. Revoked {} token(s).",
                    storedToken.getUser().getId(), storedToken.getTokenFamily(), revokedCount);
            throw SecurityDomainException.tokenReuseDetected();
        }

        if (storedToken.isExpired()) {
            storedToken.setRevoked(true);
            storedToken.setRevokedAt(now);
            refreshTokenRepository.save(storedToken);
            throw SecurityDomainException.invalidToken("Refresh token has expired. Please log in again.");
        }

        User user = storedToken.getUser();
        loginAttemptService.unlockIfCooldownExpired(user);
        if (!user.isEnabled() || !user.isAccountNonLocked()) {
            storedToken.setRevoked(true);
            storedToken.setRevokedAt(now);
            refreshTokenRepository.save(storedToken);
            throw SecurityDomainException.invalidToken("User account is disabled or locked.");
        }

        // Rotate: generate a new refresh token in the SAME tokenFamily and mark the old one revoked
        String newRawRefreshToken = jwtService.generateOpaqueRefreshToken();
        String newRefreshTokenHash = jwtService.hashRefreshToken(newRawRefreshToken);

        storedToken.setRevoked(true);
        storedToken.setRevokedAt(now);
        storedToken.setReplacedByTokenHash(newRefreshTokenHash);
        refreshTokenRepository.save(storedToken);

        RefreshToken rotatedToken = RefreshToken.builder()
                .tokenHash(newRefreshTokenHash)
                .tokenFamily(storedToken.getTokenFamily())
                .user(user)
                .expiresAt(now.plusMillis(jwtService.getRefreshTokenExpirationMs()))
                .revoked(false)
                .build();
        refreshTokenRepository.save(rotatedToken);

        CustomUserDetails userDetails = new CustomUserDetails(user);
        String newAccessToken = jwtService.generateAccessToken(userDetails);

        log.debug("Rotated refresh token for email={} family={}", user.getEmail(), storedToken.getTokenFamily());

        return AuthResponse.bearer(
                newAccessToken,
                jwtService.getAccessTokenExpirationSeconds(),
                newRawRefreshToken,
                UserProfileResponse.from(user)
        );
    }

    /**
     * Logs out the current session by blacklisting the current Access JWT's {@code jti}
     * and (if supplied) revoking the associated Refresh Token.
     */
    @Transactional
    public void logout(String authorizationHeader, LogoutRequest logoutRequest) {
        blacklistBearerTokenIfPresent(authorizationHeader, "USER_LOGOUT");

        if (logoutRequest != null && logoutRequest.refreshToken() != null && !logoutRequest.refreshToken().isBlank()) {
            String tokenHash = jwtService.hashRefreshToken(logoutRequest.refreshToken());
            refreshTokenRepository.findByTokenHash(tokenHash).ifPresent(rt -> {
                if (!rt.isRevoked()) {
                    rt.setRevoked(true);
                    rt.setRevokedAt(Instant.now());
                    refreshTokenRepository.save(rt);
                }
            });
        }
    }

    /**
     * Revokes ALL active refresh tokens across every device for the authenticated user
     * and blacklists the current Access JWT.
     */
    @Transactional
    public int logoutAllDevices(CustomUserDetails currentUser, String authorizationHeader) {
        blacklistBearerTokenIfPresent(authorizationHeader, "USER_LOGOUT_ALL");
        return tokenRevocationService.revokeAllRefreshTokensForUser(currentUser.getUserId());
    }

    /**
     * Changes the authenticated user's password and invalidates ALL active sessions (both
     * refresh tokens and existing access tokens).
     */
    @Transactional
    public void changePassword(
            CustomUserDetails currentUser,
            ChangePasswordRequest request,
            String authorizationHeader
    ) {
        User user = userRepository.findById(currentUser.getUserId())
                .orElseThrow(() -> SecurityDomainException.userNotFound(currentUser.getUsername()));

        if (!passwordEncoder.matches(request.currentPassword(), user.getPassword())) {
            throw SecurityDomainException.invalidCurrentPassword();
        }

        user.setPassword(passwordEncoder.encode(request.newPassword()));
        // Any Access JWT issued strictly before this second is automatically rejected by JwtAuthenticationFilter
        user.setPasswordChangedAt(Instant.now().truncatedTo(ChronoUnit.SECONDS));
        userRepository.save(user);

        // Immediately blacklist the currently used JWT and revoke all refresh tokens across all devices
        blacklistBearerTokenIfPresent(authorizationHeader, "PASSWORD_CHANGED");
        tokenRevocationService.revokeAllRefreshTokensForUser(user.getId());

        log.info("Password changed and all sessions revoked for email={}", user.getEmail());
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    private AuthResponse issueTokenPair(User user, UUID tokenFamily) {
        CustomUserDetails userDetails = new CustomUserDetails(user);
        String accessToken = jwtService.generateAccessToken(userDetails);

        String rawRefreshToken = jwtService.generateOpaqueRefreshToken();
        String refreshTokenHash = jwtService.hashRefreshToken(rawRefreshToken);

        RefreshToken refreshTokenEntity = RefreshToken.builder()
                .tokenHash(refreshTokenHash)
                .tokenFamily(tokenFamily)
                .user(user)
                .expiresAt(Instant.now().plusMillis(jwtService.getRefreshTokenExpirationMs()))
                .revoked(false)
                .build();
        refreshTokenRepository.save(refreshTokenEntity);

        return AuthResponse.bearer(
                accessToken,
                jwtService.getAccessTokenExpirationSeconds(),
                rawRefreshToken,
                UserProfileResponse.from(user)
        );
    }

    private void blacklistBearerTokenIfPresent(String authorizationHeader, String reason) {
        if (authorizationHeader == null || !authorizationHeader.startsWith(JwtAuthenticationFilter.BEARER_PREFIX)) {
            return;
        }
        String rawJwt = authorizationHeader.substring(JwtAuthenticationFilter.BEARER_PREFIX.length()).trim();
        try {
            Claims claims = jwtService.parseAndValidateAccessToken(rawJwt);
            tokenRevocationService.blacklistAccessToken(
                    claims.getId(),
                    claims.getSubject(),
                    claims.getExpiration().toInstant(),
                    reason
            );
        } catch (JwtException ex) {
            // Token is already invalid/expired — nothing to blacklist
            log.debug("Skipping blacklist during {}: token already invalid ({})", reason, ex.getMessage());
        }
    }
}
