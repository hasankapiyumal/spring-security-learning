package com.hasanka.security.security.service;

import com.hasanka.security.domain.entity.TokenBlacklist;
import com.hasanka.security.domain.repository.RefreshTokenRepository;
import com.hasanka.security.domain.repository.TokenBlacklistRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

/**
 * Manages immediate Access Token revocation (via JTI blacklisting), Refresh Token revocation,
 * and scheduled cleanup of expired security records.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TokenRevocationService {

    private final TokenBlacklistRepository tokenBlacklistRepository;
    private final RefreshTokenRepository refreshTokenRepository;

    /**
     * Records an access token's unique {@code jti} in the blacklist until its natural expiration.
     * Any subsequent request bearing this JWT is rejected with HTTP 401 by {@code JwtAuthenticationFilter}.
     */
    @Transactional
    public void blacklistAccessToken(String jti, String subject, Instant expiresAt, String reason) {
        if (jti == null || jti.isBlank() || tokenBlacklistRepository.existsByJti(jti)) {
            return;
        }
        TokenBlacklist entry = TokenBlacklist.builder()
                .jti(jti)
                .subject(subject)
                .reason(reason)
                .expiresAt(expiresAt)
                .revokedAt(Instant.now())
                .build();
        tokenBlacklistRepository.save(entry);
        log.debug("Blacklisted access token jti={} for subject={} reason={}", jti, subject, reason);
    }

    @Transactional(readOnly = true)
    public boolean isAccessTokenBlacklisted(String jti) {
        return jti != null && tokenBlacklistRepository.existsByJti(jti);
    }

    @Transactional
    public int revokeAllRefreshTokensForUser(UUID userId) {
        int count = refreshTokenRepository.revokeAllActiveByUserId(userId, Instant.now());
        log.info("Revoked {} active refresh token(s) for userId={}", count, userId);
        return count;
    }

    /**
     * Runs once every hour to delete already-expired rows from {@code token_blacklist} and
     * {@code refresh_tokens}, keeping lookup tables fast and bounded in size.
     */
    @Scheduled(fixedRate = 3_600_000L)
    @Transactional
    public void purgeExpiredTokens() {
        Instant now = Instant.now();
        int purgedBlacklist = tokenBlacklistRepository.deleteAllExpiredBefore(now);
        int purgedRefresh = refreshTokenRepository.deleteAllExpiredBefore(now);
        if (purgedBlacklist > 0 || purgedRefresh > 0) {
            log.info("Scheduled security cleanup removed {} expired blacklist entries and {} expired refresh tokens",
                    purgedBlacklist, purgedRefresh);
        }
    }
}
