package com.hasanka.security.domain.repository;

import com.hasanka.security.domain.entity.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Repository managing persistent {@link RefreshToken} records for rotation, reuse detection,
 * session revocation, and expired token cleanup.
 */
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    /**
     * Revokes every refresh token in a specific token family (called when refresh token reuse
     * is detected, signaling a probable session hijack).
     */
    @Modifying
    @Query("""
            UPDATE RefreshToken rt
               SET rt.revoked = true, rt.revokedAt = :now
             WHERE rt.tokenFamily = :family
               AND rt.revoked = false
            """)
    int revokeAllByTokenFamily(@Param("family") UUID family, @Param("now") Instant now);

    /**
     * Revokes all active refresh tokens belonging to a user (used for "logout from all devices",
     * password change, or admin account lock/revocation).
     */
    @Modifying
    @Query("""
            UPDATE RefreshToken rt
               SET rt.revoked = true, rt.revokedAt = :now
             WHERE rt.user.id = :userId
               AND rt.revoked = false
            """)
    int revokeAllActiveByUserId(@Param("userId") UUID userId, @Param("now") Instant now);

    /**
     * Deletes expired refresh tokens during scheduled maintenance.
     */
    @Modifying
    @Query("DELETE FROM RefreshToken rt WHERE rt.expiresAt < :now")
    int deleteAllExpiredBefore(@Param("now") Instant now);
}
