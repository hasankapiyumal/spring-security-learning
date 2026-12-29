package com.hasanka.security.domain.entity;

import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;

/**
 * Stores revoked Access Token {@code jti} (JWT ID) values until their natural expiration time.
 *
 * <h3>Why Do We Need a Token Blacklist with Stateless JWTs?</h3>
 * <p>A pure stateless JWT remains valid until its {@code exp} timestamp — meaning if a user clicks
 * <b>Logout</b> (or an Admin disables a compromised account), a stolen Access Token could still be
 * used for up to 15 minutes unless we check a revocation store.
 *
 * <p>By recording only the compact {@code jti} UUID until {@code expiresAt} (and periodically
 * purging expired rows via {@code @Scheduled}), we get instant logout revocation with minimal
 * storage overhead. In large distributed production clusters, this table is commonly backed by
 * <b>Redis</b> with a TTL equal to the remaining token lifetime.
 */
@Entity
@Table(
        name = "token_blacklist",
        indexes = {
                @Index(name = "idx_blacklist_expires_at", columnList = "expiresAt")
        }
)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class TokenBlacklist {

    /**
     * Unique JWT ID ('jti' claim) of the revoked access token.
     */
    @Id
    @Column(nullable = false, length = 64)
    private String jti;

    /**
     * Subject (user email) associated with the revoked token (useful for security auditing).
     */
    @Column(nullable = false, length = 160)
    private String subject;

    /**
     * Audit reason for revocation (e.g., USER_LOGOUT, PASSWORD_CHANGED, ADMIN_REVOKED).
     */
    @Column(nullable = false, length = 40)
    private String reason;

    /**
     * Natural expiration instant of the JWT. After this time, the JWT fails signature/exp
     * validation anyway, so this row can safely be deleted by the cleanup scheduler.
     */
    @Column(nullable = false)
    private Instant expiresAt;

    @Column(nullable = false)
    private Instant revokedAt;
}
