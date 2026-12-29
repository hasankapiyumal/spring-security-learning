package com.hasanka.security.domain.entity;

import jakarta.persistence.*;
import lombok.*;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import java.time.Instant;
import java.util.UUID;

/**
 * Persistent Refresh Token entity supporting <b>Refresh Token Rotation</b> and
 * <b>Token Reuse Detection</b> (OAuth 2.0 Security Best Current Practice / RFC 9700).
 *
 * <h3>How Industry-Standard Refresh Token Rotation Works</h3>
 * <ol>
 *   <li>When a user logs in, we generate a high-entropy random Refresh Token, return the raw token
 *       to the client ONCE, and store only its <b>SHA-256 hash</b> ({@code tokenHash}) in the DB.
 *       (If the database is ever breached, attackers cannot impersonate users with hashed tokens.)</li>
 *   <li>Every login creates a {@code tokenFamily} UUID representing that device/session chain.</li>
 *   <li>When the client calls {@code /api/v1/auth/refresh}, we mark the current token as
 *       {@code revoked = true}, link {@code replacedByTokenHash}, and issue a brand-new Refresh Token
 *       in the <b>same {@code tokenFamily}</b>.</li>
 *   <li><b>Reuse Detection (Compromise Mitigation):</b> If an attacker or client ever presents a
 *       refresh token that was ALREADY revoked, it strongly indicates token theft! We immediately
 *       revoke <b>every token in that {@code tokenFamily}</b>, forcing re-authentication.</li>
 * </ol>
 */
@Entity
@Table(
        name = "refresh_tokens",
        indexes = {
                @Index(name = "idx_refresh_token_hash", columnList = "tokenHash", unique = true),
                @Index(name = "idx_refresh_token_family", columnList = "tokenFamily"),
                @Index(name = "idx_refresh_token_expires", columnList = "expiresAt")
        }
)
@EntityListeners(AuditingEntityListener.class)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RefreshToken {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    /**
     * SHA-256 hex digest of the raw refresh token sent to the client.
     */
    @Column(nullable = false, unique = true, length = 64)
    private String tokenHash;

    /**
     * Identifies the rotation lineage for a single login session.
     */
    @Column(nullable = false)
    private UUID tokenFamily;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(nullable = false)
    private Instant expiresAt;

    @Column(nullable = false)
    @Builder.Default
    private boolean revoked = false;

    private Instant revokedAt;

    /**
     * Hash of the newer refresh token that replaced this one during rotation (for audit trail).
     */
    @Column(length = 64)
    private String replacedByTokenHash;

    @CreatedDate
    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    public boolean isExpired() {
        return Instant.now().isAfter(this.expiresAt);
    }
}
