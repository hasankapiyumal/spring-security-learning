package com.hasanka.security.domain.entity;

import jakarta.persistence.*;
import lombok.*;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import java.time.Instant;
import java.util.UUID;

/**
 * Persistent User domain entity stored in the {@code users} table.
 *
 * <h3>Industry Design Best Practices Demonstrated Here</h3>
 * <ol>
 *   <li><b>UUID Primary Keys:</b> Prevents sequential ID enumeration attacks (e.g., guessing {@code /users/1}, {@code /users/2}).</li>
 *   <li><b>Separation from {@code UserDetails}:</b> Wrapped in {@code CustomUserDetails} so JPA/Hibernate
 *       concerns never leak into Spring Security's {@code SecurityContextHolder}.</li>
 *   <li><b>Argon2id + DelegatingPasswordEncoder Storage:</b> {@code password} stores algorithm-prefixed
 *       hashes ({@code {argon2}$argon2id$...}), allowing zero-downtime future algorithm upgrades.
 *       Nullable ONLY for federated OAuth2/OIDC accounts ({@code authProvider != LOCAL}).</li>
 *   <li><b>OAuth2 / OIDC Provider Tracking:</b> {@code authProvider}, {@code providerId}, and
 *       {@code emailVerified} prevent silent account takeover across identity providers.</li>
 *   <li><b>Brute-Force Lockout Fields:</b> {@code failedLoginAttempts}, {@code accountNonLocked},
 *       and {@code lockTime} enforce temporary lockout after consecutive bad passwords.</li>
 *   <li><b>Password Change Timestamp:</b> {@code passwordChangedAt} invalidates older JWTs immediately.</li>
 * </ol>
 */
@Entity
@Table(
        name = "users",
        indexes = {
                @Index(name = "idx_users_email", columnList = "email", unique = true)
        }
)
@EntityListeners(AuditingEntityListener.class)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(nullable = false, length = 80)
    private String firstName;

    @Column(nullable = false, length = 80)
    private String lastName;

    /**
     * Normalized (lowercase, trimmed) email address acting as the unique login username.
     */
    @Column(nullable = false, unique = true, length = 160)
    private String email;

    /**
     * Salted, algorithm-prefixed password hash (default: {@code {argon2}$argon2id$...}).
     * Null for pure OAuth2/OIDC federated users who do not have a local password.
     */
    @Column(nullable = true, length = 255)
    private String password;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    @Builder.Default
    private Role role = Role.USER;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    @Builder.Default
    private AuthProvider authProvider = AuthProvider.LOCAL;

    /**
     * External subject/user ID issued by the OAuth2/OIDC Identity Provider (e.g., Google 'sub' or GitHub 'id').
     */
    @Column(length = 120)
    private String providerId;

    @Column(nullable = false)
    @Builder.Default
    private boolean emailVerified = false;

    /**
     * False if the account is disabled (e.g., deactivated by an admin).
     */
    @Column(nullable = false)
    @Builder.Default
    private boolean enabled = true;

    /**
     * False while the account is temporarily locked due to repeated failed login attempts.
     */
    @Column(nullable = false)
    @Builder.Default
    private boolean accountNonLocked = true;

    /**
     * Counts consecutive invalid password attempts; reset to 0 on successful authentication.
     */
    @Column(nullable = false)
    @Builder.Default
    private int failedLoginAttempts = 0;

    /**
     * Timestamp when the account was locked; used to determine when the cooldown expires.
     */
    private Instant lockTime;

    /**
     * Timestamp of the most recent password update. Any JWT issued before this instant
     * is automatically rejected by {@code JwtAuthenticationFilter}.
     */
    private Instant passwordChangedAt;

    @CreatedDate
    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    @LastModifiedDate
    @Column(nullable = false)
    private Instant updatedAt;
}
