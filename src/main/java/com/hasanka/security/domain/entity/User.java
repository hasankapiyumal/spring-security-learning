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
 *   <li><b>Separation from {@code UserDetails}:</b> Instead of having this JPA entity directly
 *       implement Spring Security's {@code UserDetails}, we wrap it in {@code CustomUserDetails}.
 *       This prevents Hibernate/JPA concerns from leaking into the SecurityContext.</li>
 *   <li><b>Brute-Force Lockout Fields:</b> {@code failedLoginAttempts}, {@code accountNonLocked},
 *       and {@code lockTime} allow temporary lockout after consecutive bad passwords.</li>
 *   <li><b>Password Change Timestamp:</b> {@code passwordChangedAt} lets us reject any JWT minted
 *       before the user's most recent password change.</li>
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
     * BCrypt salted password hash (never plain text!).
     * BCrypt outputs a 60-character string containing algorithm version, cost factor, salt, and hash.
     */
    @Column(nullable = false, length = 120)
    private String password;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    @Builder.Default
    private Role role = Role.USER;

    /**
     * False if the account is disabled (e.g., deactivated by an admin or awaiting email verification).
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
