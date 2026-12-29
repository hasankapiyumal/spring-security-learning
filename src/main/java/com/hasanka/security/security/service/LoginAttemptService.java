package com.hasanka.security.security.service;

import com.hasanka.security.config.SecurityProperties;
import com.hasanka.security.domain.entity.User;
import com.hasanka.security.domain.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * Protects authentication endpoints against brute-force & credential-stuffing attacks by
 * tracking consecutive failed login attempts and enforcing a temporary account lockout.
 *
 * <h3>Security Flow</h3>
 * <ol>
 *   <li>On each {@code BadCredentialsException}, {@link #recordFailedAttempt(String)} increments
 *       {@code failedLoginAttempts}.</li>
 *   <li>Once {@code failedLoginAttempts >= maxFailedAttempts}, {@code accountNonLocked} becomes
 *       {@code false} and {@code lockTime} is stamped.</li>
 *   <li>Subsequent login attempts fail immediately with HTTP 423 Locked (even with the right password!)
 *       until either the cooldown window expires OR an Admin unlocks the account.</li>
 *   <li>On successful login, {@link #recordSuccessfulLogin(String)} resets the failure counter to 0.</li>
 * </ol>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class LoginAttemptService {

    private final UserRepository userRepository;
    private final SecurityProperties securityProperties;

    /**
     * Runs in {@link Propagation#REQUIRES_NEW} so failed-attempt increments and lockouts ALWAYS
     * persist to the database even when the caller throws {@code BadCredentialsException}.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordFailedAttempt(String email) {
        userRepository.findByEmailIgnoreCase(email).ifPresent(user -> {
            int maxAttempts = securityProperties.getLockout().getMaxFailedAttempts();
            int newAttempts = user.getFailedLoginAttempts() + 1;
            user.setFailedLoginAttempts(newAttempts);

            if (newAttempts >= maxAttempts && user.isAccountNonLocked()) {
                user.setAccountNonLocked(false);
                user.setLockTime(Instant.now());
                log.warn("Account locked due to {} consecutive failed login attempts: {}", newAttempts, user.getEmail());
            }

            userRepository.save(user);
        });
    }

    @Transactional
    public void recordSuccessfulLogin(String email) {
        userRepository.findByEmailIgnoreCase(email).ifPresent(user -> {
            if (user.getFailedLoginAttempts() > 0 || !user.isAccountNonLocked()) {
                user.setFailedLoginAttempts(0);
                user.setAccountNonLocked(true);
                user.setLockTime(null);
                userRepository.save(user);
            }
        });
    }

    /**
     * Checks whether a locked user's cooldown duration has elapsed. If so, automatically unlocks
     * the account and resets its failed attempt counter.
     *
     * @return {@code true} if the account was unlocked, {@code false} otherwise
     */
    @Transactional
    public boolean unlockIfCooldownExpired(User user) {
        if (user.isAccountNonLocked() || user.getLockTime() == null) {
            return false;
        }

        Duration lockDuration = Duration.ofMinutes(securityProperties.getLockout().getLockDurationMinutes());
        Instant unlockAt = user.getLockTime().plus(lockDuration);

        if (Instant.now().isAfter(unlockAt)) {
            user.setAccountNonLocked(true);
            user.setFailedLoginAttempts(0);
            user.setLockTime(null);
            userRepository.save(user);
            log.info("Account lockout cooldown expired; automatically unlocked: {}", user.getEmail());
            return true;
        }
        return false;
    }

    /**
     * Returns remaining lock minutes (minimum 1) if the user is currently locked, or 0 if unlocked.
     */
    public long getRemainingLockMinutes(User user) {
        if (user.isAccountNonLocked() || user.getLockTime() == null) {
            return 0L;
        }
        Duration lockDuration = Duration.ofMinutes(securityProperties.getLockout().getLockDurationMinutes());
        Instant unlockAt = user.getLockTime().plus(lockDuration);
        long remainingSeconds = Duration.between(Instant.now(), unlockAt).getSeconds();
        if (remainingSeconds <= 0) {
            return 0L;
        }
        return (remainingSeconds + 59) / 60; // ceil to minutes
    }

    /**
     * Administrative override to immediately unlock a locked user account.
     */
    @Transactional
    public void unlockAccount(UUID userId) {
        userRepository.findById(userId).ifPresent(user -> {
            user.setAccountNonLocked(true);
            user.setFailedLoginAttempts(0);
            user.setLockTime(null);
            userRepository.save(user);
            log.info("Account manually unlocked by administrator: {}", user.getEmail());
        });
    }
}
