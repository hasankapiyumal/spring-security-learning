package com.hasanka.security.security;

import com.hasanka.security.domain.entity.User;
import com.hasanka.security.domain.repository.UserRepository;
import com.hasanka.security.security.service.LoginAttemptService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Custom {@link UserDetailsService} implementation used by Spring Security's
 * {@code DaoAuthenticationProvider} during login AND by {@code JwtAuthenticationFilter}
 * on every authenticated request.
 *
 * <h3>How Spring Security Calls This Class</h3>
 * <ol>
 *   <li>During {@code POST /api/v1/auth/login}, {@code AuthenticationManager.authenticate(...)}
 *       delegates to {@code DaoAuthenticationProvider}, which calls {@link #loadUserByUsername(String)}.</li>
 *   <li>{@code DaoAuthenticationProvider} then verifies account flags ({@code isEnabled()},
 *       {@code isAccountNonLocked()}) and compares the raw password against the BCrypt hash using
 *       our configured {@code PasswordEncoder}.</li>
 * </ol>
 */
@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;
    private final LoginAttemptService loginAttemptService;

    @Override
    @Transactional
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        String normalizedEmail = username == null ? "" : username.trim().toLowerCase();

        User user = userRepository.findByEmailIgnoreCase(normalizedEmail)
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + normalizedEmail));

        // If the account was temporarily locked and the lockout cooldown has now elapsed,
        // automatically unlock the account before building CustomUserDetails.
        loginAttemptService.unlockIfCooldownExpired(user);

        return new CustomUserDetails(user);
    }
}
