package com.hasanka.security.config;

import com.hasanka.security.domain.entity.Role;
import com.hasanka.security.domain.entity.User;
import com.hasanka.security.domain.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Seeds development demo users (USER, MANAGER, ADMIN) on startup when
 * {@code app.security.seed-demo-users=true} (enabled ONLY in the default dev profile).
 *
 * <p><b>Production Rule:</b> {@code application-prod.yml} explicitly sets
 * {@code seed-demo-users: false}. Never ship default credentials into production!
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final SecurityProperties securityProperties;

    @Override
    public void run(String... args) {
        if (!securityProperties.isSeedDemoUsers()) {
            return;
        }

        seedUserIfMissing("Standard", "User", "user@example.com", "User@1234", Role.USER);
        seedUserIfMissing("Team", "Manager", "manager@example.com", "Manager@1234", Role.MANAGER);
        seedUserIfMissing("System", "Admin", "admin@example.com", "Admin@1234", Role.ADMIN);

        log.info("=================================================================");
        log.info("DEV DEMO ACCOUNTS READY (Disabled automatically in prod profile):");
        log.info("  USER    -> user@example.com    / User@1234");
        log.info("  MANAGER -> manager@example.com / Manager@1234");
        log.info("  ADMIN   -> admin@example.com   / Admin@1234");
        log.info("=================================================================");
    }

    private void seedUserIfMissing(String firstName, String lastName, String email, String rawPassword, Role role) {
        if (userRepository.existsByEmailIgnoreCase(email)) {
            return;
        }
        User user = User.builder()
                .firstName(firstName)
                .lastName(lastName)
                .email(email.toLowerCase())
                .password(passwordEncoder.encode(rawPassword))
                .role(role)
                .enabled(true)
                .accountNonLocked(true)
                .build();
        userRepository.save(user);
    }
}
