package com.hasanka.security.security.oauth2;

import com.hasanka.security.domain.entity.AuthProvider;
import com.hasanka.security.domain.entity.Role;
import com.hasanka.security.domain.entity.User;
import com.hasanka.security.domain.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Safely maps an external OAuth 2.0 or OpenID Connect (OIDC) identity to a local {@link User}
 * record in our database so federated users receive our application's RBAC {@link Role} and
 * {@code Permission} authorities.
 *
 * <h3>Critical Security Defense: Preventing Cross-Provider Account Takeover</h3>
 * <p>Suppose Alice already registered locally with {@code alice@example.com}. If an attacker
 * registers an unverified {@code alice@example.com} account on an external OAuth2 provider and
 * logs in, blindly merging by email would hand over Alice's account! Therefore, we refuse to
 * link an existing account from a different provider unless the external IdP cryptographically
 * asserts {@code emailVerified == true}.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OAuth2UserProvisioningService {

    private final UserRepository userRepository;

    @Transactional
    public User provisionOrUpdate(
            AuthProvider provider,
            String providerId,
            String rawEmail,
            String firstName,
            String lastName,
            boolean emailVerified
    ) {
        if (rawEmail == null || rawEmail.isBlank()) {
            throw new OAuth2AuthenticationException(new OAuth2Error(
                    "missing_email",
                    "Email address could not be retrieved from " + provider + " provider.",
                    null
            ));
        }

        String normalizedEmail = rawEmail.trim().toLowerCase();

        return userRepository.findByEmailIgnoreCase(normalizedEmail)
                .map(existingUser -> updateExistingUser(existingUser, provider, providerId, firstName, lastName, emailVerified))
                .orElseGet(() -> createNewFederatedUser(provider, providerId, normalizedEmail, firstName, lastName, emailVerified));
    }

    private User updateExistingUser(
            User existing,
            AuthProvider incomingProvider,
            String providerId,
            String firstName,
            String lastName,
            boolean emailVerified
    ) {
        // Security check: never allow an unverified external email to merge into an existing account
        if (existing.getAuthProvider() != incomingProvider && !emailVerified) {
            throw new OAuth2AuthenticationException(new OAuth2Error(
                    "unverified_email_collision",
                    "An account already exists with this email under provider "
                            + existing.getAuthProvider()
                            + ". Verify your email with " + incomingProvider + " before linking.",
                    null
            ));
        }

        if (!existing.isEnabled()) {
            throw new OAuth2AuthenticationException(new OAuth2Error(
                    "account_disabled",
                    "This user account is disabled.",
                    null
            ));
        }

        existing.setFirstName(fallback(firstName, existing.getFirstName()));
        existing.setLastName(fallback(lastName, existing.getLastName()));
        if (existing.getProviderId() == null && providerId != null) {
            existing.setProviderId(providerId);
        }
        if (emailVerified) {
            existing.setEmailVerified(true);
        }

        log.debug("Updated existing user email={} via {} authentication", existing.getEmail(), incomingProvider);
        return userRepository.save(existing);
    }

    private User createNewFederatedUser(
            AuthProvider provider,
            String providerId,
            String normalizedEmail,
            String firstName,
            String lastName,
            boolean emailVerified
    ) {
        User newUser = User.builder()
                .firstName(fallback(firstName, "Federated"))
                .lastName(fallback(lastName, "User"))
                .email(normalizedEmail)
                .password(null) // Federated users do not store a local password
                .role(Role.USER) // Least privilege by default
                .authProvider(provider)
                .providerId(providerId)
                .emailVerified(emailVerified)
                .enabled(true)
                .accountNonLocked(true)
                .build();

        User saved = userRepository.save(newUser);
        log.info("Provisioned new {} user id={} email={}", provider, saved.getId(), saved.getEmail());
        return saved;
    }

    private String fallback(String candidate, String defaultValue) {
        return (candidate != null && !candidate.isBlank()) ? candidate.trim() : defaultValue;
    }
}
