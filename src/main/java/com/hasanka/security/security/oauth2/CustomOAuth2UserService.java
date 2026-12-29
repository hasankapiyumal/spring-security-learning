package com.hasanka.security.security.oauth2;

import com.hasanka.security.domain.entity.AuthProvider;
import com.hasanka.security.domain.entity.User;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Custom <b>OAuth 2.0</b> {@code OAuth2UserService} invoked by Spring Security for non-OIDC
 * providers such as <b>GitHub</b> (when the {@code openid} scope is NOT used).
 *
 * <h3>Educational Contrast: OAuth 2.0 vs. OpenID Connect (OIDC)</h3>
 * <ul>
 *   <li><b>This class (Plain OAuth 2.0):</b> Spring Security executes the Authorization Code flow,
 *       receives an OAuth2 <em>Access Token</em> (opaque or provider-specific), and calls the
 *       provider's REST UserInfo endpoint (e.g., {@code https://api.github.com/user}) to retrieve
 *       a JSON map of attributes. There is <b>NO standardized ID Token JWT</b>.</li>
 *   <li><b>{@link CustomOidcUserService} (OpenID Connect):</b> Adds a standardized identity layer
 *       on top of OAuth 2.0 with a cryptographically signed <b>ID Token JWT</b> verified via JWKS.</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CustomOAuth2UserService extends DefaultOAuth2UserService {

    private final OAuth2UserProvisioningService provisioningService;

    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        // 1. Delegate to Spring's default service to call the provider's UserInfo endpoint
        OAuth2User rawUser = super.loadUser(userRequest);
        String registrationId = userRequest.getClientRegistration().getRegistrationId();

        return enrichOAuth2User(registrationId, rawUser);
    }

    /**
     * Extracted helper so unit/integration tests can directly exercise attribute mapping,
     * user provisioning, and RBAC authority attachment cleanly.
     */
    public OAuth2User enrichOAuth2User(String registrationId, OAuth2User rawUser) {
        Map<String, Object> attrs = rawUser.getAttributes();
        AuthProvider provider = "github".equalsIgnoreCase(registrationId)
                ? AuthProvider.GITHUB
                : AuthProvider.LOCAL;

        String providerId = String.valueOf(attrs.getOrDefault("id", ""));
        String login = attrs.get("login") != null ? String.valueOf(attrs.get("login")) : "github-user";
        String email = attrs.get("email") != null
                ? String.valueOf(attrs.get("email"))
                : login + "@users.noreply.github.com";

        String fullName = attrs.get("name") != null ? String.valueOf(attrs.get("name")).trim() : login;
        String[] nameParts = fullName.split("\\s+", 2);
        String firstName = nameParts[0];
        String lastName = nameParts.length > 1 ? nameParts[1] : "User";

        // Plain OAuth2 providers like GitHub do not assert email_verified in /user payload by default
        boolean emailVerified = Boolean.TRUE.equals(attrs.get("email_verified"));

        User localUser = provisioningService.provisionOrUpdate(
                provider,
                providerId,
                email,
                firstName,
                lastName,
                emailVerified
        );

        // Include normalized 'email' so Authentication.getName() matches our canonical email identifier
        Map<String, Object> enrichedAttributes = new LinkedHashMap<>(attrs);
        enrichedAttributes.put("email", localUser.getEmail());
        enrichedAttributes.put("app_user_id", localUser.getId().toString());
        enrichedAttributes.put("auth_protocol", "OAUTH2");

        log.debug("Mapped OAuth 2.0 user ({}) -> local email={} role={}", registrationId, localUser.getEmail(), localUser.getRole());

        return new DefaultOAuth2User(
                localUser.getRole().toGrantedAuthorities(),
                enrichedAttributes,
                "email"
        );
    }
}
