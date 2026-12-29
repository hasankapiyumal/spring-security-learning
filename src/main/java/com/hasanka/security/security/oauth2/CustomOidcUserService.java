package com.hasanka.security.security.oauth2;

import com.hasanka.security.domain.entity.AuthProvider;
import com.hasanka.security.domain.entity.User;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;

/**
 * Custom <b>OpenID Connect (OIDC 1.0)</b> {@code OidcUserService} invoked by Spring Security
 * whenever a provider registration requests the {@code openid} scope (e.g., <b>Google</b>,
 * Auth0, Keycloak, Microsoft Entra ID).
 *
 * <h3>What Spring Security Already Verified Before Calling This Method</h3>
 * <ol>
 *   <li>Authorization Code exchange with PKCE / client secret at the IdP's Token Endpoint.</li>
 *   <li><b>ID Token JWT Validation:</b> Cryptographic RS256 signature verification against the
 *       IdP's published JWKS public keys, plus standard OIDC claim checks: {@code iss} (issuer),
 *       {@code aud} (matches our client_id), {@code exp} (not expired), and {@code nonce}
 *       (prevents replay attacks).</li>
 * </ol>
 *
 * <p>This service adds application-level security: enforcing {@code email_verified == true},
 * provisioning the local {@link User}, and attaching our app's RBAC {@code Role} + {@code Permission}
 * authorities onto the {@link OidcUser} principal!
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CustomOidcUserService extends OidcUserService {

    private final OAuth2UserProvisioningService provisioningService;

    @Override
    public OidcUser loadUser(OidcUserRequest userRequest) throws OAuth2AuthenticationException {
        OidcUser rawOidcUser = super.loadUser(userRequest);
        return enrichOidcUser(rawOidcUser);
    }

    /**
     * Extracted helper enabling clean unit/integration testing of OIDC ID Token claim checks
     * and RBAC authority mapping.
     */
    public OidcUser enrichOidcUser(OidcUser rawOidcUser) {
        OidcIdToken idToken = rawOidcUser.getIdToken();

        String subject = idToken.getSubject();
        String email = rawOidcUser.getEmail();
        Boolean emailVerifiedClaim = rawOidcUser.getEmailVerified();
        boolean emailVerified = Boolean.TRUE.equals(emailVerifiedClaim);

        // Industry OIDC security rule: NEVER trust an unverified email claim from an IdP!
        if (!emailVerified) {
            throw new OAuth2AuthenticationException(new OAuth2Error(
                    "email_not_verified",
                    "OIDC identity provider did not verify this email address (email_verified=false).",
                    null
            ));
        }

        String firstName = rawOidcUser.getGivenName() != null ? rawOidcUser.getGivenName() : "OIDC";
        String lastName = rawOidcUser.getFamilyName() != null ? rawOidcUser.getFamilyName() : "User";

        User localUser = provisioningService.provisionOrUpdate(
                AuthProvider.GOOGLE,
                subject,
                email,
                firstName,
                lastName,
                true
        );

        log.debug("Mapped OIDC user sub={} iss={} -> local email={} role={}",
                subject, idToken.getIssuer(), localUser.getEmail(), localUser.getRole());

        // Attach our application's RBAC Role + Permission authorities while preserving the verified OidcIdToken!
        return new DefaultOidcUser(
                localUser.getRole().toGrantedAuthorities(),
                idToken,
                rawOidcUser.getUserInfo(),
                "email"
        );
    }
}
