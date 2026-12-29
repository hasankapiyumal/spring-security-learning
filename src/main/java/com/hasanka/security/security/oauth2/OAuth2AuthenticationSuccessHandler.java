package com.hasanka.security.security.oauth2;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.hasanka.security.auth.dto.AuthResponse;
import com.hasanka.security.security.jwt.TokenIssuanceService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Executed upon successful OAuth 2.0 or OpenID Connect (OIDC) login.
 *
 * <p>Bridges federated browser login into our stateless REST API by issuing our application's
 * Access JWT + Refresh Token pair, while clearly showing whether the login used plain
 * <b>OAuth 2.0</b> or <b>OpenID Connect (OIDC)</b> (including safe ID Token claims).
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OAuth2AuthenticationSuccessHandler implements AuthenticationSuccessHandler {

    private final TokenIssuanceService tokenIssuanceService;
    private final ObjectMapper objectMapper;

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication
    ) throws IOException {

        Object principal = authentication.getPrincipal();
        String email = authentication.getName();
        boolean isOidc = principal instanceof OidcUser;

        if (principal instanceof OAuth2User oauth2User && oauth2User.getAttribute("email") != null) {
            email = String.valueOf(oauth2User.getAttribute("email"));
        }

        AuthResponse tokens = tokenIssuanceService.issueTokenPairForEmail(email);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("protocol", isOidc ? "OpenID Connect (OIDC 1.0)" : "OAuth 2.0");
        payload.put("message", "Federated authentication succeeded. Use the issued Bearer token for /api/** requests.");
        payload.put("tokens", tokens);

        if (principal instanceof OidcUser oidcUser && oidcUser.getIdToken() != null) {
            OidcIdToken idToken = oidcUser.getIdToken();
            Map<String, Object> safeIdTokenClaims = new LinkedHashMap<>();
            safeIdTokenClaims.put("iss", idToken.getIssuer() != null ? idToken.getIssuer().toString() : null);
            safeIdTokenClaims.put("sub", idToken.getSubject());
            safeIdTokenClaims.put("aud", idToken.getAudience());
            safeIdTokenClaims.put("email_verified", oidcUser.getEmailVerified());
            safeIdTokenClaims.put("exp", idToken.getExpiresAt());
            payload.put("oidcIdTokenClaims", safeIdTokenClaims);
        }

        log.info("Federated {} login completed for email={}", payload.get("protocol"), email);

        response.setStatus(HttpServletResponse.SC_OK);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(response.getOutputStream(), payload);
    }
}
