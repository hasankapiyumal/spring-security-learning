package com.hasanka.security.security.jwt;

import com.hasanka.security.config.SecurityProperties;
import com.hasanka.security.domain.entity.Role;
import com.hasanka.security.domain.entity.User;
import com.hasanka.security.security.CustomUserDetails;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.IncorrectClaimException;
import io.jsonwebtoken.security.SignatureException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Pure unit tests for {@link JwtService} verifying JWT signing, claim verification,
 * tampering detection, expiration handling, and refresh token hashing.
 */
class JwtServiceTest {

    private static final String TEST_SECRET =
            "VGVzdE9ubHlKV1RTZWNyZXRLZXlGb3JBdXRvbWF0ZWRTZWN1cml0eVRlc3RzMTIzNDU2Nzg5MA==";
    private static final String OTHER_SECRET =
            "QW5vdGhlclRlc3RTZWNyZXRLZXlGb3JTaWduYXR1cmVUYW1wZXJpbmdUZXN0MTIzNDU2Nzg5MA==";

    private JwtService jwtService;
    private CustomUserDetails sampleUser;

    @BeforeEach
    void setUp() {
        SecurityProperties properties = new SecurityProperties();
        properties.getJwt().setSecretKey(TEST_SECRET);
        properties.getJwt().setIssuer("test-issuer");
        properties.getJwt().setAccessTokenExpirationMs(300_000L);
        properties.getJwt().setRefreshTokenExpirationMs(3_600_000L);

        jwtService = new JwtService(properties);

        User user = User.builder()
                .id(UUID.randomUUID())
                .firstName("Alice")
                .lastName("Developer")
                .email("alice@example.com")
                .password("encoded-hash")
                .role(Role.MANAGER)
                .enabled(true)
                .accountNonLocked(true)
                .build();
        sampleUser = new CustomUserDetails(user);
    }

    @Test
    @DisplayName("Should generate a valid HS256 access JWT containing standard and custom claims")
    void shouldGenerateAndValidateAccessToken() {
        String token = jwtService.generateAccessToken(sampleUser);
        Claims claims = jwtService.parseAndValidateAccessToken(token);

        assertThat(claims.getSubject()).isEqualTo("alice@example.com");
        assertThat(claims.getIssuer()).isEqualTo("test-issuer");
        assertThat(claims.getId()).isNotBlank();
        assertThat(claims.get(JwtService.CLAIM_USER_ID, String.class)).isEqualTo(sampleUser.getUserId().toString());
        assertThat(claims.get(JwtService.CLAIM_ROLE, String.class)).isEqualTo("MANAGER");
        assertThat(claims.get(JwtService.CLAIM_TOKEN_TYPE, String.class)).isEqualTo(JwtService.TOKEN_TYPE_ACCESS);

        @SuppressWarnings("unchecked")
        List<String> authorities = claims.get(JwtService.CLAIM_AUTHORITIES, List.class);
        assertThat(authorities).contains("ROLE_MANAGER", "manager:read", "manager:write", "user:read");
    }

    @Test
    @DisplayName("Should reject a JWT signed with a different secret key")
    void shouldRejectTokenSignedWithWrongKey() {
        SecurityProperties attackerProps = new SecurityProperties();
        attackerProps.getJwt().setSecretKey(OTHER_SECRET);
        attackerProps.getJwt().setIssuer("test-issuer");
        JwtService attackerJwtService = new JwtService(attackerProps);

        String forgedToken = attackerJwtService.generateAccessToken(sampleUser);

        assertThatThrownBy(() -> jwtService.parseAndValidateAccessToken(forgedToken))
                .isInstanceOf(SignatureException.class);
    }

    @Test
    @DisplayName("Should reject a JWT with an unexpected issuer claim")
    void shouldRejectTokenWithWrongIssuer() {
        SecurityProperties otherIssuerProps = new SecurityProperties();
        otherIssuerProps.getJwt().setSecretKey(TEST_SECRET);
        otherIssuerProps.getJwt().setIssuer("rogue-issuer");
        JwtService otherIssuerService = new JwtService(otherIssuerProps);

        String token = otherIssuerService.generateAccessToken(sampleUser);

        assertThatThrownBy(() -> jwtService.parseAndValidateAccessToken(token))
                .isInstanceOf(IncorrectClaimException.class);
    }

    @Test
    @DisplayName("Should reject an expired JWT")
    void shouldRejectExpiredToken() {
        SecurityProperties expiredProps = new SecurityProperties();
        expiredProps.getJwt().setSecretKey(TEST_SECRET);
        expiredProps.getJwt().setIssuer("test-issuer");
        expiredProps.getJwt().setAccessTokenExpirationMs(-5_000L);
        JwtService expiredJwtService = new JwtService(expiredProps);

        String expiredToken = expiredJwtService.generateAccessToken(sampleUser);

        assertThatThrownBy(() -> jwtService.parseAndValidateAccessToken(expiredToken))
                .isInstanceOf(ExpiredJwtException.class);
    }

    @Test
    @DisplayName("Should generate unique opaque refresh tokens and deterministic SHA-256 hashes")
    void shouldGenerateAndHashOpaqueRefreshTokens() {
        String token1 = jwtService.generateOpaqueRefreshToken();
        String token2 = jwtService.generateOpaqueRefreshToken();

        assertThat(token1).isNotEqualTo(token2);
        assertThat(token1.length()).isGreaterThanOrEqualTo(80);

        String hash1 = jwtService.hashRefreshToken(token1);
        String hash1Again = jwtService.hashRefreshToken(token1);
        String hash2 = jwtService.hashRefreshToken(token2);

        assertThat(hash1).hasSize(64).isEqualTo(hash1Again).isNotEqualTo(hash2);
    }
}
