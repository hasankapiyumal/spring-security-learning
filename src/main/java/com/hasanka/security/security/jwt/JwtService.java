package com.hasanka.security.security.jwt;

import com.hasanka.security.config.SecurityProperties;
import com.hasanka.security.security.CustomUserDetails;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

/**
 * Core cryptographic service responsible for minting, parsing, and strictly verifying JSON Web
 * Tokens (JWTs) following <b>RFC 8725 (JWT Best Current Practices)</b>, as well as generating
 * and hashing opaque Refresh Tokens.
 *
 * <h3>Anatomy of Our Access JWT</h3>
 * <pre>
 * Header:    { "alg": "HS256" }
 * Payload:   {
 *              "iss": "spring-security-learning",       // Issuer (verified on every parse)
 *              "aud": ["spring-security-learning-api"], // Audience (prevents cross-service token replay!)
 *              "sub": "alice@example.com",              // Subject (user's unique email)
 *              "jti": "9b1deb4d-3b7d-4bad-9bdd-...",    // Unique Token ID (used for logout blacklisting)
 *              "uid": "2f9e2c1a-...",                   // User UUID
 *              "role": "USER",                          // Primary role
 *              "authorities": ["user:read", "ROLE_USER"],
 *              "type": "ACCESS",                        // Explicit token type guard
 *              "nbf": 1735489000,                       // Not-before epoch seconds
 *              "iat": 1735489000,                       // Issued-at epoch seconds
 *              "exp": 1735489900                        // Expiration epoch seconds (short-lived!)
 *            }
 * Signature: HMACSHA256(base64Url(header) + "." + base64Url(payload), secretKey)
 * </pre>
 *
 * <p><b>Security Reminder:</b> JWT payloads are Base64URL-encoded, NOT encrypted! Never put
 * passwords, credit cards, or secrets inside JWT claims — anyone holding the token can decode it.
 */
@Service
public class JwtService {

    public static final String CLAIM_USER_ID = "uid";
    public static final String CLAIM_ROLE = "role";
    public static final String CLAIM_AUTHORITIES = "authorities";
    public static final String CLAIM_TOKEN_TYPE = "type";
    public static final String TOKEN_TYPE_ACCESS = "ACCESS";

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final SecurityProperties securityProperties;
    private final SecretKey signingKey;

    public JwtService(SecurityProperties securityProperties) {
        this.securityProperties = securityProperties;
        // Decode the Base64 secret into a JCA SecretKey. JJWT enforces minimum 256-bit key length for HS256.
        byte[] keyBytes = Decoders.BASE64.decode(securityProperties.getJwt().getSecretKey());
        this.signingKey = Keys.hmacShaKeyFor(keyBytes);
    }

    /**
     * Mints a signed, short-lived Access JWT for the authenticated user.
     */
    public String generateAccessToken(CustomUserDetails userDetails) {
        Instant now = Instant.now();
        Instant expiresAt = now.plusMillis(securityProperties.getJwt().getAccessTokenExpirationMs());

        List<String> authorities = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        return Jwts.builder()
                .id(UUID.randomUUID().toString())                // 'jti' claim for revocation/blacklisting
                .issuer(securityProperties.getJwt().getIssuer()) // 'iss' claim verified on every request
                .audience().add(securityProperties.getJwt().getAudience()).and() // 'aud' claim (RFC 8725)
                .subject(userDetails.getUsername())              // 'sub' claim (normalized email)
                .claim(CLAIM_USER_ID, userDetails.getUserId().toString())
                .claim(CLAIM_ROLE, userDetails.getRole().name())
                .claim(CLAIM_AUTHORITIES, authorities)
                .claim(CLAIM_TOKEN_TYPE, TOKEN_TYPE_ACCESS)
                .notBefore(Date.from(now))                       // 'nbf' prevents premature token use
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiresAt))
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();
    }

    /**
     * Generates a cryptographically strong, 512-bit opaque Refresh Token string (Base64URL-encoded).
     *
     * <p><b>Why use an opaque random token for Refresh Tokens instead of another JWT?</b>
     * Because Refresh Tokens MUST be validated against the database anyway (for rotation, reuse
     * detection, and immediate revocation). Using a pure high-entropy random value keeps it compact,
     * leaks zero metadata, and prevents clients from accidentally sending a refresh token as an
     * access token.
     */
    public String generateOpaqueRefreshToken() {
        byte[] randomBytes = new byte[64];
        SECURE_RANDOM.nextBytes(randomBytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
    }

    /**
     * Computes a deterministic SHA-256 hex digest of a raw refresh token so we only store the
     * hash in the database (never the raw token).
     */
    public String hashRefreshToken(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashed);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable in JVM", ex);
        }
    }

    /**
     * Cryptographically verifies the JWT signature, issuer ({@code iss}), audience ({@code aud}),
     * not-before ({@code nbf}), expiration ({@code exp}), and token type ({@code type=ACCESS}).
     *
     * @throws io.jsonwebtoken.JwtException if any cryptographic or claim validation fails
     */
    public Claims parseAndValidateAccessToken(String token) {
        return Jwts.parser()
                .verifyWith(signingKey)
                .requireIssuer(securityProperties.getJwt().getIssuer())
                .requireAudience(securityProperties.getJwt().getAudience())
                .require(CLAIM_TOKEN_TYPE, TOKEN_TYPE_ACCESS)
                .clockSkewSeconds(securityProperties.getJwt().getClockSkewSeconds())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public long getAccessTokenExpirationSeconds() {
        return securityProperties.getJwt().getAccessTokenExpirationMs() / 1000L;
    }

    public long getRefreshTokenExpirationMs() {
        return securityProperties.getJwt().getRefreshTokenExpirationMs();
    }
}
