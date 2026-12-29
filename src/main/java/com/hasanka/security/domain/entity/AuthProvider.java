package com.hasanka.security.domain.entity;

/**
 * Identifies how a {@link User} authenticates with this application.
 *
 * <ul>
 *   <li>{@link #LOCAL}: Email + Argon2id password managed directly by our app.</li>
 *   <li>{@link #GITHUB}: Delegated authentication via <b>OAuth 2.0</b> (UserInfo API, no ID Token).</li>
 *   <li>{@link #GOOGLE}: Federated authentication via <b>OpenID Connect (OIDC)</b> (signed ID Token JWT).</li>
 * </ul>
 */
public enum AuthProvider {
    LOCAL,
    GITHUB,
    GOOGLE
}
