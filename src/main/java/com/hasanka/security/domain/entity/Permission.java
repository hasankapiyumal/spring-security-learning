package com.hasanka.security.domain.entity;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

/**
 * Fine-grained permissions (authorities) used in Role-Based + Permission-Based Access Control.
 *
 * <h3>Educational Note: Roles vs. Permissions in Spring Security</h3>
 * <ul>
 *   <li><b>Role</b> (e.g., {@code ROLE_ADMIN}): A high-level job title or group. Checked via
 *       {@code hasRole("ADMIN")} (Spring automatically prepends {@code ROLE_}).</li>
 *   <li><b>Permission / Authority</b> (e.g., {@code admin:write}): A specific action on a resource.
 *       Checked via {@code hasAuthority("admin:write")}.</li>
 * </ul>
 *
 * <p>In real-world enterprise apps, checking granular permissions on sensitive endpoints decouples
 * business rules from role names — if a new role like {@code AUDITOR} is introduced later, you only
 * map {@code AUDIT_READ} to it without modifying every controller's {@code @PreAuthorize} rule.
 */
@Getter
@RequiredArgsConstructor
public enum Permission {

    USER_READ("user:read"),
    USER_WRITE("user:write"),

    MANAGER_READ("manager:read"),
    MANAGER_WRITE("manager:write"),

    ADMIN_READ("admin:read"),
    ADMIN_WRITE("admin:write"),
    AUDIT_READ("audit:read");

    /**
     * Exact authority string registered in Spring Security's {@code GrantedAuthority}.
     */
    private final String authority;
}
