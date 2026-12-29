package com.hasanka.security.domain.entity;

import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static com.hasanka.security.domain.entity.Permission.*;

/**
 * Application roles mapped to their allowed fine-grained {@link Permission} sets.
 *
 * <h3>Hierarchy Design</h3>
 * <ul>
 *   <li>{@link #USER}: Standard authenticated customer/employee ({@code user:read}, {@code user:write}).</li>
 *   <li>{@link #MANAGER}: Team lead with user permissions plus manager reporting/approval capabilities.</li>
 *   <li>{@link #ADMIN}: Full system administrator with user, manager, admin, and audit permissions.</li>
 * </ul>
 */
@Getter
@RequiredArgsConstructor
public enum Role {

    USER(Set.of(
            USER_READ,
            USER_WRITE
    )),

    MANAGER(Set.of(
            USER_READ,
            USER_WRITE,
            MANAGER_READ,
            MANAGER_WRITE
    )),

    ADMIN(Set.of(
            USER_READ,
            USER_WRITE,
            MANAGER_READ,
            MANAGER_WRITE,
            ADMIN_READ,
            ADMIN_WRITE,
            AUDIT_READ
    ));

    private final Set<Permission> permissions;

    /**
     * Converts this role and all of its permissions into Spring Security
     * {@link SimpleGrantedAuthority} objects.
     *
     * <p><b>Why include BOTH {@code ROLE_<NAME>} and each {@code permission.getAuthority()}?</b>
     * Spring Security's {@code hasRole("ADMIN")} checks for an authority literally named
     * {@code "ROLE_ADMIN"}, whereas {@code hasAuthority("admin:write")} checks for the exact
     * permission string. Emitting both allows controllers to use whichever expression best
     * communicates intent.
     */
    public List<SimpleGrantedAuthority> toGrantedAuthorities() {
        List<SimpleGrantedAuthority> authorities = new ArrayList<>(permissions.size() + 1);
        for (Permission permission : permissions) {
            authorities.add(new SimpleGrantedAuthority(permission.getAuthority()));
        }
        // Spring Security convention: roles MUST start with the "ROLE_" prefix
        authorities.add(new SimpleGrantedAuthority("ROLE_" + this.name()));
        return authorities;
    }
}
