package com.hasanka.security.security;

import com.hasanka.security.domain.entity.AuthProvider;
import com.hasanka.security.domain.entity.Role;
import com.hasanka.security.domain.entity.User;
import lombok.Getter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

/**
 * Adapter bridging our JPA {@link User} entity to Spring Security's {@link UserDetails} interface.
 *
 * <h3>Why Separate {@code CustomUserDetails} from {@code User}?</h3>
 * <p>In small tutorials, people often write {@code class User implements UserDetails}.
 * In production systems, separating them is cleaner and safer:
 * <ul>
 *   <li>Your JPA entity stays focused on persistence and domain invariants.</li>
 *   <li>{@code CustomUserDetails} is an immutable snapshot placed inside the
 *       {@code SecurityContextHolder} — no risk of Hibernate {@code LazyInitializationException}
 *       when controllers or SpEL expressions read {@code @AuthenticationPrincipal}.</li>
 * </ul>
 */
@Getter
public class CustomUserDetails implements UserDetails {

    private final UUID userId;
    private final String email;
    private final String firstName;
    private final String lastName;
    private final String password;
    private final Role role;
    private final AuthProvider authProvider;
    private final boolean enabled;
    private final boolean accountNonLocked;
    private final Instant passwordChangedAt;
    private final Collection<? extends GrantedAuthority> authorities;

    public CustomUserDetails(User user) {
        this.userId = user.getId();
        this.email = user.getEmail();
        this.firstName = user.getFirstName();
        this.lastName = user.getLastName();
        this.password = user.getPassword() != null ? user.getPassword() : "";
        this.role = user.getRole();
        this.authProvider = user.getAuthProvider();
        this.enabled = user.isEnabled();
        this.accountNonLocked = user.isAccountNonLocked();
        this.passwordChangedAt = user.getPasswordChangedAt();
        this.authorities = List.copyOf(user.getRole().toGrantedAuthorities());
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    public String getPassword() {
        return password;
    }

    /**
     * Spring Security uses {@code getUsername()} as the canonical principal name
     * (available in SpEL as {@code authentication.name}). We use normalized email.
     */
    @Override
    public String getUsername() {
        return email;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return accountNonLocked;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }
}
