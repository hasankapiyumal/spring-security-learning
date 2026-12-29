package com.hasanka.security.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.data.jpa.repository.config.EnableJpaAuditing;

/**
 * Enables Spring Data JPA Auditing so entities annotated with
 * {@code @EntityListeners(AuditingEntityListener.class)} automatically populate
 * {@code @CreatedDate} and {@code @LastModifiedDate} timestamps.
 *
 * <p>Kept in its own {@code @Configuration} class (rather than on the main
 * {@code @SpringBootApplication} class) so web-slice tests like {@code @WebMvcTest}
 * can run without requiring a JPA Metamodel bean.
 */
@Configuration
@EnableJpaAuditing
public class JpaAuditingConfig {
}
