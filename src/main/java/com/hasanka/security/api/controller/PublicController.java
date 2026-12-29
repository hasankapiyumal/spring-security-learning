package com.hasanka.security.api.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

/**
 * Demonstrates publicly accessible endpoints configured via {@code permitAll()} in
 * {@code SecurityConfig}. No {@code Authorization} header is required.
 */
@RestController
@RequestMapping("/api/v1/public")
public class PublicController {

    @GetMapping("/info")
    public ResponseEntity<Map<String, Object>> info() {
        return ResponseEntity.ok(Map.of(
                "application", "Spring Security Learning Reference API",
                "securityModel", "Stateless JWT + Refresh Token Rotation + RBAC/Permissions",
                "timestamp", Instant.now().toString()
        ));
    }
}
