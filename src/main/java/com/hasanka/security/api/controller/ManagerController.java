package com.hasanka.security.api.controller;

import com.hasanka.security.security.CustomUserDetails;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.Map;

/**
 * Demonstrates <b>Defense-in-Depth Authorization</b> for Manager endpoints:
 * <ol>
 *   <li><b>Layer 1 (Filter Chain):</b> {@code SecurityConfig} restricts {@code /api/v1/manager/**}
 *       to {@code MANAGER} and {@code ADMIN}.</li>
 *   <li><b>Layer 2 (Method Security):</b> Each method declares the exact fine-grained permission
 *       ({@code manager:read} vs {@code manager:write}) via {@code @PreAuthorize}.</li>
 * </ol>
 */
@RestController
@RequestMapping("/api/v1/manager")
public class ManagerController {

    @GetMapping("/reports")
    @PreAuthorize("hasAuthority('manager:read')")
    public ResponseEntity<Map<String, Object>> getTeamReports(
            @AuthenticationPrincipal CustomUserDetails currentUser
    ) {
        return ResponseEntity.ok(Map.of(
                "scope", "manager:read",
                "accessedBy", currentUser.getUsername(),
                "role", currentUser.getRole().name(),
                "message", "Team security & operational reports retrieved successfully.",
                "generatedAt", Instant.now().toString()
        ));
    }

    @PostMapping("/approvals")
    @PreAuthorize("hasAuthority('manager:write')")
    public ResponseEntity<Map<String, Object>> approveAction(
            @AuthenticationPrincipal CustomUserDetails currentUser
    ) {
        return ResponseEntity.ok(Map.of(
                "scope", "manager:write",
                "approvedBy", currentUser.getUsername(),
                "status", "APPROVED",
                "timestamp", Instant.now().toString()
        ));
    }
}
