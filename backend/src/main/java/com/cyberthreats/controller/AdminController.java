package com.cyberthreats.controller;

import com.cyberthreats.dto.AuthDtos.UserDto;
import com.cyberthreats.model.ActivityLog;
import com.cyberthreats.model.User;
import com.cyberthreats.service.ReportAndAdminService;
import org.springframework.data.domain.Page;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final ReportAndAdminService service;

    public AdminController(ReportAndAdminService service) {
        this.service = service;
    }

    public record UpdateUserRequest(User.Role role, Boolean enabled) {}

    @GetMapping("/users")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<List<UserDto>> listUsers() {
        return ResponseEntity.ok(service.listUsers());
    }

    @PatchMapping("/users/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<UserDto> updateUser(
            @PathVariable Long id,
            @RequestBody UpdateUserRequest request,
            Authentication auth) {
        return ResponseEntity.ok(service.updateUser(id, request.role(), request.enabled(), auth.getName()));
    }

    @GetMapping("/activity")
    public ResponseEntity<Page<ActivityLog>> listActivity(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return ResponseEntity.ok(service.listActivity(page, size));
    }
}
