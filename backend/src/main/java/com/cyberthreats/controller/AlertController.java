package com.cyberthreats.controller;

import com.cyberthreats.dto.AlertDtos.*;
import com.cyberthreats.model.SecurityAlert;
import com.cyberthreats.service.AlertService;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    private final AlertService alertService;

    public AlertController(AlertService alertService) {
        this.alertService = alertService;
    }

    @GetMapping
    public ResponseEntity<Page<AlertDto>> listAlerts(
            @RequestParam(required = false) String search,
            @RequestParam(required = false) SecurityAlert.Severity severity,
            @RequestParam(required = false) SecurityAlert.Status status,
            @RequestParam(required = false) String category,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "15") int size) {
        return ResponseEntity.ok(alertService.searchAlerts(search, severity, status, category, page, size));
    }

    @PatchMapping("/{id}/status")
    public ResponseEntity<AlertDto> updateStatus(
            @PathVariable Long id,
            @Valid @RequestBody UpdateAlertStatusRequest request,
            Authentication auth) {
        return ResponseEntity.ok(alertService.updateStatus(id, request, auth.getName()));
    }
}
