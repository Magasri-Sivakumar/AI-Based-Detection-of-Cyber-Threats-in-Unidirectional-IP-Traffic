package com.cyberthreats.service;

import com.cyberthreats.dto.AlertDtos.*;
import com.cyberthreats.model.SecurityAlert;
import com.cyberthreats.model.TrafficRecord;
import com.cyberthreats.model.User;
import com.cyberthreats.repository.SecurityAlertRepository;
import com.cyberthreats.repository.UserRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AlertService {

    private final SecurityAlertRepository alertRepository;
    private final UserRepository userRepository;
    private final ActivityLogService activityLogService;

    public AlertService(
            SecurityAlertRepository alertRepository,
            UserRepository userRepository,
            ActivityLogService activityLogService) {
        this.alertRepository = alertRepository;
        this.userRepository = userRepository;
        this.activityLogService = activityLogService;
    }

    @Transactional
    public SecurityAlert createAlertForThreat(TrafficRecord record) {
        if (record.getId() != null && alertRepository.existsByTrafficRecordId(record.getId())) {
            return null;
        }
        String category = record.getPredictedLabel();
        double confidence = record.getConfidenceScore() != null ? record.getConfidenceScore() : 0.75;
        SecurityAlert.Severity severity = determineSeverity(category, confidence, record.getPacketCount());

        SecurityAlert alert = new SecurityAlert();
        alert.setTrafficRecord(record);
        alert.setThreatCategory(category);
        alert.setSeverity(severity);
        alert.setStatus(SecurityAlert.Status.OPEN);
        alert.setConfidenceScore(confidence);
        alert.setSourceIp(record.getSourceIp());
        alert.setDestinationIp(record.getDestinationIp());
        alert.setDestinationPort(record.getDestinationPort());
        alert.setTitle(String.format("%s detected from %s", formatCategory(category), record.getSourceIp()));
        alert.setDescription(String.format(
                "Unidirectional %s flow %s:%s -> %s:%s (%d packets, %d bytes, %.1f ms) classified as %s with %.1f%% confidence.",
                record.getProtocol() != null ? record.getProtocol() : "IP",
                record.getSourceIp(),
                record.getSourcePort() != null ? record.getSourcePort() : 0,
                record.getDestinationIp(),
                record.getDestinationPort() != null ? record.getDestinationPort() : 0,
                record.getPacketCount() != null ? record.getPacketCount() : 0,
                record.getByteCount() != null ? record.getByteCount() : 0,
                record.getDurationMs() != null ? record.getDurationMs() : 0.0,
                category,
                confidence * 100.0
        ));
        return alertRepository.save(alert);
    }

    public Page<AlertDto> searchAlerts(
            String search,
            SecurityAlert.Severity severity,
            SecurityAlert.Status status,
            String category,
            int page,
            int size) {
        String cleanSearch = (search != null && !search.isBlank()) ? search.trim() : null;
        String cleanCat = (category != null && !category.isBlank()) ? category.trim() : null;
        PageRequest pageable = PageRequest.of(Math.max(0, page), Math.min(Math.max(1, size), 100), Sort.by(Sort.Direction.DESC, "createdAt"));
        return alertRepository.searchAlerts(cleanSearch, severity, status, cleanCat, pageable).map(AlertDto::from);
    }

    @Transactional
    public AlertDto updateStatus(Long alertId, UpdateAlertStatusRequest request, String username) {
        SecurityAlert alert = alertRepository.findById(alertId)
                .orElseThrow(() -> new IllegalArgumentException("Alert not found: " + alertId));

        User actor = userRepository.findByUsernameIgnoreCase(username).orElse(null);
        alert.setStatus(request.status());
        if (request.resolutionNotes() != null) {
            alert.setResolutionNotes(request.resolutionNotes().trim());
        }
        if (actor != null) {
            alert.setAssignedTo(actor);
        }

        SecurityAlert saved = alertRepository.save(alert);
        activityLogService.log(username, "ALERT_STATUS_UPDATED", "ALERTS",
                String.format("Updated alert #%d (%s) to %s", saved.getId(), saved.getThreatCategory(), saved.getStatus().name()));
        return AlertDto.from(saved);
    }

    public static SecurityAlert.Severity determineSeverity(String category, double confidence, Long packetCount) {
        if ("DOS_FLOOD".equals(category) || "DATA_EXFILTRATION".equals(category)) {
            return confidence >= 0.80 ? SecurityAlert.Severity.CRITICAL : SecurityAlert.Severity.HIGH;
        }
        if ("BRUTE_FORCE".equals(category) || "BOTNET_BEACON".equals(category)) {
            return confidence >= 0.85 ? SecurityAlert.Severity.HIGH : SecurityAlert.Severity.MEDIUM;
        }
        if ("PORT_SCAN".equals(category)) {
            if (packetCount != null && packetCount > 500) {
                return SecurityAlert.Severity.HIGH;
            }
            return SecurityAlert.Severity.MEDIUM;
        }
        return SecurityAlert.Severity.LOW;
    }

    private String formatCategory(String category) {
        return switch (category) {
            case "PORT_SCAN" -> "Port Scan";
            case "DOS_FLOOD" -> "DoS Flood";
            case "BRUTE_FORCE" -> "Brute Force";
            case "DATA_EXFILTRATION" -> "Data Exfiltration";
            case "BOTNET_BEACON" -> "Botnet Beacon";
            default -> category;
        };
    }
}
