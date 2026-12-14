package com.cyberthreats.dto;

import com.cyberthreats.model.SecurityAlert;
import jakarta.validation.constraints.NotNull;

import java.time.Instant;

public class AlertDtos {

    public record AlertDto(
            Long id,
            Long trafficRecordId,
            String title,
            String threatCategory,
            String severity,
            String status,
            double confidenceScore,
            String sourceIp,
            String destinationIp,
            Integer destinationPort,
            String description,
            String assignedTo,
            String resolutionNotes,
            Instant createdAt,
            Instant updatedAt
    ) {
        public static AlertDto from(SecurityAlert a) {
            return new AlertDto(
                    a.getId(),
                    a.getTrafficRecord() != null ? a.getTrafficRecord().getId() : null,
                    a.getTitle(),
                    a.getThreatCategory(),
                    a.getSeverity().name(),
                    a.getStatus().name(),
                    a.getConfidenceScore(),
                    a.getSourceIp(),
                    a.getDestinationIp(),
                    a.getDestinationPort(),
                    a.getDescription(),
                    a.getAssignedTo() != null ? a.getAssignedTo().getUsername() : null,
                    a.getResolutionNotes(),
                    a.getCreatedAt(),
                    a.getUpdatedAt()
            );
        }
    }

    public record UpdateAlertStatusRequest(
            @NotNull(message = "Status is required")
            SecurityAlert.Status status,
            String resolutionNotes
    ) {}
}
