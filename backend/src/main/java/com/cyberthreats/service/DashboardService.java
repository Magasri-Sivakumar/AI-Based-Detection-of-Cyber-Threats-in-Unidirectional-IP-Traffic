package com.cyberthreats.service;

import com.cyberthreats.dto.AlertDtos.AlertDto;
import com.cyberthreats.dto.MlDtos.ModelSummaryDto;
import com.cyberthreats.dto.TrafficDtos.UploadBatchDto;
import com.cyberthreats.model.SecurityAlert;
import com.cyberthreats.repository.SecurityAlertRepository;
import com.cyberthreats.repository.TrafficRecordRepository;
import com.cyberthreats.repository.UploadBatchRepository;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class DashboardService {

    private final TrafficRecordRepository trafficRecordRepository;
    private final SecurityAlertRepository alertRepository;
    private final UploadBatchRepository batchRepository;
    private final TribuoThreatModelService mlService;

    public DashboardService(
            TrafficRecordRepository trafficRecordRepository,
            SecurityAlertRepository alertRepository,
            UploadBatchRepository batchRepository,
            TribuoThreatModelService mlService) {
        this.trafficRecordRepository = trafficRecordRepository;
        this.alertRepository = alertRepository;
        this.batchRepository = batchRepository;
        this.mlService = mlService;
    }

    public Map<String, Object> getSummary() {
        long totalRecords = trafficRecordRepository.count();
        long normalCount = trafficRecordRepository.countByIsMaliciousFalse();
        long maliciousCount = trafficRecordRepository.countByIsMaliciousTrue();
        long classifiedCount = trafficRecordRepository.countByPredictedLabelIsNotNull();
        long preprocessedCount = trafficRecordRepository.countByPreprocessedTrue();
        long totalAlerts = alertRepository.count();
        long openAlerts = alertRepository.countByStatus(SecurityAlert.Status.OPEN);

        double threatRatePercent = classifiedCount > 0
                ? Math.round(((double) maliciousCount / classifiedCount) * 10000.0) / 100.0
                : 0.0;

        Map<String, Long> categoryBreakdown = new LinkedHashMap<>();
        for (String cat : TribuoThreatModelService.CATEGORIES) {
            categoryBreakdown.put(cat, 0L);
        }
        for (Object[] row : trafficRecordRepository.countByPredictedLabelGrouped()) {
            if (row[0] != null) {
                categoryBreakdown.put(String.valueOf(row[0]), ((Number) row[1]).longValue());
            }
        }

        Map<String, Long> protocolBreakdown = new LinkedHashMap<>();
        for (Object[] row : trafficRecordRepository.countByProtocolGrouped()) {
            protocolBreakdown.put(String.valueOf(row[0]), ((Number) row[1]).longValue());
        }

        Map<String, Long> severityBreakdown = new LinkedHashMap<>();
        for (SecurityAlert.Severity sev : SecurityAlert.Severity.values()) {
            severityBreakdown.put(sev.name(), 0L);
        }
        for (Object[] row : alertRepository.countBySeverityGrouped()) {
            if (row[0] != null) {
                severityBreakdown.put(String.valueOf(row[0]), ((Number) row[1]).longValue());
            }
        }

        List<AlertDto> recentAlerts = alertRepository.findTop8ByOrderByCreatedAtDesc().stream()
                .map(AlertDto::from)
                .toList();

        List<UploadBatchDto> recentBatches = batchRepository.findAllByOrderByUploadedAtDesc().stream()
                .limit(5)
                .map(UploadBatchDto::from)
                .toList();

        ModelSummaryDto activeModel = mlService.getActiveModelSummary();

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("totalTrafficRecords", totalRecords);
        summary.put("normalTrafficCount", normalCount);
        summary.put("maliciousTrafficCount", maliciousCount);
        summary.put("unclassifiedCount", Math.max(0, totalRecords - classifiedCount));
        summary.put("preprocessedCount", preprocessedCount);
        summary.put("threatRatePercent", threatRatePercent);
        summary.put("totalAlerts", totalAlerts);
        summary.put("openAlerts", openAlerts);
        summary.put("categoryBreakdown", categoryBreakdown);
        summary.put("protocolBreakdown", protocolBreakdown);
        summary.put("severityBreakdown", severityBreakdown);
        summary.put("recentAlerts", recentAlerts);
        summary.put("recentBatches", recentBatches);
        summary.put("activeModel", activeModel);
        return summary;
    }
}
