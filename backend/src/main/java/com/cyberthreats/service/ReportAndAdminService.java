package com.cyberthreats.service;

import com.cyberthreats.dto.AuthDtos.UserDto;
import com.cyberthreats.dto.MlDtos.ModelSummaryDto;
import com.cyberthreats.model.ActivityLog;
import com.cyberthreats.model.SecurityAlert;
import com.cyberthreats.model.TrafficRecord;
import com.cyberthreats.model.User;
import com.cyberthreats.repository.ActivityLogRepository;
import com.cyberthreats.repository.SecurityAlertRepository;
import com.cyberthreats.repository.TrafficRecordRepository;
import com.cyberthreats.repository.UserRepository;
import com.lowagie.text.Document;
import com.lowagie.text.Element;
import com.lowagie.text.Font;
import com.lowagie.text.FontFactory;
import com.lowagie.text.PageSize;
import com.lowagie.text.Paragraph;
import com.lowagie.text.Phrase;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfWriter;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class ReportAndAdminService {

    private final DashboardService dashboardService;
    private final TrafficRecordRepository trafficRecordRepository;
    private final SecurityAlertRepository alertRepository;
    private final UserRepository userRepository;
    private final ActivityLogRepository activityLogRepository;
    private final ActivityLogService activityLogService;

    public ReportAndAdminService(
            DashboardService dashboardService,
            TrafficRecordRepository trafficRecordRepository,
            SecurityAlertRepository alertRepository,
            UserRepository userRepository,
            ActivityLogRepository activityLogRepository,
            ActivityLogService activityLogService) {
        this.dashboardService = dashboardService;
        this.trafficRecordRepository = trafficRecordRepository;
        this.alertRepository = alertRepository;
        this.userRepository = userRepository;
        this.activityLogRepository = activityLogRepository;
        this.activityLogService = activityLogService;
    }

    public Map<String, Object> getReportSummary() {
        Map<String, Object> report = new LinkedHashMap<>(dashboardService.getSummary());
        report.put("generatedAt", Instant.now().toString());
        report.put("registeredUsersCount", userRepository.count());
        report.put("recentActivityCount", activityLogRepository.count());
        return report;
    }

    public byte[] exportDetectionCsv(String username) {
        List<TrafficRecord> records = trafficRecordRepository.findAllByOrderByIdAsc();
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream();
             OutputStreamWriter writer = new OutputStreamWriter(baos, StandardCharsets.UTF_8);
             CSVPrinter printer = new CSVPrinter(writer, CSVFormat.DEFAULT.builder()
                     .setHeader("Record ID", "Source IP", "Destination IP", "Src Port", "Dst Port",
                             "Protocol", "Packets", "Bytes", "Duration (ms)", "Packets/s",
                             "Bytes/Packet", "Predicted Category", "Malicious", "Confidence", "Model Version")
                     .build())) {

            for (TrafficRecord r : records) {
                printer.printRecord(
                        r.getId(),
                        r.getSourceIp(),
                        r.getDestinationIp(),
                        r.getSourcePort(),
                        r.getDestinationPort(),
                        r.getProtocol(),
                        r.getPacketCount(),
                        r.getByteCount(),
                        r.getDurationMs(),
                        r.getPacketsPerSecond(),
                        r.getBytesPerPacket(),
                        r.getPredictedLabel() != null ? r.getPredictedLabel() : "UNCLASSIFIED",
                        r.getIsMalicious() != null ? r.getIsMalicious() : "N/A",
                        r.getConfidenceScore() != null ? String.format("%.2f%%", r.getConfidenceScore() * 100.0) : "N/A",
                        r.getModelVersion() != null ? r.getModelVersion() : "N/A"
                );
            }
            printer.flush();
            activityLogService.log(username, "EXPORT_CSV_REPORT", "REPORTS",
                    "Exported CSV detection report (" + records.size() + " records)");
            return baos.toByteArray();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to generate CSV report: " + ex.getMessage());
        }
    }

    public byte[] exportDetectionPdf(String username) {
        Map<String, Object> summary = dashboardService.getSummary();
        List<SecurityAlert> alerts = alertRepository.findAllByOrderByCreatedAtDesc();
        ModelSummaryDto model = (ModelSummaryDto) summary.get("activeModel");

        try (ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            Document doc = new Document(PageSize.A4, 36, 36, 40, 40);
            PdfWriter.getInstance(doc, baos);
            doc.open();

            Font titleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 16, new Color(15, 23, 42));
            Font subFont = FontFactory.getFont(FontFactory.HELVETICA, 10, new Color(71, 85, 105));
            Font sectionFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, new Color(14, 116, 144));
            Font cellFont = FontFactory.getFont(FontFactory.HELVETICA, 9, Color.BLACK);
            Font headerFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 9, Color.WHITE);

            Paragraph title = new Paragraph("AI-Based Cyber Threat Detection Report", titleFont);
            title.setSpacingAfter(4);
            doc.add(title);

            Paragraph meta = new Paragraph(
                    "Unidirectional IP Traffic Analysis | Generated: " + Instant.now() + " | By: " + username, subFont);
            meta.setSpacingAfter(14);
            doc.add(meta);

            doc.add(new Paragraph("1. Traffic & Detection Summary", sectionFont));
            PdfPTable kpiTable = new PdfPTable(2);
            kpiTable.setWidthPercentage(100);
            kpiTable.setSpacingBefore(6);
            kpiTable.setSpacingAfter(12);
            addKvRow(kpiTable, "Total Traffic Records", String.valueOf(summary.get("totalTrafficRecords")), cellFont);
            addKvRow(kpiTable, "Normal Traffic Count", String.valueOf(summary.get("normalTrafficCount")), cellFont);
            addKvRow(kpiTable, "Malicious Traffic Count", String.valueOf(summary.get("maliciousTrafficCount")), cellFont);
            addKvRow(kpiTable, "Threat Detection Rate", summary.get("threatRatePercent") + "%", cellFont);
            addKvRow(kpiTable, "Total Alerts / Open Alerts", summary.get("totalAlerts") + " / " + summary.get("openAlerts"), cellFont);
            doc.add(kpiTable);

            if (model != null) {
                doc.add(new Paragraph("2. Active Tribuo ML Model Performance", sectionFont));
                PdfPTable mlTable = new PdfPTable(2);
                mlTable.setWidthPercentage(100);
                mlTable.setSpacingBefore(6);
                mlTable.setSpacingAfter(12);
                addKvRow(mlTable, "Algorithm", model.algorithm() + " (" + model.version() + ")", cellFont);
                addKvRow(mlTable, "Training / Test Split", model.trainingSamples() + " / " + model.testSamples() + " flows", cellFont);
                addKvRow(mlTable, "Accuracy", String.format("%.2f%%", model.accuracy() * 100.0), cellFont);
                addKvRow(mlTable, "Macro Precision / Recall / F1",
                        String.format("%.2f%% / %.2f%% / %.2f%%",
                                model.macroPrecision() * 100.0, model.macroRecall() * 100.0, model.macroF1() * 100.0),
                        cellFont);
                doc.add(mlTable);
            }

            doc.add(new Paragraph("3. Recent Security Alerts (up to 25)", sectionFont));
            PdfPTable alertTable = new PdfPTable(new float[]{1.0f, 1.8f, 1.4f, 1.3f, 2.4f, 1.1f});
            alertTable.setWidthPercentage(100);
            alertTable.setSpacingBefore(6);
            for (String h : List.of("ID", "Category", "Severity", "Status", "Flow (Src -> Dst)", "Confidence")) {
                PdfPCell hc = new PdfPCell(new Phrase(h, headerFont));
                hc.setBackgroundColor(new Color(30, 41, 59));
                hc.setPadding(5);
                hc.setHorizontalAlignment(Element.ALIGN_LEFT);
                alertTable.addCell(hc);
            }

            if (alerts.isEmpty()) {
                PdfPCell empty = new PdfPCell(new Phrase("No security alerts recorded.", cellFont));
                empty.setColspan(6);
                empty.setPadding(6);
                alertTable.addCell(empty);
            } else {
                alerts.stream().limit(25).forEach(a -> {
                    alertTable.addCell(new Phrase("#" + a.getId(), cellFont));
                    alertTable.addCell(new Phrase(a.getThreatCategory(), cellFont));
                    alertTable.addCell(new Phrase(a.getSeverity().name(), cellFont));
                    alertTable.addCell(new Phrase(a.getStatus().name(), cellFont));
                    alertTable.addCell(new Phrase(a.getSourceIp() + " -> " + a.getDestinationIp(), cellFont));
                    alertTable.addCell(new Phrase(String.format("%.1f%%", a.getConfidenceScore() * 100.0), cellFont));
                });
            }
            doc.add(alertTable);
            doc.close();

            activityLogService.log(username, "EXPORT_PDF_REPORT", "REPORTS",
                    "Exported PDF security detection report");
            return baos.toByteArray();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to generate PDF report: " + ex.getMessage());
        }
    }

    public List<UserDto> listUsers() {
        return userRepository.findAll().stream()
                .map(UserDto::from)
                .toList();
    }

    @Transactional
    public UserDto updateUser(Long userId, User.Role role, Boolean enabled, String adminUsername) {
        User target = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));

        if (target.getUsername().equalsIgnoreCase(adminUsername) && Boolean.FALSE.equals(enabled)) {
            throw new IllegalArgumentException("You cannot disable your own active administrator account.");
        }
        if (role != null) {
            target.setRole(role);
        }
        if (enabled != null) {
            target.setEnabled(enabled);
        }

        User saved = userRepository.save(target);
        activityLogService.log(adminUsername, "USER_UPDATED", "ADMIN",
                String.format("Updated user %s (role=%s, enabled=%s)", saved.getUsername(), saved.getRole(), saved.isEnabled()));
        return UserDto.from(saved);
    }

    public Page<ActivityLog> listActivity(int page, int size) {
        return activityLogRepository.findAllByOrderByCreatedAtDesc(
                PageRequest.of(Math.max(0, page), Math.min(Math.max(1, size), 100)));
    }

    private void addKvRow(PdfPTable table, String key, String value, Font font) {
        PdfPCell kCell = new PdfPCell(new Phrase(key, font));
        kCell.setBackgroundColor(new Color(241, 245, 249));
        kCell.setPadding(5);
        PdfPCell vCell = new PdfPCell(new Phrase(value, font));
        vCell.setPadding(5);
        table.addCell(kCell);
        table.addCell(vCell);
    }
}
