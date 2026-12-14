package com.cyberthreats.dto;

import com.cyberthreats.model.PreprocessingRun;
import com.cyberthreats.model.TrafficRecord;
import com.cyberthreats.model.UploadBatch;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

import java.time.Instant;

public class TrafficDtos {

    public record CreateTrafficRequest(
            @NotBlank(message = "Source IP is required")
            @Pattern(regexp = "^[0-9a-fA-F.:]+$", message = "Invalid source IP format")
            String sourceIp,

            @NotBlank(message = "Destination IP is required")
            @Pattern(regexp = "^[0-9a-fA-F.:]+$", message = "Invalid destination IP format")
            String destinationIp,

            @Min(value = 0, message = "Source port must be >= 0")
            Integer sourcePort,

            @Min(value = 0, message = "Destination port must be >= 0")
            Integer destinationPort,

            @NotBlank(message = "Protocol is required")
            String protocol,

            @Min(value = 1, message = "Packet count must be >= 1")
            Long packetCount,

            @Min(value = 1, message = "Byte count must be >= 1")
            Long byteCount,

            @Min(value = 1, message = "Duration (ms) must be >= 1")
            Double durationMs,

            Integer synFlagCount,
            Integer ackFlagCount,
            Integer rstFlagCount,
            Integer finFlagCount,
            Double flowEntropy
    ) {}

    public record UploadBatchDto(
            Long id,
            String fileName,
            long fileSizeBytes,
            int totalRows,
            int validRows,
            int rejectedRows,
            String status,
            String uploadedBy,
            Instant uploadedAt
    ) {
        public static UploadBatchDto from(UploadBatch batch) {
            return new UploadBatchDto(
                    batch.getId(),
                    batch.getFileName(),
                    batch.getFileSizeBytes(),
                    batch.getTotalRows(),
                    batch.getValidRows(),
                    batch.getRejectedRows(),
                    batch.getStatus(),
                    batch.getUploadedBy() != null ? batch.getUploadedBy().getUsername() : "system",
                    batch.getUploadedAt()
            );
        }
    }

    public record TrafficRecordDto(
            Long id,
            Long batchId,
            String sourceIp,
            String destinationIp,
            Integer sourcePort,
            Integer destinationPort,
            String protocol,
            Long packetCount,
            Long byteCount,
            Double durationMs,
            Double packetsPerSecond,
            Double bytesPerPacket,
            Integer synFlagCount,
            Integer ackFlagCount,
            Integer rstFlagCount,
            Integer finFlagCount,
            Double flowEntropy,
            String rawLabel,
            boolean preprocessed,
            int imputedFieldsCount,
            Double normPacketRate,
            Double normByteRate,
            Double normDuration,
            Double normSynRatio,
            Double normPortRisk,
            String predictedLabel,
            Boolean isMalicious,
            Double confidenceScore,
            String modelVersion,
            Instant analyzedAt
    ) {
        public static TrafficRecordDto from(TrafficRecord r) {
            return new TrafficRecordDto(
                    r.getId(),
                    r.getBatch() != null ? r.getBatch().getId() : null,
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
                    r.getSynFlagCount(),
                    r.getAckFlagCount(),
                    r.getRstFlagCount(),
                    r.getFinFlagCount(),
                    r.getFlowEntropy(),
                    r.getRawLabel(),
                    r.isPreprocessed(),
                    r.getImputedFieldsCount(),
                    r.getNormPacketRate(),
                    r.getNormByteRate(),
                    r.getNormDuration(),
                    r.getNormSynRatio(),
                    r.getNormPortRisk(),
                    r.getPredictedLabel(),
                    r.getIsMalicious(),
                    r.getConfidenceScore(),
                    r.getModelVersion(),
                    r.getAnalyzedAt()
            );
        }
    }

    public record PreprocessingRequest(Long batchId) {}

    public record PreprocessingRunDto(
            Long id,
            Long batchId,
            int inputRecords,
            int missingValuesImputed,
            int duplicatesRemoved,
            int normalizedRecords,
            int featuresExtracted,
            String executedBy,
            Instant executedAt,
            String summary
    ) {
        public static PreprocessingRunDto from(PreprocessingRun run) {
            return new PreprocessingRunDto(
                    run.getId(),
                    run.getBatch() != null ? run.getBatch().getId() : null,
                    run.getInputRecords(),
                    run.getMissingValuesImputed(),
                    run.getDuplicatesRemoved(),
                    run.getNormalizedRecords(),
                    run.getFeaturesExtracted(),
                    run.getExecutedBy() != null ? run.getExecutedBy().getUsername() : "system",
                    run.getExecutedAt(),
                    run.getSummary()
            );
        }
    }
}
