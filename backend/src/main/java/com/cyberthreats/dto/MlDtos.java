package com.cyberthreats.dto;

import com.cyberthreats.model.MlModelMetrics;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public class MlDtos {

    public record CategoryInfo(
            String category,
            boolean malicious,
            String description,
            String signatureHint
    ) {}

    public record CategoryMetric(
            String category,
            double precision,
            double recall,
            double f1
    ) {}

    public record ModelSummaryDto(
            Long id,
            String modelName,
            String algorithm,
            String version,
            int trainingSamples,
            int testSamples,
            double accuracy,
            double macroPrecision,
            double macroRecall,
            double macroF1,
            List<CategoryMetric> categoryMetrics,
            Map<String, Map<String, Integer>> confusionMatrix,
            List<CategoryInfo> supportedCategories,
            Instant trainedAt
    ) {}

    public record ClassifyBatchRequest(Long batchId, Boolean onlyUnclassified) {}

    public record ClassificationRunResponse(
            int processedCount,
            int normalCount,
            int maliciousCount,
            int alertsGenerated,
            String modelVersion,
            Map<String, Integer> categoryDistribution
    ) {}

    public record SingleFlowPredictRequest(
            String sourceIp,
            String destinationIp,
            @Min(0) Integer sourcePort,
            @Min(0) Integer destinationPort,
            @NotBlank String protocol,
            @Min(1) Long packetCount,
            @Min(1) Long byteCount,
            @Min(1) Double durationMs,
            Integer synFlagCount,
            Integer ackFlagCount,
            Integer rstFlagCount,
            Integer finFlagCount,
            Double flowEntropy
    ) {}

    public record SingleFlowPredictResponse(
            String predictedCategory,
            boolean malicious,
            double confidenceScore,
            String severityIfMalicious,
            String modelVersion,
            Map<String, Double> categoryProbabilities
    ) {}

    public static ModelSummaryDto toDto(
            MlModelMetrics m,
            List<CategoryMetric> catMetrics,
            Map<String, Map<String, Integer>> matrix,
            List<CategoryInfo> categories) {
        return new ModelSummaryDto(
                m.getId(),
                m.getModelName(),
                m.getAlgorithm(),
                m.getVersion(),
                m.getTrainingSamples(),
                m.getTestSamples(),
                m.getAccuracy(),
                m.getMacroPrecision(),
                m.getMacroRecall(),
                m.getMacroF1(),
                catMetrics,
                matrix,
                categories,
                m.getTrainedAt()
        );
    }
}
