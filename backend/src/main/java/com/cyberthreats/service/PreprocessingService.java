package com.cyberthreats.service;

import com.cyberthreats.dto.TrafficDtos.PreprocessingRunDto;
import com.cyberthreats.model.PreprocessingRun;
import com.cyberthreats.model.TrafficRecord;
import com.cyberthreats.model.UploadBatch;
import com.cyberthreats.model.User;
import com.cyberthreats.repository.PreprocessingRunRepository;
import com.cyberthreats.repository.TrafficRecordRepository;
import com.cyberthreats.repository.UploadBatchRepository;
import com.cyberthreats.repository.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;

@Service
public class PreprocessingService {

    private static final Set<Integer> HIGH_RISK_PORTS = Set.of(
            21, 22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 4444, 5900, 8080, 9001
    );

    private final TrafficRecordRepository trafficRecordRepository;
    private final UploadBatchRepository uploadBatchRepository;
    private final PreprocessingRunRepository preprocessingRunRepository;
    private final UserRepository userRepository;
    private final ActivityLogService activityLogService;

    public PreprocessingService(
            TrafficRecordRepository trafficRecordRepository,
            UploadBatchRepository uploadBatchRepository,
            PreprocessingRunRepository preprocessingRunRepository,
            UserRepository userRepository,
            ActivityLogService activityLogService) {
        this.trafficRecordRepository = trafficRecordRepository;
        this.uploadBatchRepository = uploadBatchRepository;
        this.preprocessingRunRepository = preprocessingRunRepository;
        this.userRepository = userRepository;
        this.activityLogService = activityLogService;
    }

    @Transactional
    public PreprocessingRunDto runPreprocessing(Long batchId, String username) {
        UploadBatch batch = null;
        List<TrafficRecord> records;
        if (batchId != null) {
            batch = uploadBatchRepository.findById(batchId)
                    .orElseThrow(() -> new IllegalArgumentException("Upload batch not found: " + batchId));
            records = trafficRecordRepository.findByBatchIdOrderByIdAsc(batchId);
        } else {
            records = trafficRecordRepository.findAllByOrderByIdAsc();
        }

        if (records.isEmpty()) {
            throw new IllegalArgumentException("No traffic records available to preprocess.");
        }

        int inputCount = records.size();

        // Compute medians for missing numerical values
        long medianPackets = medianLong(records.stream().map(TrafficRecord::getPacketCount).filter(v -> v != null && v > 0).toList(), 20L);
        long medianBytes = medianLong(records.stream().map(TrafficRecord::getByteCount).filter(v -> v != null && v > 0).toList(), 2000L);
        double medianDuration = medianDouble(records.stream().map(TrafficRecord::getDurationMs).filter(v -> v != null && v > 0).toList(), 250.0);

        // 1. Missing Value Imputation
        int missingValuesImputed = 0;
        for (TrafficRecord r : records) {
            int imputedForRow = 0;
            if (r.getSourcePort() == null || r.getSourcePort() < 0) {
                r.setSourcePort(49152);
                imputedForRow++;
            }
            if (r.getDestinationPort() == null || r.getDestinationPort() < 0) {
                r.setDestinationPort(80);
                imputedForRow++;
            }
            if (r.getProtocol() == null || r.getProtocol().isBlank()) {
                r.setProtocol("TCP");
                imputedForRow++;
            }
            if (r.getPacketCount() == null || r.getPacketCount() <= 0) {
                r.setPacketCount(medianPackets);
                imputedForRow++;
            }
            if (r.getByteCount() == null || r.getByteCount() <= 0) {
                r.setByteCount(medianBytes);
                imputedForRow++;
            }
            if (r.getDurationMs() == null || r.getDurationMs() <= 0) {
                r.setDurationMs(medianDuration);
                imputedForRow++;
            }
            if (r.getSynFlagCount() == null || r.getSynFlagCount() < 0) {
                r.setSynFlagCount(0);
                imputedForRow++;
            }
            if (r.getAckFlagCount() == null || r.getAckFlagCount() < 0) {
                r.setAckFlagCount(0);
                imputedForRow++;
            }
            if (r.getRstFlagCount() == null || r.getRstFlagCount() < 0) {
                r.setRstFlagCount(0);
                imputedForRow++;
            }
            if (r.getFinFlagCount() == null || r.getFinFlagCount() < 0) {
                r.setFinFlagCount(0);
                imputedForRow++;
            }
            TrafficCollectionService.computeDerivedMetricsIfPresent(r);
            if (r.getFlowEntropy() == null || r.getFlowEntropy() <= 0) {
                r.setFlowEntropy(TrafficCollectionService.estimateEntropy(r));
                imputedForRow++;
            }
            r.setImputedFieldsCount(r.getImputedFieldsCount() + imputedForRow);
            missingValuesImputed += imputedForRow;
        }

        // 2. Duplicate Removal (preserve earliest occurrence)
        Set<String> seenFlowKeys = new HashSet<>();
        List<TrafficRecord> uniqueRecords = new ArrayList<>();
        List<TrafficRecord> duplicates = new ArrayList<>();

        for (TrafficRecord r : records) {
            String key = String.join("|",
                    r.getSourceIp(),
                    r.getDestinationIp(),
                    String.valueOf(r.getSourcePort()),
                    String.valueOf(r.getDestinationPort()),
                    r.getProtocol(),
                    String.valueOf(r.getPacketCount()),
                    String.valueOf(r.getByteCount()),
                    String.valueOf(Math.round(r.getDurationMs())));
            if (seenFlowKeys.add(key)) {
                uniqueRecords.add(r);
            } else {
                duplicates.add(r);
            }
        }

        if (!duplicates.isEmpty()) {
            trafficRecordRepository.deleteAll(duplicates);
        }

        // 3. Feature Extraction & Min-Max Normalization
        double minPps = Double.MAX_VALUE, maxPps = Double.MIN_VALUE;
        double minBpp = Double.MAX_VALUE, maxBpp = Double.MIN_VALUE;
        double minDur = Double.MAX_VALUE, maxDur = Double.MIN_VALUE;

        for (TrafficRecord r : uniqueRecords) {
            double pps = r.getPacketsPerSecond() != null ? r.getPacketsPerSecond() : 0.0;
            double bpp = r.getBytesPerPacket() != null ? r.getBytesPerPacket() : 0.0;
            double dur = r.getDurationMs() != null ? r.getDurationMs() : 0.0;
            minPps = Math.min(minPps, pps); maxPps = Math.max(maxPps, pps);
            minBpp = Math.min(minBpp, bpp); maxBpp = Math.max(maxBpp, bpp);
            minDur = Math.min(minDur, dur); maxDur = Math.max(maxDur, dur);
        }

        for (TrafficRecord r : uniqueRecords) {
            double pps = r.getPacketsPerSecond() != null ? r.getPacketsPerSecond() : 0.0;
            double bpp = r.getBytesPerPacket() != null ? r.getBytesPerPacket() : 0.0;
            double dur = r.getDurationMs() != null ? r.getDurationMs() : 0.0;
            double synRatio = r.getPacketCount() > 0 ? Math.min(1.0, (double) r.getSynFlagCount() / r.getPacketCount()) : 0.0;

            r.setNormPacketRate(minMax(pps, minPps, maxPps));
            r.setNormByteRate(minMax(bpp, minBpp, maxBpp));
            r.setNormDuration(minMax(dur, minDur, maxDur));
            r.setNormSynRatio(round4(synRatio));
            r.setNormPortRisk(computePortRisk(r.getDestinationPort()));
            r.setPreprocessed(true);
        }

        trafficRecordRepository.saveAll(uniqueRecords);

        if (batch != null && "UPLOADED".equals(batch.getStatus())) {
            batch.setStatus("PREPROCESSED");
            uploadBatchRepository.save(batch);
        }

        User executor = userRepository.findByUsernameIgnoreCase(username).orElse(null);
        PreprocessingRun run = new PreprocessingRun();
        run.setBatch(batch);
        run.setInputRecords(inputCount);
        run.setMissingValuesImputed(missingValuesImputed);
        run.setDuplicatesRemoved(duplicates.size());
        run.setNormalizedRecords(uniqueRecords.size());
        run.setFeaturesExtracted(uniqueRecords.size() * 5);
        run.setExecutedBy(executor);
        run.setSummary(String.format(
                "Processed %d unidirectional flows: imputed %d missing fields, removed %d duplicates, normalized %d records.",
                inputCount, missingValuesImputed, duplicates.size(), uniqueRecords.size()));
        PreprocessingRun savedRun = preprocessingRunRepository.save(run);

        activityLogService.log(username, "PREPROCESSING_RUN", "PREPROCESSING", run.getSummary());
        return PreprocessingRunDto.from(savedRun);
    }

    public List<PreprocessingRunDto> listRuns() {
        return preprocessingRunRepository.findAllByOrderByExecutedAtDesc().stream()
                .map(PreprocessingRunDto::from)
                .toList();
    }

    public static double computePortRisk(Integer port) {
        if (port == null) return 0.3;
        if (HIGH_RISK_PORTS.contains(port)) return 0.95;
        if (port <= 1024) return 0.45;
        return 0.25;
    }

    private double minMax(double val, double min, double max) {
        if (max <= min) return 0.5;
        return round4((val - min) / (max - min));
    }

    private double round4(double v) {
        return Math.round(v * 10000.0) / 10000.0;
    }

    private long medianLong(List<Long> values, long fallback) {
        if (values.isEmpty()) return fallback;
        List<Long> sorted = values.stream().sorted().toList();
        return sorted.get(sorted.size() / 2);
    }

    private double medianDouble(List<Double> values, double fallback) {
        if (values.isEmpty()) return fallback;
        List<Double> sorted = values.stream().sorted().toList();
        return sorted.get(sorted.size() / 2);
    }
}
