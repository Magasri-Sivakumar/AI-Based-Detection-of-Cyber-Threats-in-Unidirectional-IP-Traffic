package com.cyberthreats.service;

import com.cyberthreats.dto.MlDtos;
import com.cyberthreats.dto.MlDtos.*;
import com.cyberthreats.model.MlModelMetrics;
import com.cyberthreats.model.TrafficRecord;
import com.cyberthreats.model.UploadBatch;
import com.cyberthreats.model.User;
import com.cyberthreats.repository.MlModelMetricsRepository;
import com.cyberthreats.repository.TrafficRecordRepository;
import com.cyberthreats.repository.UploadBatchRepository;
import com.cyberthreats.repository.UserRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.tribuo.Example;
import org.tribuo.Feature;
import org.tribuo.Model;
import org.tribuo.MutableDataset;
import org.tribuo.Prediction;
import org.tribuo.classification.Label;
import org.tribuo.classification.LabelFactory;
import org.tribuo.classification.dtree.CARTClassificationTrainer;
import org.tribuo.classification.evaluation.LabelEvaluation;
import org.tribuo.classification.evaluation.LabelEvaluator;
import org.tribuo.datasource.ListDataSource;
import org.tribuo.evaluation.TrainTestSplitter;
import org.tribuo.impl.ArrayExample;
import org.tribuo.provenance.SimpleDataSourceProvenance;

import java.time.Instant;
import java.util.*;

@Service
public class TribuoThreatModelService {

    public static final List<String> CATEGORIES = List.of(
            "BENIGN", "PORT_SCAN", "DOS_FLOOD", "BRUTE_FORCE", "DATA_EXFILTRATION", "BOTNET_BEACON"
    );

    public static final List<CategoryInfo> CATEGORY_CATALOG = List.of(
            new CategoryInfo("BENIGN", false, "Normal unidirectional IP flow", "Balanced packet rate, normal ports (80/443/53), moderate entropy"),
            new CategoryInfo("PORT_SCAN", true, "Unidirectional port probing & reconnaissance", "Short bursts, high SYN ratio, near-zero ACK, small packets"),
            new CategoryInfo("DOS_FLOOD", true, "Volumetric or SYN denial-of-service flood", "Extreme packets/sec, huge packet count, low payload diversity"),
            new CategoryInfo("BRUTE_FORCE", true, "Automated credential guessing attacks", "Repeated connections on auth ports (22, 23, 3306, 3389), elevated SYN/RST"),
            new CategoryInfo("DATA_EXFILTRATION", true, "Unauthorized large outbound data transfer", "High byte count, large bytes/packet, long duration, high entropy"),
            new CategoryInfo("BOTNET_BEACON", true, "Periodic command-and-control heartbeat", "Long duration, low packet count, small fixed payloads, C2 ports")
    );

    private final TrafficRecordRepository trafficRecordRepository;
    private final UploadBatchRepository uploadBatchRepository;
    private final MlModelMetricsRepository modelMetricsRepository;
    private final UserRepository userRepository;
    private final PreprocessingService preprocessingService;
    private final AlertService alertService;
    private final ActivityLogService activityLogService;
    private final ObjectMapper objectMapper;

    private final LabelFactory labelFactory = new LabelFactory();
    private volatile Model<Label> activeModel;
    private volatile ModelSummaryDto cachedSummary;

    public TribuoThreatModelService(
            TrafficRecordRepository trafficRecordRepository,
            UploadBatchRepository uploadBatchRepository,
            MlModelMetricsRepository modelMetricsRepository,
            UserRepository userRepository,
            PreprocessingService preprocessingService,
            AlertService alertService,
            ActivityLogService activityLogService,
            ObjectMapper objectMapper) {
        this.trafficRecordRepository = trafficRecordRepository;
        this.uploadBatchRepository = uploadBatchRepository;
        this.modelMetricsRepository = modelMetricsRepository;
        this.userRepository = userRepository;
        this.preprocessingService = preprocessingService;
        this.alertService = alertService;
        this.activityLogService = activityLogService;
        this.objectMapper = objectMapper;
    }

    @PostConstruct
    public void initInMemoryModel() {
        TrainingOutcome outcome = buildAndTrainInternal(List.of());
        this.activeModel = outcome.model();
        this.cachedSummary = new ModelSummaryDto(
                null,
                outcome.modelName(),
                outcome.algorithm(),
                outcome.version(),
                outcome.trainingSamples(),
                outcome.testSamples(),
                outcome.accuracy(),
                outcome.macroPrecision(),
                outcome.macroRecall(),
                outcome.macroF1(),
                outcome.categoryMetrics(),
                outcome.confusionMatrix(),
                CATEGORY_CATALOG,
                Instant.now()
        );
    }

    @Transactional
    public ModelSummaryDto trainAndPersistModel(String username) {
        List<TrafficRecord> labeledDbRecords = trafficRecordRepository.findAllByOrderByIdAsc().stream()
                .filter(r -> r.getRawLabel() != null && CATEGORIES.contains(r.getRawLabel().trim().toUpperCase(Locale.ROOT)))
                .toList();

        TrainingOutcome outcome = buildAndTrainInternal(labeledDbRecords);
        this.activeModel = outcome.model();

        // Deactivate previous active models
        List<MlModelMetrics> existing = modelMetricsRepository.findAllByOrderByTrainedAtDesc();
        for (MlModelMetrics m : existing) {
            if (m.isActive()) {
                m.setActive(false);
            }
        }
        if (!existing.isEmpty()) {
            modelMetricsRepository.saveAll(existing);
        }

        User trainer = userRepository.findByUsernameIgnoreCase(username).orElse(null);
        MlModelMetrics entity = new MlModelMetrics();
        entity.setModelName(outcome.modelName());
        entity.setAlgorithm(outcome.algorithm());
        entity.setVersion(outcome.version());
        entity.setTrainingSamples(outcome.trainingSamples());
        entity.setTestSamples(outcome.testSamples());
        entity.setAccuracy(outcome.accuracy());
        entity.setMacroPrecision(outcome.macroPrecision());
        entity.setMacroRecall(outcome.macroRecall());
        entity.setMacroF1(outcome.macroF1());
        entity.setActive(true);
        entity.setTrainedBy(trainer);

        try {
            entity.setCategoriesJson(objectMapper.writeValueAsString(outcome.categoryMetrics()));
            entity.setConfusionMatrixJson(objectMapper.writeValueAsString(outcome.confusionMatrix()));
        } catch (Exception ignored) {
        }

        MlModelMetrics saved = modelMetricsRepository.save(entity);
        ModelSummaryDto dto = MlDtos.toDto(saved, outcome.categoryMetrics(), outcome.confusionMatrix(), CATEGORY_CATALOG);
        this.cachedSummary = dto;

        activityLogService.log(username, "ML_MODEL_TRAINED", "AI_DETECTION",
                String.format("Trained Tribuo %s (%s): accuracy=%.2f%%, F1=%.2f%%",
                        saved.getAlgorithm(), saved.getVersion(), saved.getAccuracy() * 100.0, saved.getMacroF1() * 100.0));

        return dto;
    }

    public ModelSummaryDto getActiveModelSummary() {
        try {
            Optional<MlModelMetrics> dbModel = modelMetricsRepository.findFirstByActiveTrueOrderByTrainedAtDesc();
            if (dbModel.isPresent()) {
                MlModelMetrics m = dbModel.get();
                List<CategoryMetric> catMetrics = m.getCategoriesJson() != null
                        ? objectMapper.readValue(m.getCategoriesJson(), new TypeReference<>() {})
                        : cachedSummary.categoryMetrics();
                Map<String, Map<String, Integer>> matrix = m.getConfusionMatrixJson() != null
                        ? objectMapper.readValue(m.getConfusionMatrixJson(), new TypeReference<>() {})
                        : cachedSummary.confusionMatrix();
                return MlDtos.toDto(m, catMetrics, matrix, CATEGORY_CATALOG);
            }
        } catch (Exception ignored) {
        }
        return cachedSummary;
    }

    @Transactional
    public ClassificationRunResponse classifyRecords(Long batchId, boolean onlyUnclassified, String username) {
        if (activeModel == null) {
            initInMemoryModel();
        }

        // Ensure records are preprocessed before ML inference
        preprocessingService.runPreprocessing(batchId, username);

        List<TrafficRecord> records;
        UploadBatch batch = null;
        if (batchId != null) {
            batch = uploadBatchRepository.findById(batchId)
                    .orElseThrow(() -> new IllegalArgumentException("Upload batch not found: " + batchId));
            records = onlyUnclassified
                    ? trafficRecordRepository.findByBatchIdAndPredictedLabelIsNullOrderByIdAsc(batchId)
                    : trafficRecordRepository.findByBatchIdOrderByIdAsc(batchId);
        } else {
            records = onlyUnclassified
                    ? trafficRecordRepository.findByPredictedLabelIsNullOrderByIdAsc()
                    : trafficRecordRepository.findAllByOrderByIdAsc();
        }

        if (records.isEmpty()) {
            throw new IllegalArgumentException("No traffic records found to classify.");
        }

        String modelVersion = cachedSummary != null ? cachedSummary.version() : "tribuo-cart-v1";
        int normalCount = 0;
        int maliciousCount = 0;
        int alertsGenerated = 0;
        Map<String, Integer> distribution = new LinkedHashMap<>();
        CATEGORIES.forEach(c -> distribution.put(c, 0));

        Instant now = Instant.now();
        for (TrafficRecord r : records) {
            Example<Label> example = buildExample(r, "UNKNOWN");
            Prediction<Label> prediction = activeModel.predict(example);
            String label = prediction.getOutput().getLabel();
            double confidence = extractConfidence(prediction, label);
            boolean malicious = !"BENIGN".equals(label);

            r.setPredictedLabel(label);
            r.setIsMalicious(malicious);
            r.setConfidenceScore(round4(confidence));
            r.setModelVersion(modelVersion);
            r.setAnalyzedAt(now);

            distribution.merge(label, 1, Integer::sum);
            if (malicious) {
                maliciousCount++;
            } else {
                normalCount++;
            }
        }

        trafficRecordRepository.saveAll(records);

        for (TrafficRecord r : records) {
            if (Boolean.TRUE.equals(r.getIsMalicious())) {
                if (alertService.createAlertForThreat(r) != null) {
                    alertsGenerated++;
                }
            }
        }

        if (batch != null) {
            batch.setStatus("ANALYZED");
            uploadBatchRepository.save(batch);
        }

        activityLogService.log(username, "THREAT_DETECTION_RUN", "AI_DETECTION",
                String.format("Classified %d unidirectional flows (%d normal, %d malicious, %d alerts created)",
                        records.size(), normalCount, maliciousCount, alertsGenerated));

        return new ClassificationRunResponse(
                records.size(),
                normalCount,
                maliciousCount,
                alertsGenerated,
                modelVersion,
                distribution
        );
    }

    public SingleFlowPredictResponse predictSingleFlow(SingleFlowPredictRequest req, String username) {
        if (activeModel == null) {
            initInMemoryModel();
        }

        TrafficRecord temp = new TrafficRecord();
        temp.setSourceIp(req.sourceIp() != null ? req.sourceIp() : "0.0.0.0");
        temp.setDestinationIp(req.destinationIp() != null ? req.destinationIp() : "0.0.0.0");
        temp.setSourcePort(req.sourcePort() != null ? req.sourcePort() : 50000);
        temp.setDestinationPort(req.destinationPort() != null ? req.destinationPort() : 80);
        temp.setProtocol(req.protocol().toUpperCase(Locale.ROOT));
        temp.setPacketCount(req.packetCount());
        temp.setByteCount(req.byteCount());
        temp.setDurationMs(req.durationMs());
        temp.setSynFlagCount(req.synFlagCount() != null ? req.synFlagCount() : 1);
        temp.setAckFlagCount(req.ackFlagCount() != null ? req.ackFlagCount() : 1);
        temp.setRstFlagCount(req.rstFlagCount() != null ? req.rstFlagCount() : 0);
        temp.setFinFlagCount(req.finFlagCount() != null ? req.finFlagCount() : 0);
        TrafficCollectionService.computeDerivedMetricsIfPresent(temp);
        temp.setFlowEntropy(req.flowEntropy() != null ? req.flowEntropy() : TrafficCollectionService.estimateEntropy(temp));

        Prediction<Label> prediction = activeModel.predict(buildExample(temp, "UNKNOWN"));
        String predictedLabel = prediction.getOutput().getLabel();
        double confidence = round4(extractConfidence(prediction, predictedLabel));
        boolean malicious = !"BENIGN".equals(predictedLabel);

        Map<String, Double> probs = new LinkedHashMap<>();
        for (String cat : CATEGORIES) {
            Label scoreLabel = prediction.getOutputScores().get(cat);
            probs.put(cat, scoreLabel != null ? round4(scoreLabel.getScore()) : 0.0);
        }

        String severity = malicious
                ? AlertService.determineSeverity(predictedLabel, confidence, req.packetCount()).name()
                : "NONE";

        if (username != null) {
            activityLogService.log(username, "SINGLE_FLOW_PREDICTION", "THREAT_CLASSIFICATION",
                    String.format("Predicted %s (%.1f%%) for %s:%d -> %s:%d",
                            predictedLabel, confidence * 100.0, temp.getSourceIp(), temp.getSourcePort(),
                            temp.getDestinationIp(), temp.getDestinationPort()));
        }

        return new SingleFlowPredictResponse(
                predictedLabel,
                malicious,
                confidence,
                severity,
                cachedSummary != null ? cachedSummary.version() : "tribuo-cart-v1",
                probs
        );
    }

    private TrainingOutcome buildAndTrainInternal(List<TrafficRecord> extraLabeledRecords) {
        SimpleDataSourceProvenance provenance = new SimpleDataSourceProvenance(
                "Unidirectional IP Traffic Threat Dataset", labelFactory);

        List<Example<Label>> corpus = generateBalancedCorpus();
        for (TrafficRecord r : extraLabeledRecords) {
            corpus.add(buildExample(r, r.getRawLabel().trim().toUpperCase(Locale.ROOT)));
        }
        Collections.shuffle(corpus, new Random(42L));

        ListDataSource<Label> dataSource = new ListDataSource<>(corpus, labelFactory, provenance);
        TrainTestSplitter<Label> splitter = new TrainTestSplitter<>(dataSource, 0.8, 42L);
        MutableDataset<Label> trainSet = new MutableDataset<>(splitter.getTrain());
        MutableDataset<Label> testSet = new MutableDataset<>(splitter.getTest());

        CARTClassificationTrainer trainer = new CARTClassificationTrainer(10);
        Model<Label> model = trainer.train(trainSet);

        LabelEvaluator evaluator = new LabelEvaluator();
        LabelEvaluation evaluation = evaluator.evaluate(model, testSet);

        List<CategoryMetric> categoryMetrics = new ArrayList<>();
        for (String cat : CATEGORIES) {
            Label lbl = new Label(cat);
            categoryMetrics.add(new CategoryMetric(
                    cat,
                    round4(sanitizeMetric(evaluation.precision(lbl))),
                    round4(sanitizeMetric(evaluation.recall(lbl))),
                    round4(sanitizeMetric(evaluation.f1(lbl)))
            ));
        }

        Map<String, Map<String, Integer>> matrix = new LinkedHashMap<>();
        for (String actual : CATEGORIES) {
            Map<String, Integer> row = new LinkedHashMap<>();
            for (String pred : CATEGORIES) {
                row.put(pred, 0);
            }
            matrix.put(actual, row);
        }
        for (Example<Label> ex : testSet) {
            String actual = ex.getOutput().getLabel();
            String predicted = model.predict(ex).getOutput().getLabel();
            matrix.computeIfAbsent(actual, k -> new LinkedHashMap<>())
                    .merge(predicted, 1, Integer::sum);
        }

        String version = "tribuo-cart-" + Instant.now().getEpochSecond();
        return new TrainingOutcome(
                model,
                "Unidirectional IP Threat Classifier",
                "Oracle Tribuo CART Decision Tree",
                version,
                trainSet.size(),
                testSet.size(),
                round4(sanitizeMetric(evaluation.accuracy())),
                round4(sanitizeMetric(evaluation.macroAveragedPrecision())),
                round4(sanitizeMetric(evaluation.macroAveragedRecall())),
                round4(sanitizeMetric(evaluation.macroAveragedF1())),
                categoryMetrics,
                matrix
        );
    }

    private Example<Label> buildExample(TrafficRecord r, String labelName) {
        long packets = r.getPacketCount() != null && r.getPacketCount() > 0 ? r.getPacketCount() : 1L;
        long bytes = r.getByteCount() != null && r.getByteCount() > 0 ? r.getByteCount() : 64L;
        double durationMs = r.getDurationMs() != null && r.getDurationMs() > 0 ? r.getDurationMs() : 10.0;
        double pps = r.getPacketsPerSecond() != null ? r.getPacketsPerSecond() : (packets / (durationMs / 1000.0));
        double bpp = r.getBytesPerPacket() != null ? r.getBytesPerPacket() : ((double) bytes / packets);
        int syn = r.getSynFlagCount() != null ? r.getSynFlagCount() : 0;
        int ack = r.getAckFlagCount() != null ? r.getAckFlagCount() : 0;
        int rst = r.getRstFlagCount() != null ? r.getRstFlagCount() : 0;
        int dstPort = r.getDestinationPort() != null ? r.getDestinationPort() : 80;
        double entropy = r.getFlowEntropy() != null ? r.getFlowEntropy() : TrafficCollectionService.estimateEntropy(r);
        double protoCode = switch (r.getProtocol() != null ? r.getProtocol().toUpperCase(Locale.ROOT) : "TCP") {
            case "TCP" -> 1.0;
            case "UDP" -> 2.0;
            case "ICMP" -> 3.0;
            default -> 0.0;
        };

        List<Feature> features = List.of(
                new Feature("packets_per_second", pps),
                new Feature("bytes_per_packet", bpp),
                new Feature("duration_ms", durationMs),
                new Feature("packet_count", (double) packets),
                new Feature("byte_count", (double) bytes),
                new Feature("syn_ratio", Math.min(1.0, (double) syn / packets)),
                new Feature("ack_ratio", Math.min(1.0, (double) ack / packets)),
                new Feature("rst_ratio", Math.min(1.0, (double) rst / packets)),
                new Feature("destination_port", (double) dstPort),
                new Feature("flow_entropy", entropy),
                new Feature("protocol_code", protoCode)
        );
        return new ArrayExample<>(new Label(labelName), features);
    }

    private List<Example<Label>> generateBalancedCorpus() {
        Random rng = new Random(42L);
        List<Example<Label>> samples = new ArrayList<>();
        int perClass = 220;

        int[] benignPorts = {80, 443, 53, 8443, 123};
        int[] scanPorts = {21, 22, 23, 25, 80, 135, 139, 443, 445, 1433, 3306, 3389, 8080};
        int[] brutePorts = {21, 22, 23, 3306, 3389, 5900};
        int[] c2Ports = {4444, 5555, 6667, 8080, 9001, 1337};

        for (int i = 0; i < perClass; i++) {
            // BENIGN
            int bPort = benignPorts[i % benignPorts.length];
            boolean udpDns = bPort == 53 && rng.nextBoolean();
            long bPkts = udpDns ? 2 + rng.nextInt(8) : 15 + rng.nextInt(120);
            double bBpp = udpDns ? 70 + rng.nextInt(120) : 450 + rng.nextInt(650);
            double bDur = udpDns ? 15 + rng.nextInt(90) : 200 + rng.nextInt(3200);
            samples.add(syntheticExample(
                    "BENIGN", bPort, udpDns ? "UDP" : "TCP", bPkts, (long) (bPkts * bBpp), bDur,
                    udpDns ? 0 : 1 + rng.nextInt(2),
                    udpDns ? 0 : (int) (bPkts * (0.75 + rng.nextDouble() * 0.2)),
                    0,
                    3.8 + rng.nextDouble() * 2.2
            ));

            // PORT_SCAN
            long sPkts = 30 + rng.nextInt(150);
            double sBpp = 48 + rng.nextInt(28);
            double sDur = 5 + rng.nextInt(35);
            samples.add(syntheticExample(
                    "PORT_SCAN", scanPorts[i % scanPorts.length], "TCP", sPkts, (long) (sPkts * sBpp), sDur,
                    (int) (sPkts * (0.85 + rng.nextDouble() * 0.15)),
                    rng.nextInt(3),
                    rng.nextInt(6),
                    1.0 + rng.nextDouble() * 0.7
            ));

            // DOS_FLOOD
            boolean udpFlood = rng.nextDouble() < 0.3;
            long dPkts = 6000 + rng.nextInt(25000);
            double dBpp = udpFlood ? 500 + rng.nextInt(600) : 60 + rng.nextInt(80);
            double dDur = 250 + rng.nextInt(1200);
            samples.add(syntheticExample(
                    "DOS_FLOOD", rng.nextBoolean() ? 80 : 443, udpFlood ? "UDP" : "TCP", dPkts, (long) (dPkts * dBpp), dDur,
                    udpFlood ? 0 : (int) (dPkts * (0.88 + rng.nextDouble() * 0.12)),
                    rng.nextInt(20),
                    rng.nextInt(15),
                    1.2 + rng.nextDouble() * 1.3
            ));

            // BRUTE_FORCE
            long brPkts = 220 + rng.nextInt(600);
            double brBpp = 85 + rng.nextInt(60);
            double brDur = 1200 + rng.nextInt(3500);
            samples.add(syntheticExample(
                    "BRUTE_FORCE", brutePorts[i % brutePorts.length], "TCP", brPkts, (long) (brPkts * brBpp), brDur,
                    (int) (brPkts * (0.40 + rng.nextDouble() * 0.20)),
                    (int) (brPkts * (0.25 + rng.nextDouble() * 0.15)),
                    (int) (brPkts * (0.12 + rng.nextDouble() * 0.15)),
                    2.7 + rng.nextDouble() * 1.0
            ));

            // DATA_EXFILTRATION
            long exPkts = 2200 + rng.nextInt(6000);
            double exBpp = 1150 + rng.nextInt(320);
            double exDur = 7000 + rng.nextInt(18000);
            samples.add(syntheticExample(
                    "DATA_EXFILTRATION", rng.nextBoolean() ? 443 : 8443, "TCP", exPkts, (long) (exPkts * exBpp), exDur,
                    1 + rng.nextInt(3),
                    (int) (exPkts * 0.96),
                    0,
                    7.0 + rng.nextDouble() * 0.95
            ));

            // BOTNET_BEACON
            long c2Pkts = 10 + rng.nextInt(30);
            double c2Bpp = 64 + rng.nextInt(55);
            double c2Dur = 35000 + rng.nextInt(60000);
            samples.add(syntheticExample(
                    "BOTNET_BEACON", c2Ports[i % c2Ports.length], "TCP", c2Pkts, (long) (c2Pkts * c2Bpp), c2Dur,
                    2 + rng.nextInt(4),
                    (int) (c2Pkts * 0.65),
                    rng.nextInt(2),
                    1.8 + rng.nextDouble() * 0.7
            ));
        }

        return samples;
    }

    private Example<Label> syntheticExample(
            String label, int dstPort, String proto, long packets, long bytes, double durationMs,
            int syn, int ack, int rst, double entropy) {
        TrafficRecord r = new TrafficRecord();
        r.setDestinationPort(dstPort);
        r.setProtocol(proto);
        r.setPacketCount(packets);
        r.setByteCount(bytes);
        r.setDurationMs(durationMs);
        r.setSynFlagCount(syn);
        r.setAckFlagCount(ack);
        r.setRstFlagCount(rst);
        r.setFlowEntropy(entropy);
        TrafficCollectionService.computeDerivedMetricsIfPresent(r);
        return buildExample(r, label);
    }

    private double extractConfidence(Prediction<Label> prediction, String label) {
        Label score = prediction.getOutputScores().get(label);
        if (score != null && Double.isFinite(score.getScore())) {
            return Math.min(1.0, Math.max(0.0, score.getScore()));
        }
        return 0.85;
    }

    private double sanitizeMetric(double v) {
        return Double.isFinite(v) ? v : 0.0;
    }

    private double round4(double v) {
        return Math.round(v * 10000.0) / 10000.0;
    }

    private record TrainingOutcome(
            Model<Label> model,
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
            Map<String, Map<String, Integer>> confusionMatrix
    ) {}
}
