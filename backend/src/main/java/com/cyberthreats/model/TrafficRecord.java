package com.cyberthreats.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "traffic_records", indexes = {
        @Index(name = "idx_traffic_batch", columnList = "batch_id"),
        @Index(name = "idx_traffic_src_ip", columnList = "source_ip"),
        @Index(name = "idx_traffic_dst_ip", columnList = "destination_ip"),
        @Index(name = "idx_traffic_dst_port", columnList = "destination_port"),
        @Index(name = "idx_traffic_preprocessed", columnList = "preprocessed"),
        @Index(name = "idx_traffic_malicious", columnList = "is_malicious"),
        @Index(name = "idx_traffic_predicted_label", columnList = "predicted_label")
})
public class TrafficRecord {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "batch_id")
    private UploadBatch batch;

    @Column(name = "source_ip", nullable = false, length = 45)
    private String sourceIp;

    @Column(name = "destination_ip", nullable = false, length = 45)
    private String destinationIp;

    @Column(name = "source_port")
    private Integer sourcePort;

    @Column(name = "destination_port")
    private Integer destinationPort;

    @Column(length = 16)
    private String protocol;

    @Column(name = "packet_count")
    private Long packetCount;

    @Column(name = "byte_count")
    private Long byteCount;

    @Column(name = "duration_ms")
    private Double durationMs;

    @Column(name = "packets_per_second")
    private Double packetsPerSecond;

    @Column(name = "bytes_per_packet")
    private Double bytesPerPacket;

    @Column(name = "syn_flag_count")
    private Integer synFlagCount;

    @Column(name = "ack_flag_count")
    private Integer ackFlagCount;

    @Column(name = "rst_flag_count")
    private Integer rstFlagCount;

    @Column(name = "fin_flag_count")
    private Integer finFlagCount;

    @Column(name = "flow_entropy")
    private Double flowEntropy;

    @Column(name = "raw_label", length = 50)
    private String rawLabel;

    @Column(nullable = false)
    private boolean preprocessed = false;

    @Column(name = "imputed_fields_count", nullable = false)
    private int imputedFieldsCount = 0;

    @Column(name = "norm_packet_rate")
    private Double normPacketRate;

    @Column(name = "norm_byte_rate")
    private Double normByteRate;

    @Column(name = "norm_duration")
    private Double normDuration;

    @Column(name = "norm_syn_ratio")
    private Double normSynRatio;

    @Column(name = "norm_port_risk")
    private Double normPortRisk;

    @Column(name = "predicted_label", length = 40)
    private String predictedLabel;

    @Column(name = "is_malicious")
    private Boolean isMalicious;

    @Column(name = "confidence_score")
    private Double confidenceScore;

    @Column(name = "model_version", length = 60)
    private String modelVersion;

    @Column(name = "analyzed_at")
    private Instant analyzedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public Long getId() { return id; }
    public UploadBatch getBatch() { return batch; }
    public void setBatch(UploadBatch batch) { this.batch = batch; }
    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }
    public String getDestinationIp() { return destinationIp; }
    public void setDestinationIp(String destinationIp) { this.destinationIp = destinationIp; }
    public Integer getSourcePort() { return sourcePort; }
    public void setSourcePort(Integer sourcePort) { this.sourcePort = sourcePort; }
    public Integer getDestinationPort() { return destinationPort; }
    public void setDestinationPort(Integer destinationPort) { this.destinationPort = destinationPort; }
    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }
    public Long getPacketCount() { return packetCount; }
    public void setPacketCount(Long packetCount) { this.packetCount = packetCount; }
    public Long getByteCount() { return byteCount; }
    public void setByteCount(Long byteCount) { this.byteCount = byteCount; }
    public Double getDurationMs() { return durationMs; }
    public void setDurationMs(Double durationMs) { this.durationMs = durationMs; }
    public Double getPacketsPerSecond() { return packetsPerSecond; }
    public void setPacketsPerSecond(Double packetsPerSecond) { this.packetsPerSecond = packetsPerSecond; }
    public Double getBytesPerPacket() { return bytesPerPacket; }
    public void setBytesPerPacket(Double bytesPerPacket) { this.bytesPerPacket = bytesPerPacket; }
    public Integer getSynFlagCount() { return synFlagCount; }
    public void setSynFlagCount(Integer synFlagCount) { this.synFlagCount = synFlagCount; }
    public Integer getAckFlagCount() { return ackFlagCount; }
    public void setAckFlagCount(Integer ackFlagCount) { this.ackFlagCount = ackFlagCount; }
    public Integer getRstFlagCount() { return rstFlagCount; }
    public void setRstFlagCount(Integer rstFlagCount) { this.rstFlagCount = rstFlagCount; }
    public Integer getFinFlagCount() { return finFlagCount; }
    public void setFinFlagCount(Integer finFlagCount) { this.finFlagCount = finFlagCount; }
    public Double getFlowEntropy() { return flowEntropy; }
    public void setFlowEntropy(Double flowEntropy) { this.flowEntropy = flowEntropy; }
    public String getRawLabel() { return rawLabel; }
    public void setRawLabel(String rawLabel) { this.rawLabel = rawLabel; }
    public boolean isPreprocessed() { return preprocessed; }
    public void setPreprocessed(boolean preprocessed) { this.preprocessed = preprocessed; }
    public int getImputedFieldsCount() { return imputedFieldsCount; }
    public void setImputedFieldsCount(int imputedFieldsCount) { this.imputedFieldsCount = imputedFieldsCount; }
    public Double getNormPacketRate() { return normPacketRate; }
    public void setNormPacketRate(Double normPacketRate) { this.normPacketRate = normPacketRate; }
    public Double getNormByteRate() { return normByteRate; }
    public void setNormByteRate(Double normByteRate) { this.normByteRate = normByteRate; }
    public Double getNormDuration() { return normDuration; }
    public void setNormDuration(Double normDuration) { this.normDuration = normDuration; }
    public Double getNormSynRatio() { return normSynRatio; }
    public void setNormSynRatio(Double normSynRatio) { this.normSynRatio = normSynRatio; }
    public Double getNormPortRisk() { return normPortRisk; }
    public void setNormPortRisk(Double normPortRisk) { this.normPortRisk = normPortRisk; }
    public String getPredictedLabel() { return predictedLabel; }
    public void setPredictedLabel(String predictedLabel) { this.predictedLabel = predictedLabel; }
    public Boolean getIsMalicious() { return isMalicious; }
    public void setIsMalicious(Boolean isMalicious) { this.isMalicious = isMalicious; }
    public Double getConfidenceScore() { return confidenceScore; }
    public void setConfidenceScore(Double confidenceScore) { this.confidenceScore = confidenceScore; }
    public String getModelVersion() { return modelVersion; }
    public void setModelVersion(String modelVersion) { this.modelVersion = modelVersion; }
    public Instant getAnalyzedAt() { return analyzedAt; }
    public void setAnalyzedAt(Instant analyzedAt) { this.analyzedAt = analyzedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
