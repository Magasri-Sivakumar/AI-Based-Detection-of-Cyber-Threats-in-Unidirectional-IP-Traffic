package com.cyberthreats.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "preprocessing_runs", indexes = {
        @Index(name = "idx_preproc_executed_at", columnList = "executed_at")
})
public class PreprocessingRun {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "batch_id")
    private UploadBatch batch;

    @Column(name = "input_records", nullable = false)
    private int inputRecords;

    @Column(name = "missing_values_imputed", nullable = false)
    private int missingValuesImputed;

    @Column(name = "duplicates_removed", nullable = false)
    private int duplicatesRemoved;

    @Column(name = "normalized_records", nullable = false)
    private int normalizedRecords;

    @Column(name = "features_extracted", nullable = false)
    private int featuresExtracted;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "executed_by_id")
    private User executedBy;

    @Column(name = "executed_at", nullable = false, updatable = false)
    private Instant executedAt = Instant.now();

    @Column(columnDefinition = "TEXT")
    private String summary;

    public Long getId() { return id; }
    public UploadBatch getBatch() { return batch; }
    public void setBatch(UploadBatch batch) { this.batch = batch; }
    public int getInputRecords() { return inputRecords; }
    public void setInputRecords(int inputRecords) { this.inputRecords = inputRecords; }
    public int getMissingValuesImputed() { return missingValuesImputed; }
    public void setMissingValuesImputed(int missingValuesImputed) { this.missingValuesImputed = missingValuesImputed; }
    public int getDuplicatesRemoved() { return duplicatesRemoved; }
    public void setDuplicatesRemoved(int duplicatesRemoved) { this.duplicatesRemoved = duplicatesRemoved; }
    public int getNormalizedRecords() { return normalizedRecords; }
    public void setNormalizedRecords(int normalizedRecords) { this.normalizedRecords = normalizedRecords; }
    public int getFeaturesExtracted() { return featuresExtracted; }
    public void setFeaturesExtracted(int featuresExtracted) { this.featuresExtracted = featuresExtracted; }
    public User getExecutedBy() { return executedBy; }
    public void setExecutedBy(User executedBy) { this.executedBy = executedBy; }
    public Instant getExecutedAt() { return executedAt; }
    public String getSummary() { return summary; }
    public void setSummary(String summary) { this.summary = summary; }
}
