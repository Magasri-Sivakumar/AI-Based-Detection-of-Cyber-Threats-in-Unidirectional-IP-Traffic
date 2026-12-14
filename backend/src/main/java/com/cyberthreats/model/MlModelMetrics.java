package com.cyberthreats.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "ml_models", indexes = {
        @Index(name = "idx_ml_models_active", columnList = "is_active"),
        @Index(name = "idx_ml_models_trained_at", columnList = "trained_at")
})
public class MlModelMetrics {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "model_name", nullable = false, length = 100)
    private String modelName;

    @Column(nullable = false, length = 100)
    private String algorithm;

    @Column(nullable = false, length = 60)
    private String version;

    @Column(name = "training_samples", nullable = false)
    private int trainingSamples;

    @Column(name = "test_samples", nullable = false)
    private int testSamples;

    @Column(nullable = false)
    private double accuracy;

    @Column(name = "macro_precision", nullable = false)
    private double macroPrecision;

    @Column(name = "macro_recall", nullable = false)
    private double macroRecall;

    @Column(name = "macro_f1", nullable = false)
    private double macroF1;

    @Column(name = "categories_json", columnDefinition = "TEXT")
    private String categoriesJson;

    @Column(name = "confusion_matrix_json", columnDefinition = "TEXT")
    private String confusionMatrixJson;

    @Column(name = "is_active", nullable = false)
    private boolean active = true;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "trained_by_id")
    private User trainedBy;

    @Column(name = "trained_at", nullable = false, updatable = false)
    private Instant trainedAt = Instant.now();

    public Long getId() { return id; }
    public String getModelName() { return modelName; }
    public void setModelName(String modelName) { this.modelName = modelName; }
    public String getAlgorithm() { return algorithm; }
    public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }
    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }
    public int getTrainingSamples() { return trainingSamples; }
    public void setTrainingSamples(int trainingSamples) { this.trainingSamples = trainingSamples; }
    public int getTestSamples() { return testSamples; }
    public void setTestSamples(int testSamples) { this.testSamples = testSamples; }
    public double getAccuracy() { return accuracy; }
    public void setAccuracy(double accuracy) { this.accuracy = accuracy; }
    public double getMacroPrecision() { return macroPrecision; }
    public void setMacroPrecision(double macroPrecision) { this.macroPrecision = macroPrecision; }
    public double getMacroRecall() { return macroRecall; }
    public void setMacroRecall(double macroRecall) { this.macroRecall = macroRecall; }
    public double getMacroF1() { return macroF1; }
    public void setMacroF1(double macroF1) { this.macroF1 = macroF1; }
    public String getCategoriesJson() { return categoriesJson; }
    public void setCategoriesJson(String categoriesJson) { this.categoriesJson = categoriesJson; }
    public String getConfusionMatrixJson() { return confusionMatrixJson; }
    public void setConfusionMatrixJson(String confusionMatrixJson) { this.confusionMatrixJson = confusionMatrixJson; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
    public User getTrainedBy() { return trainedBy; }
    public void setTrainedBy(User trainedBy) { this.trainedBy = trainedBy; }
    public Instant getTrainedAt() { return trainedAt; }
}
