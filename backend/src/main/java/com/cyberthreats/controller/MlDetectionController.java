package com.cyberthreats.controller;

import com.cyberthreats.dto.MlDtos.*;
import com.cyberthreats.service.TribuoThreatModelService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/ml")
public class MlDetectionController {

    private final TribuoThreatModelService mlService;

    public MlDetectionController(TribuoThreatModelService mlService) {
        this.mlService = mlService;
    }

    @GetMapping("/model")
    public ResponseEntity<ModelSummaryDto> getActiveModel() {
        return ResponseEntity.ok(mlService.getActiveModelSummary());
    }

    @GetMapping("/categories")
    public ResponseEntity<List<CategoryInfo>> getCategories() {
        return ResponseEntity.ok(TribuoThreatModelService.CATEGORY_CATALOG);
    }

    @PostMapping("/train")
    public ResponseEntity<ModelSummaryDto> trainModel(Authentication auth) {
        return ResponseEntity.ok(mlService.trainAndPersistModel(auth.getName()));
    }

    @PostMapping("/classify")
    public ResponseEntity<ClassificationRunResponse> classifyTraffic(
            @RequestBody(required = false) ClassifyBatchRequest request,
            Authentication auth) {
        Long batchId = request != null ? request.batchId() : null;
        boolean onlyUnclassified = request != null && Boolean.TRUE.equals(request.onlyUnclassified());
        return ResponseEntity.ok(mlService.classifyRecords(batchId, onlyUnclassified, auth.getName()));
    }

    @PostMapping("/predict-single")
    public ResponseEntity<SingleFlowPredictResponse> predictSingle(
            @Valid @RequestBody SingleFlowPredictRequest request,
            Authentication auth) {
        return ResponseEntity.ok(mlService.predictSingleFlow(request, auth != null ? auth.getName() : null));
    }
}
