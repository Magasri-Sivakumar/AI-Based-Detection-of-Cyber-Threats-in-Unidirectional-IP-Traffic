package com.cyberthreats.controller;

import com.cyberthreats.dto.TrafficDtos.PreprocessingRequest;
import com.cyberthreats.dto.TrafficDtos.PreprocessingRunDto;
import com.cyberthreats.service.PreprocessingService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/preprocessing")
public class PreprocessingController {

    private final PreprocessingService preprocessingService;

    public PreprocessingController(PreprocessingService preprocessingService) {
        this.preprocessingService = preprocessingService;
    }

    @PostMapping("/run")
    public ResponseEntity<PreprocessingRunDto> runPreprocessing(
            @RequestBody(required = false) PreprocessingRequest request,
            Authentication auth) {
        Long batchId = request != null ? request.batchId() : null;
        return ResponseEntity.ok(preprocessingService.runPreprocessing(batchId, auth.getName()));
    }

    @GetMapping("/runs")
    public ResponseEntity<List<PreprocessingRunDto>> listRuns() {
        return ResponseEntity.ok(preprocessingService.listRuns());
    }
}
