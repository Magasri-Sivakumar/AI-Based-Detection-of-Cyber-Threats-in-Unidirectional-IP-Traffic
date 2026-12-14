package com.cyberthreats.controller;

import com.cyberthreats.dto.TrafficDtos.*;
import com.cyberthreats.service.TrafficCollectionService;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.util.List;

@RestController
@RequestMapping("/api/traffic")
public class TrafficController {

    private final TrafficCollectionService trafficCollectionService;

    public TrafficController(TrafficCollectionService trafficCollectionService) {
        this.trafficCollectionService = trafficCollectionService;
    }

    @PostMapping(value = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<UploadBatchDto> uploadCsv(
            @RequestParam("file") MultipartFile file,
            Authentication auth) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(trafficCollectionService.uploadCsv(file, auth.getName()));
    }

    @PostMapping("/records")
    public ResponseEntity<TrafficRecordDto> createRecord(
            @Valid @RequestBody CreateTrafficRequest request,
            Authentication auth) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(trafficCollectionService.createSingleRecord(request, auth.getName()));
    }

    @GetMapping("/records")
    public ResponseEntity<Page<TrafficRecordDto>> listRecords(
            @RequestParam(required = false) Long batchId,
            @RequestParam(required = false) String search,
            @RequestParam(required = false) Boolean malicious,
            @RequestParam(required = false) String category,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "15") int size) {
        return ResponseEntity.ok(trafficCollectionService.listRecords(batchId, search, malicious, category, page, size));
    }

    @GetMapping("/batches")
    public ResponseEntity<List<UploadBatchDto>> listBatches() {
        return ResponseEntity.ok(trafficCollectionService.listBatches());
    }

    @GetMapping("/sample-csv")
    public ResponseEntity<byte[]> downloadSampleCsv() {
        byte[] csvBytes = trafficCollectionService.generateSampleCsv().getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=sample_unidirectional_ip_traffic.csv")
                .contentType(MediaType.parseMediaType("text/csv"))
                .body(csvBytes);
    }
}
