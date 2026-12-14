package com.cyberthreats.controller;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.sql.DataSource;
import java.sql.Connection;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class HealthController {

    private final DataSource dataSource;

    @Autowired
    public HealthController(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> health() {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("status", "UP");
        response.put("service", "Cyber Threats Detection Backend");
        response.put("timestamp", Instant.now().toString());
        response.put("javaVersion", System.getProperty("java.version"));

        try (Connection conn = dataSource.getConnection()) {
            boolean valid = conn.isValid(2);
            response.put("database", valid ? "CONNECTED" : "DISCONNECTED");
            response.put("databaseProduct", conn.getMetaData().getDatabaseProductName());
        } catch (Exception ex) {
            response.put("database", "ERROR");
            response.put("databaseError", ex.getMessage());
        }

        return ResponseEntity.ok(response);
    }

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> status() {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("project", "AI-Based Detection of Cyber Threats in Unidirectional IP Traffic");
        response.put("backend", "Spring Boot 3 (Java 21)");
        response.put("mlEngine", "Oracle Tribuo (Java ML)");
        response.put("ready", true);
        return ResponseEntity.ok(response);
    }
}
