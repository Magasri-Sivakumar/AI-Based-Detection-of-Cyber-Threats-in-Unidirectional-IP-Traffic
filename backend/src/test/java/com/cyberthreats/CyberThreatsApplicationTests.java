package com.cyberthreats;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class CyberThreatsApplicationTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void endToEndEightModuleWorkflow() throws Exception {
        // Public health endpoint
        mockMvc.perform(get("/api/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.database").value("CONNECTED"));

        // Protected endpoint rejects unauthenticated call
        mockMvc.perform(get("/api/dashboard/summary"))
                .andExpect(status().isUnauthorized());

        // Module 1: First registered user becomes ADMIN
        MvcResult adminReg = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "username": "sec_admin",
                                  "email": "admin@cyberthreats.local",
                                  "fullName": "Security Admin",
                                  "password": "StrongPassword123!"
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.user.role").value("ADMIN"))
                .andReturn();

        String adminToken = objectMapper.readTree(adminReg.getResponse().getContentAsString()).get("token").asText();

        // Second registered user becomes ANALYST
        MvcResult analystReg = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "username": "soc_analyst",
                                  "email": "analyst@cyberthreats.local",
                                  "fullName": "SOC Analyst",
                                  "password": "AnalystPassword123!"
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.user.role").value("ANALYST"))
                .andReturn();

        String analystToken = objectMapper.readTree(analystReg.getResponse().getContentAsString()).get("token").asText();

        // Analyst cannot access admin user management
        mockMvc.perform(get("/api/admin/users")
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isForbidden());

        // Module 1: Login works
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username": "sec_admin", "password": "StrongPassword123!"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty());

        // Module 3: Upload CSV with benign, malicious, duplicate, and missing fields
        String csv = """
                source_ip,destination_ip,source_port,destination_port,protocol,packet_count,byte_count,duration_ms,syn_count,ack_count,rst_count,fin_count,flow_entropy
                192.168.1.10,10.0.0.5,51234,443,TCP,42,36800,820,1,39,0,1,4.85
                192.168.1.10,10.0.0.5,51234,443,TCP,42,36800,820,1,39,0,1,4.85
                198.51.100.77,10.0.0.10,38210,80,TCP,20000,1600000,850,19500,10,0,0,1.55
                203.0.113.45,10.0.0.15,,22,TCP,120,7680,15,118,0,2,,,
                invalid_ip,10.0.0.15,1234,80,TCP,10,500,100,1,1,0,0,3.0
                """;
        MockMultipartFile file = new MockMultipartFile("file", "capture.csv", "text/csv", csv.getBytes(StandardCharsets.UTF_8));
        MvcResult uploadRes = mockMvc.perform(multipart("/api/traffic/upload")
                        .file(file)
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.validRows").value(4))
                .andExpect(jsonPath("$.rejectedRows").value(1))
                .andReturn();

        long batchId = objectMapper.readTree(uploadRes.getResponse().getContentAsString()).get("id").asLong();

        // Module 4: Preprocessing imputes missing fields & removes duplicate
        mockMvc.perform(post("/api/preprocessing/run")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"batchId\":" + batchId + "}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.inputRecords").value(4))
                .andExpect(jsonPath("$.duplicatesRemoved").value(1))
                .andExpect(jsonPath("$.missingValuesImputed").value(org.hamcrest.Matchers.greaterThan(0)))
                .andExpect(jsonPath("$.normalizedRecords").value(3));

        // Module 5: Train Tribuo model
        MvcResult trainRes = mockMvc.perform(post("/api/ml/train")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andReturn();
        double accuracy = objectMapper.readTree(trainRes.getResponse().getContentAsString()).get("accuracy").asDouble();
        assertThat(accuracy).isGreaterThan(0.85);

        // Module 5 & 6: Classify batch & generate alerts
        mockMvc.perform(post("/api/ml/classify")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"batchId\":" + batchId + "}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.processedCount").value(3))
                .andExpect(jsonPath("$.maliciousCount").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.alertsGenerated").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));

        // Module 6: Single flow real-time prediction
        mockMvc.perform(post("/api/ml/predict-single")
                        .header("Authorization", "Bearer " + analystToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "sourceIp": "198.51.100.99",
                                  "destinationIp": "10.0.0.10",
                                  "sourcePort": 33333,
                                  "destinationPort": 80,
                                  "protocol": "TCP",
                                  "packetCount": 22000,
                                  "byteCount": 1800000,
                                  "durationMs": 750,
                                  "synFlagCount": 21500,
                                  "ackFlagCount": 5,
                                  "rstFlagCount": 0,
                                  "finFlagCount": 0
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.predictedCategory").value("DOS_FLOOD"))
                .andExpect(jsonPath("$.malicious").value(true))
                .andExpect(jsonPath("$.confidenceScore").value(org.hamcrest.Matchers.greaterThan(0.5)));

        // Module 7: List alerts & update status
        MvcResult alertsRes = mockMvc.perform(get("/api/alerts")
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode alertsContent = objectMapper.readTree(alertsRes.getResponse().getContentAsString()).get("content");
        assertThat(alertsContent.size()).isGreaterThanOrEqualTo(1);
        long firstAlertId = alertsContent.get(0).get("id").asLong();

        mockMvc.perform(patch("/api/alerts/" + firstAlertId + "/status")
                        .header("Authorization", "Bearer " + analystToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"status": "INVESTIGATING", "resolutionNotes": "Blocked source IP at perimeter"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("INVESTIGATING"));

        // Module 2: Dashboard summary
        mockMvc.perform(get("/api/dashboard/summary")
                        .header("Authorization", "Bearer " + analystToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalTrafficRecords").value(3))
                .andExpect(jsonPath("$.totalAlerts").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));

        // Module 8: Reports (CSV + PDF) and Admin users & activity
        mockMvc.perform(get("/api/reports/export/csv")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", org.hamcrest.Matchers.containsString("text/csv")));

        MvcResult pdfRes = mockMvc.perform(get("/api/reports/export/pdf")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_PDF))
                .andReturn();
        assertThat(new String(pdfRes.getResponse().getContentAsByteArray(), 0, 4, StandardCharsets.US_ASCII))
                .isEqualTo("%PDF");

        mockMvc.perform(get("/api/admin/users")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));

        mockMvc.perform(get("/api/admin/activity")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(org.hamcrest.Matchers.greaterThan(3)));
    }
}
