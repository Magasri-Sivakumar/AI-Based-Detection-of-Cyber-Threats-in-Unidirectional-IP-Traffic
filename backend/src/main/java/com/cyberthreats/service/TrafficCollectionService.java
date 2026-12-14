package com.cyberthreats.service;

import com.cyberthreats.dto.TrafficDtos.*;
import com.cyberthreats.model.TrafficRecord;
import com.cyberthreats.model.UploadBatch;
import com.cyberthreats.model.User;
import com.cyberthreats.repository.TrafficRecordRepository;
import com.cyberthreats.repository.UploadBatchRepository;
import com.cyberthreats.repository.UserRepository;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

@Service
public class TrafficCollectionService {

    private static final Pattern IP_PATTERN = Pattern.compile("^[0-9a-fA-F.:]{3,45}$");

    private final TrafficRecordRepository trafficRecordRepository;
    private final UploadBatchRepository uploadBatchRepository;
    private final UserRepository userRepository;
    private final ActivityLogService activityLogService;

    public TrafficCollectionService(
            TrafficRecordRepository trafficRecordRepository,
            UploadBatchRepository uploadBatchRepository,
            UserRepository userRepository,
            ActivityLogService activityLogService) {
        this.trafficRecordRepository = trafficRecordRepository;
        this.uploadBatchRepository = uploadBatchRepository;
        this.userRepository = userRepository;
        this.activityLogService = activityLogService;
    }

    @Transactional
    public UploadBatchDto uploadCsv(MultipartFile file, String username) {
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("Please select a non-empty CSV file to upload.");
        }
        String fileName = file.getOriginalFilename() != null ? file.getOriginalFilename() : "traffic.csv";
        if (!fileName.toLowerCase(Locale.ROOT).endsWith(".csv")) {
            throw new IllegalArgumentException("Only .csv dataset files are supported.");
        }

        User uploader = userRepository.findByUsernameIgnoreCase(username).orElse(null);
        List<TrafficRecord> parsedRecords = new ArrayList<>();
        int totalRows = 0;
        int rejectedRows = 0;

        try (BufferedReader reader = new BufferedReader(new InputStreamReader(file.getInputStream(), StandardCharsets.UTF_8));
             CSVParser parser = CSVFormat.DEFAULT.builder()
                     .setHeader()
                     .setSkipHeaderRecord(true)
                     .setIgnoreHeaderCase(true)
                     .setTrim(true)
                     .build()
                     .parse(reader)) {

            Map<String, String> headerLookup = buildHeaderLookup(parser.getHeaderMap().keySet());
            if (!headerLookup.containsKey("source_ip") || !headerLookup.containsKey("destination_ip")) {
                throw new IllegalArgumentException(
                        "CSV must contain source_ip (or src_ip) and destination_ip (or dst_ip) columns.");
            }

            for (CSVRecord csv : parser) {
                totalRows++;
                String srcIp = getVal(csv, headerLookup.get("source_ip"));
                String dstIp = getVal(csv, headerLookup.get("destination_ip"));
                if (srcIp == null || dstIp == null || !IP_PATTERN.matcher(srcIp).matches() || !IP_PATTERN.matcher(dstIp).matches()) {
                    rejectedRows++;
                    continue;
                }

                TrafficRecord record = new TrafficRecord();
                record.setSourceIp(srcIp);
                record.setDestinationIp(dstIp);
                record.setSourcePort(parseInteger(getVal(csv, headerLookup.get("source_port"))));
                record.setDestinationPort(parseInteger(getVal(csv, headerLookup.get("destination_port"))));

                String proto = getVal(csv, headerLookup.get("protocol"));
                record.setProtocol(proto != null ? proto.toUpperCase(Locale.ROOT) : null);

                record.setPacketCount(parseLong(getVal(csv, headerLookup.get("packet_count"))));
                record.setByteCount(parseLong(getVal(csv, headerLookup.get("byte_count"))));
                record.setDurationMs(parseDouble(getVal(csv, headerLookup.get("duration_ms"))));
                record.setSynFlagCount(parseInteger(getVal(csv, headerLookup.get("syn_count"))));
                record.setAckFlagCount(parseInteger(getVal(csv, headerLookup.get("ack_count"))));
                record.setRstFlagCount(parseInteger(getVal(csv, headerLookup.get("rst_count"))));
                record.setFinFlagCount(parseInteger(getVal(csv, headerLookup.get("fin_count"))));
                record.setFlowEntropy(parseDouble(getVal(csv, headerLookup.get("flow_entropy"))));
                record.setRawLabel(getVal(csv, headerLookup.get("label")));

                computeDerivedMetricsIfPresent(record);
                parsedRecords.add(record);
            }
        } catch (IllegalArgumentException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new IllegalArgumentException("Failed to parse CSV file: " + ex.getMessage());
        }

        if (parsedRecords.isEmpty()) {
            throw new IllegalArgumentException("No valid unidirectional IP traffic records were found in the CSV.");
        }

        UploadBatch batch = new UploadBatch();
        batch.setFileName(fileName);
        batch.setFileSizeBytes(file.getSize());
        batch.setTotalRows(totalRows);
        batch.setValidRows(parsedRecords.size());
        batch.setRejectedRows(rejectedRows);
        batch.setStatus("UPLOADED");
        batch.setUploadedBy(uploader);
        UploadBatch savedBatch = uploadBatchRepository.save(batch);

        for (TrafficRecord rec : parsedRecords) {
            rec.setBatch(savedBatch);
        }
        trafficRecordRepository.saveAll(parsedRecords);

        activityLogService.log(username, "CSV_UPLOADED", "TRAFFIC_COLLECTION",
                String.format("Uploaded %s (%d valid rows, %d rejected)", fileName, parsedRecords.size(), rejectedRows));

        return UploadBatchDto.from(savedBatch);
    }

    @Transactional
    public TrafficRecordDto createSingleRecord(CreateTrafficRequest req, String username) {
        TrafficRecord record = new TrafficRecord();
        record.setSourceIp(req.sourceIp().trim());
        record.setDestinationIp(req.destinationIp().trim());
        record.setSourcePort(req.sourcePort() != null ? req.sourcePort() : 49152);
        record.setDestinationPort(req.destinationPort() != null ? req.destinationPort() : 80);
        record.setProtocol(req.protocol().trim().toUpperCase(Locale.ROOT));
        record.setPacketCount(req.packetCount() != null ? req.packetCount() : 10L);
        record.setByteCount(req.byteCount() != null ? req.byteCount() : 1200L);
        record.setDurationMs(req.durationMs() != null ? req.durationMs() : 100.0);
        record.setSynFlagCount(req.synFlagCount() != null ? req.synFlagCount() : 1);
        record.setAckFlagCount(req.ackFlagCount() != null ? req.ackFlagCount() : 1);
        record.setRstFlagCount(req.rstFlagCount() != null ? req.rstFlagCount() : 0);
        record.setFinFlagCount(req.finFlagCount() != null ? req.finFlagCount() : 1);
        record.setFlowEntropy(req.flowEntropy() != null ? req.flowEntropy() : estimateEntropy(record));

        computeDerivedMetricsIfPresent(record);
        TrafficRecord saved = trafficRecordRepository.save(record);

        activityLogService.log(username, "FLOW_CREATED", "TRAFFIC_COLLECTION",
                String.format("Added unidirectional flow %s -> %s:%d (%s)",
                        saved.getSourceIp(), saved.getDestinationIp(), saved.getDestinationPort(), saved.getProtocol()));

        return TrafficRecordDto.from(saved);
    }

    public Page<TrafficRecordDto> listRecords(Long batchId, String search, Boolean malicious, String category, int page, int size) {
        String cleanSearch = (search != null && !search.isBlank()) ? search.trim() : null;
        String cleanCat = (category != null && !category.isBlank()) ? category.trim() : null;
        PageRequest pageable = PageRequest.of(Math.max(0, page), Math.min(Math.max(1, size), 100), Sort.by(Sort.Direction.DESC, "id"));
        return trafficRecordRepository.searchRecords(batchId, cleanSearch, malicious, cleanCat, pageable)
                .map(TrafficRecordDto::from);
    }

    public List<UploadBatchDto> listBatches() {
        return uploadBatchRepository.findAllByOrderByUploadedAtDesc().stream()
                .map(UploadBatchDto::from)
                .toList();
    }

    public String generateSampleCsv() {
        return """
                source_ip,destination_ip,source_port,destination_port,protocol,packet_count,byte_count,duration_ms,syn_count,ack_count,rst_count,fin_count,flow_entropy,label
                192.168.10.24,10.0.1.15,51234,443,TCP,42,36800,820,1,39,0,1,4.85,BENIGN
                192.168.10.31,10.0.1.20,54112,80,TCP,28,18400,450,1,26,0,1,4.40,BENIGN
                10.10.4.12,8.8.8.8,60120,53,UDP,4,512,35,0,0,0,0,3.90,BENIGN
                172.16.8.55,10.0.2.8,49801,443,TCP,65,54200,1120,1,62,0,1,5.10,BENIGN
                203.0.113.45,10.0.1.15,41022,22,TCP,120,7680,15,118,0,2,0,1.25,PORT_SCAN
                203.0.113.45,10.0.1.15,41023,23,TCP,95,6080,12,95,0,0,0,1.18,PORT_SCAN
                203.0.113.45,10.0.1.15,41024,445,TCP,140,8960,18,136,0,4,0,1.20,PORT_SCAN
                198.51.100.77,10.0.1.10,38210,80,TCP,18500,1480000,900,18200,12,0,0,1.65,DOS_FLOOD
                198.51.100.78,10.0.1.10,38211,80,TCP,24000,1920000,850,23500,5,0,0,1.50,DOS_FLOOD
                198.51.100.79,10.0.1.10,55000,53,UDP,16200,12960000,700,0,0,0,0,2.10,DOS_FLOOD
                185.220.101.9,10.0.1.5,52210,22,TCP,420,46200,2400,210,140,70,0,3.15,BRUTE_FORCE
                185.220.101.9,10.0.1.5,52211,3389,TCP,510,58400,2800,250,160,95,0,3.25,BRUTE_FORCE
                10.0.3.44,198.18.0.99,59200,443,TCP,3800,5400000,12500,2,3790,0,1,7.65,DATA_EXFILTRATION
                10.0.3.44,198.18.0.99,59201,8443,TCP,4600,6850000,15200,2,4590,0,1,7.82,DATA_EXFILTRATION
                10.0.4.19,45.155.205.33,61444,4444,TCP,18,1440,60000,3,12,0,1,2.05,BOTNET_BEACON
                10.0.4.19,45.155.205.33,61445,9001,TCP,22,1760,65000,4,15,0,1,2.15,BOTNET_BEACON
                192.168.10.24,10.0.1.15,51234,443,TCP,42,36800,820,1,39,0,1,4.85,BENIGN
                203.0.113.88,10.0.1.25,,3306,TCP,310,29500,1600,150,90,45,,,BRUTE_FORCE
                10.0.5.77,172.217.16.14,50011,443,,35,28000,,1,33,0,1,,BENIGN
                198.51.100.77,10.0.1.10,38210,80,TCP,18500,1480000,900,18200,12,0,0,1.65,DOS_FLOOD
                """;
    }

    public static void computeDerivedMetricsIfPresent(TrafficRecord record) {
        if (record.getPacketCount() != null && record.getDurationMs() != null && record.getDurationMs() > 0) {
            record.setPacketsPerSecond(round2(record.getPacketCount() / (record.getDurationMs() / 1000.0)));
        }
        if (record.getByteCount() != null && record.getPacketCount() != null && record.getPacketCount() > 0) {
            record.setBytesPerPacket(round2((double) record.getByteCount() / record.getPacketCount()));
        }
    }

    public static double estimateEntropy(TrafficRecord r) {
        double bpp = r.getBytesPerPacket() != null ? r.getBytesPerPacket() : 256.0;
        return round2(Math.min(7.9, Math.max(1.2, Math.log1p(bpp) * 0.9)));
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }

    private Map<String, String> buildHeaderLookup(Set<String> rawHeaders) {
        Map<String, String> lookup = new HashMap<>();
        for (String header : rawHeaders) {
            String norm = header.trim().toLowerCase(Locale.ROOT).replaceAll("[\\s-]+", "_");
            switch (norm) {
                case "source_ip", "src_ip", "srcip", "sourceip" -> lookup.put("source_ip", header);
                case "destination_ip", "dst_ip", "dstip", "destinationip", "dest_ip" -> lookup.put("destination_ip", header);
                case "source_port", "src_port", "srcport", "sport" -> lookup.put("source_port", header);
                case "destination_port", "dst_port", "dstport", "dport", "dest_port" -> lookup.put("destination_port", header);
                case "protocol", "proto" -> lookup.put("protocol", header);
                case "packet_count", "packets", "tot_fwd_pkts", "pkts" -> lookup.put("packet_count", header);
                case "byte_count", "bytes", "totlen_fwd_pkts" -> lookup.put("byte_count", header);
                case "duration_ms", "duration", "flow_duration" -> lookup.put("duration_ms", header);
                case "syn_count", "syn_flag_count", "syn_flag_cnt", "syn" -> lookup.put("syn_count", header);
                case "ack_count", "ack_flag_count", "ack_flag_cnt", "ack" -> lookup.put("ack_count", header);
                case "rst_count", "rst_flag_count", "rst_flag_cnt", "rst" -> lookup.put("rst_count", header);
                case "fin_count", "fin_flag_count", "fin_flag_cnt", "fin" -> lookup.put("fin_count", header);
                case "flow_entropy", "entropy" -> lookup.put("flow_entropy", header);
                case "label", "attack_cat", "category" -> lookup.put("label", header);
                default -> { }
            }
        }
        return lookup;
    }

    private String getVal(CSVRecord csv, String column) {
        if (column == null || !csv.isMapped(column)) {
            return null;
        }
        String val = csv.get(column);
        return (val == null || val.isBlank()) ? null : val.trim();
    }

    private Integer parseInteger(String val) {
        if (val == null) return null;
        try {
            return (int) Double.parseDouble(val);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private Long parseLong(String val) {
        if (val == null) return null;
        try {
            return (long) Double.parseDouble(val);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private Double parseDouble(String val) {
        if (val == null) return null;
        try {
            double d = Double.parseDouble(val);
            return Double.isFinite(d) ? d : null;
        } catch (NumberFormatException ex) {
            return null;
        }
    }
}
