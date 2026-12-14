package com.cyberthreats.repository;

import com.cyberthreats.model.TrafficRecord;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface TrafficRecordRepository extends JpaRepository<TrafficRecord, Long> {

    List<TrafficRecord> findByBatchIdOrderByIdAsc(Long batchId);
    List<TrafficRecord> findAllByOrderByIdAsc();
    List<TrafficRecord> findByBatchIdAndPredictedLabelIsNullOrderByIdAsc(Long batchId);
    List<TrafficRecord> findByPredictedLabelIsNullOrderByIdAsc();

    long countByIsMaliciousTrue();
    long countByIsMaliciousFalse();
    long countByPredictedLabelIsNotNull();
    long countByPreprocessedTrue();

    @Query("SELECT t.predictedLabel, COUNT(t) FROM TrafficRecord t WHERE t.predictedLabel IS NOT NULL GROUP BY t.predictedLabel")
    List<Object[]> countByPredictedLabelGrouped();

    @Query("SELECT COALESCE(t.protocol, 'OTHER'), COUNT(t) FROM TrafficRecord t GROUP BY COALESCE(t.protocol, 'OTHER')")
    List<Object[]> countByProtocolGrouped();

    @Query("SELECT t FROM TrafficRecord t WHERE " +
           "(:batchId IS NULL OR t.batch.id = :batchId) AND " +
           "(:search IS NULL OR LOWER(t.sourceIp) LIKE LOWER(CONCAT('%', :search, '%')) " +
           "  OR LOWER(t.destinationIp) LIKE LOWER(CONCAT('%', :search, '%')) " +
           "  OR LOWER(COALESCE(t.predictedLabel, '')) LIKE LOWER(CONCAT('%', :search, '%')) " +
           "  OR LOWER(COALESCE(t.protocol, '')) LIKE LOWER(CONCAT('%', :search, '%'))) AND " +
           "(:malicious IS NULL OR t.isMalicious = :malicious) AND " +
           "(:category IS NULL OR t.predictedLabel = :category)")
    Page<TrafficRecord> searchRecords(
            @Param("batchId") Long batchId,
            @Param("search") String search,
            @Param("malicious") Boolean malicious,
            @Param("category") String category,
            Pageable pageable);
}
