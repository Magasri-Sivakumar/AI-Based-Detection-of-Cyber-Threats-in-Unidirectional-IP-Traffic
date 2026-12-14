package com.cyberthreats.repository;

import com.cyberthreats.model.SecurityAlert;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface SecurityAlertRepository extends JpaRepository<SecurityAlert, Long> {

    boolean existsByTrafficRecordId(Long trafficRecordId);
    List<SecurityAlert> findTop8ByOrderByCreatedAtDesc();
    List<SecurityAlert> findAllByOrderByCreatedAtDesc();
    long countByStatus(SecurityAlert.Status status);

    @Query("SELECT a.severity, COUNT(a) FROM SecurityAlert a GROUP BY a.severity")
    List<Object[]> countBySeverityGrouped();

    @Query("SELECT a FROM SecurityAlert a WHERE " +
           "(:search IS NULL OR LOWER(a.title) LIKE LOWER(CONCAT('%', :search, '%')) " +
           "  OR LOWER(a.sourceIp) LIKE LOWER(CONCAT('%', :search, '%')) " +
           "  OR LOWER(a.destinationIp) LIKE LOWER(CONCAT('%', :search, '%')) " +
           "  OR LOWER(a.threatCategory) LIKE LOWER(CONCAT('%', :search, '%'))) AND " +
           "(:severity IS NULL OR a.severity = :severity) AND " +
           "(:status IS NULL OR a.status = :status) AND " +
           "(:category IS NULL OR a.threatCategory = :category)")
    Page<SecurityAlert> searchAlerts(
            @Param("search") String search,
            @Param("severity") SecurityAlert.Severity severity,
            @Param("status") SecurityAlert.Status status,
            @Param("category") String category,
            Pageable pageable);
}
