package com.cyberthreats.repository;

import com.cyberthreats.model.MlModelMetrics;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface MlModelMetricsRepository extends JpaRepository<MlModelMetrics, Long> {
    Optional<MlModelMetrics> findFirstByActiveTrueOrderByTrainedAtDesc();
    List<MlModelMetrics> findAllByOrderByTrainedAtDesc();
}
