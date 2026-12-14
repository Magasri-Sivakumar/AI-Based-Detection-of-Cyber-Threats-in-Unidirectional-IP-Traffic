package com.cyberthreats.repository;

import com.cyberthreats.model.PreprocessingRun;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface PreprocessingRunRepository extends JpaRepository<PreprocessingRun, Long> {
    List<PreprocessingRun> findAllByOrderByExecutedAtDesc();
}
