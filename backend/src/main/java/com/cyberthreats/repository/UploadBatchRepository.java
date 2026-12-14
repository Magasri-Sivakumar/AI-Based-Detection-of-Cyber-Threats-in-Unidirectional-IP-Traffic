package com.cyberthreats.repository;

import com.cyberthreats.model.UploadBatch;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface UploadBatchRepository extends JpaRepository<UploadBatch, Long> {
    List<UploadBatch> findAllByOrderByUploadedAtDesc();
}
