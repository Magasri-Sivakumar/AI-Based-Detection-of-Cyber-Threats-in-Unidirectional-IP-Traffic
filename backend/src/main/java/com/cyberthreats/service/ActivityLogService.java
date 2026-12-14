package com.cyberthreats.service;

import com.cyberthreats.model.ActivityLog;
import com.cyberthreats.repository.ActivityLogRepository;
import org.springframework.stereotype.Service;

@Service
public class ActivityLogService {

    private final ActivityLogRepository activityLogRepository;

    public ActivityLogService(ActivityLogRepository activityLogRepository) {
        this.activityLogRepository = activityLogRepository;
    }

    public void log(String actorUsername, String action, String module, String details) {
        ActivityLog entry = new ActivityLog();
        entry.setActorUsername(actorUsername != null && !actorUsername.isBlank() ? actorUsername : "system");
        entry.setAction(action);
        entry.setModule(module);
        entry.setDetails(details);
        activityLogRepository.save(entry);
    }
}
