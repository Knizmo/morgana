package com.morgana.ui.auditlog;

import com.morgana.model.AuditEvent;
import com.morgana.model.AuditEventType;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.Comparator;
import java.util.List;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * What the audit-log screen works out from the raw events. Events are ordered by {@code logId},
 * not by time, so moving the system clock back cannot hide one.
 */
final class AuditHistory {

    /** Things that happened since the unlock before the current one. */
    record Alerts(int failedUnlocks, int tamperEvents) {
    }

    private AuditHistory() {
    }

    /**
     * Failed unlocks and tamper events the user has not had a chance to see yet: everything since
     * the unlock before the current one. The user can only look at the log after unlocking, so
     * counting from the current unlock would always give zero failures.
     */
    static Alerts alerts(List<AuditEvent> events) {
        int unlocks = 0;
        int failed = 0;
        int tampered = 0;
        for (AuditEvent event : newestFirst(events)) {
            AuditEventType type = event.eventType();
            if (type == AuditEventType.UNLOCK || type == AuditEventType.VAULT_CREATED) {
                unlocks++;
                if (unlocks == 2) {
                    break;
                }
            } else if (type == AuditEventType.UNLOCK_FAILED) {
                failed++;
            } else if (type == AuditEventType.TAMPER_DETECTED) {
                tampered++;
            }
        }
        return new Alerts(failed, tampered);
    }

    /** The last health score (100 minus the saved risk score) of every day that has one. */
    static SortedMap<LocalDate, Integer> dailyHealth(List<AuditEvent> events, ZoneId zone) {
        SortedMap<LocalDate, Integer> scores = new TreeMap<>();
        for (AuditEvent event : newestFirst(events)) {
            if (event.eventType() == AuditEventType.AUDIT_RUN && event.riskScore() != null) {
                scores.putIfAbsent(LocalDate.ofInstant(event.createdAt(), zone), 100 - event.riskScore());
            }
        }
        return scores;
    }

    static List<AuditEvent> newestFirst(List<AuditEvent> events) {
        return events.stream().sorted(Comparator.comparingLong(AuditEvent::logId).reversed()).toList();
    }

    static String label(AuditEventType type) {
        return switch (type) {
            case VAULT_CREATED -> "Vault created";
            case UNLOCK -> "Unlocked";
            case UNLOCK_FAILED -> "Failed unlock";
            case LOCK -> "Locked";
            case CREATE_ENTRY -> "Entry added";
            case UPDATE_ENTRY -> "Entry changed";
            case DELETE_ENTRY -> "Entry deleted";
            case REVEAL_PASSWORD -> "Password revealed";
            case COPY_PASSWORD -> "Password copied";
            case MASTER_PASSWORD_CHANGED -> "Master password changed";
            case TAMPER_DETECTED -> "Damaged or modified data";
            case EXPORT_BACKUP -> "Backup exported";
            case IMPORT_BACKUP -> "Backup imported";
            case IMPORT -> "Passwords imported";
            case AUDIT_RUN -> "Health check";
        };
    }
}
