package com.morgana.model;

import java.time.Instant;
import java.util.Objects;

/**
 * One security-relevant event, mirroring the {@code audit_logs} row.
 *
 * <p>Audit rows carry no secret material: an event type, an optional risk-score snapshot from the
 * AI auditor, an optional entry reference, and a timestamp. {@code entryId} is {@code null} when the
 * referenced entry was deleted (the FK is {@code ON DELETE SET NULL}).
 *
 * @param logId {@code audit_logs.log_id} (0 before insert)
 * @param userId owning {@code users.user_id}
 * @param eventType event name, e.g. {@code UNLOCK}, {@code COPY_PASSWORD}, {@code FAILED_UNLOCK}
 * @param riskScore optional auditor risk snapshot
 * @param entryId optional related vault entry
 * @param createdAt event time
 */
public record AuditEvent(
        long logId,
        long userId,
        String eventType,
        Integer riskScore,
        Long entryId,
        Instant createdAt) {

    public AuditEvent {
        Objects.requireNonNull(eventType, "eventType");
        Objects.requireNonNull(createdAt, "createdAt");
    }
}
