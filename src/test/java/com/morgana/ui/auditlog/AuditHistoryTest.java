package com.morgana.ui.auditlog;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.morgana.model.AuditEvent;
import com.morgana.model.AuditEventType;
import com.morgana.ui.auditlog.AuditHistory.Alerts;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AuditHistoryTest {

    private final List<AuditEvent> events = new ArrayList<>();

    @Test
    void countsFailuresBetweenThePreviousAndTheCurrentUnlock() {
        log(AuditEventType.VAULT_CREATED, AuditEventType.UNLOCK_FAILED, AuditEventType.UNLOCK,
                AuditEventType.LOCK, AuditEventType.UNLOCK_FAILED, AuditEventType.UNLOCK_FAILED,
                AuditEventType.TAMPER_DETECTED, AuditEventType.UNLOCK, AuditEventType.CREATE_ENTRY);

        assertEquals(new Alerts(2, 1), AuditHistory.alerts(events));
    }

    @Test
    void failuresAlreadySeenInAnEarlierSessionAreNotReportedAgain() {
        log(AuditEventType.VAULT_CREATED, AuditEventType.UNLOCK_FAILED, AuditEventType.UNLOCK,
                AuditEventType.LOCK, AuditEventType.UNLOCK);

        assertEquals(new Alerts(0, 0), AuditHistory.alerts(events));
    }

    @Test
    void movingTheClockBackDoesNotHideAFailure() {
        log(AuditEventType.UNLOCK);
        add(AuditEventType.UNLOCK_FAILED, null, "2020-01-01T00:00:00Z");
        log(AuditEventType.UNLOCK);

        assertEquals(new Alerts(1, 0), AuditHistory.alerts(events));
    }

    @Test
    void keepsTheLastScoreOfEachDayAsHealth() {
        add(AuditEventType.AUDIT_RUN, 70, "2026-01-01T08:00:00Z");
        add(AuditEventType.AUDIT_RUN, 40, "2026-01-01T20:00:00Z");
        add(AuditEventType.AUDIT_RUN, 10, "2026-01-03T08:00:00Z");

        assertEquals(Map.of(LocalDate.of(2026, 1, 1), 60, LocalDate.of(2026, 1, 3), 90),
                AuditHistory.dailyHealth(events, ZoneOffset.UTC));
    }

    @Test
    void everyEventTypeHasAReadableLabel() {
        for (AuditEventType type : AuditEventType.values()) {
            assertFalse(AuditHistory.label(type).contains("_"), type.name());
        }
    }

    private void log(AuditEventType... types) {
        for (AuditEventType type : types) {
            add(type, null, "2026-01-01T00:00:00Z");
        }
    }

    private void add(AuditEventType type, Integer riskScore, String time) {
        events.add(new AuditEvent(events.size() + 1, 1, type, riskScore, null, Instant.parse(time)));
    }
}
