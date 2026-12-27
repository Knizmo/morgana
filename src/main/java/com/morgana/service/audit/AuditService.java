package com.morgana.service.audit;

import com.morgana.dao.AuditLogDao;
import com.morgana.model.AuditEvent;
import com.morgana.model.AuditEventType;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import javax.sql.DataSource;

/**
 * The single service that writes and reads {@code audit_logs} records.
 *
 * <p>Implements issue #18 and OWASP A09 (Security Logging and Alerting Failures):
 * <ul>
 *   <li><b>Fixed event vocabulary</b> — every write goes through {@link AuditEventType}; the API
 *       takes no free-text event name and no free-text payload, so a secret or a plaintext service
 *       name cannot end up in the log.</li>
 *   <li><b>Risk-score snapshot</b> — {@link #recordAuditRun(long, int)} stores the auditor's score
 *       in {@code audit_logs.risk_score} when an audit run completes.</li>
 *   <li><b>Read-only queries</b> — {@link #recentEvents(long, int)}, {@link #allEvents(long)} and
 *       {@link #countFailedUnlocksSinceLastUnlock(long)} return {@link AuditEvent} records for the
 *       audit-log viewer (#20); nothing here mutates existing events.</li>
 * </ul>
 *
 * <p>The audit log is not tamper-proof on disk (see docs/THREAT_MODEL.md §4): an attacker with the
 * SQLite file can edit or delete rows. Reads still strict-parse the event type so a tampered row
 * fails closed with a data-integrity {@code SQLException}.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class AuditService {

    private final AuditLogDao auditLogDao;

    /** Wraps a DAO over the given pool. */
    public AuditService(DataSource dataSource) {
        this(new AuditLogDao(Objects.requireNonNull(dataSource, "dataSource")));
    }

    /** Direct constructor for callers/tests that already hold a DAO. */
    public AuditService(AuditLogDao auditLogDao) {
        this.auditLogDao = Objects.requireNonNull(auditLogDao, "auditLogDao");
    }

    /**
     * Records one event with no risk score and no entry reference.
     *
     * @return the stored event (with database id and timestamp)
     */
    public AuditEvent recordEvent(long userId, AuditEventType eventType) throws SQLException {
        return recordEvent(userId, eventType, null, null);
    }

    /**
     * Records one event, optionally tied to an entry.
     *
     * @param entryId entry the event refers to, or {@code null}
     * @return the stored event (with database id and timestamp)
     */
    public AuditEvent recordEvent(long userId, AuditEventType eventType, Long entryId)
            throws SQLException {
        return recordEvent(userId, eventType, entryId, null);
    }

    /**
     * Records one event with every non-secret field the schema allows. The only inputs are the
     * owner id, an enum constant, an optional entry id, and an optional integer score: no string
     * payload exists in this API, so secrets and plaintext service names cannot be logged.
     */
    public AuditEvent recordEvent(long userId, AuditEventType eventType, Long entryId,
            Integer riskScore) throws SQLException {
        Objects.requireNonNull(eventType, "eventType");
        return auditLogDao.insert(
                new AuditEvent(0L, userId, eventType, riskScore, entryId, Instant.now()));
    }

    /**
     * Records the completion of an AI Security Auditor run with its risk-score snapshot
     * ({@link AuditEventType#AUDIT_RUN}).
     *
     * @param riskScore snapshot returned by the audit run (stored in {@code risk_score})
     */
    public AuditEvent recordAuditRun(long userId, int riskScore) throws SQLException {
        return recordEvent(userId, AuditEventType.AUDIT_RUN, null, riskScore);
    }

    /**
     * Read-only query for the audit-log viewer: the newest {@code limit} events of a user.
     *
     * @throws IllegalArgumentException if {@code limit} is negative
     */
    public List<AuditEvent> recentEvents(long userId, int limit) throws SQLException {
        return auditLogDao.findRecentByUserId(userId, limit);
    }

    /** Read-only query: every event of a user, newest first. */
    public List<AuditEvent> allEvents(long userId) throws SQLException {
        return auditLogDao.findByUserId(userId);
    }

    /**
     * Counts {@link AuditEventType#UNLOCK_FAILED} events since the most recent successful
     * {@link AuditEventType#UNLOCK}; if the vault has never been unlocked successfully, every
     * failed attempt counts. Shown by the audit-log viewer (#20).
     */
    public int countFailedUnlocksSinceLastUnlock(long userId) throws SQLException {
        int failures = 0;
        // Order by log_id, not created_at: moving the system clock back must not hide attempts.
        for (AuditEvent event : auditLogDao.findByUserIdOrderedByLogId(userId)) {
            if (event.eventType() == AuditEventType.UNLOCK) {
                break;
            }
            if (event.eventType() == AuditEventType.UNLOCK_FAILED) {
                failures++;
            }
        }
        return failures;
    }
}
