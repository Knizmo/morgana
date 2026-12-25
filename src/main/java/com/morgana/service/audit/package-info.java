/**
 * AuditService: records security events and exposes read-only AuditEvent queries.
 *
 * <p>{@link com.morgana.service.audit.AuditService} is the only service that writes
 * {@code audit_logs}. Every event type comes from the fixed
 * {@link com.morgana.model.AuditEventType} enum — never free text — and the write API accepts no
 * string payload, so neither passwords nor plaintext service names can reach the log.
 *
 * <p>The AI Security Auditor's risk-score snapshot is stored with
 * {@code recordAuditRun(userId, riskScore)}; the audit-log viewer (#20) reads the events through
 * {@code recentEvents(userId, limit)} / {@code allEvents(userId)} and the
 * {@code countFailedUnlocksSinceLastUnlock(userId)} summary.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
package com.morgana.service.audit;
