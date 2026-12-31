package com.morgana.service.importer;

import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.service.audit.AuditService;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.service.session.VaultSessionManager.NewEntry;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Compares an export with the vault and saves the new entries (#38), only through
 * {@link VaultSessionManager}.
 */
public final class ImportService {

    /** How an entry in the file relates to the vault and to the entries before it in the file. */
    public enum Match {
        /** No entry has this service and username. */
        NEW,
        /** Same service and username, but another password, note or type: saved as a second entry. */
        SIMILAR,
        /** Identical in every field: never saved twice. */
        DUPLICATE
    }

    private record Login(String service, String username) {

        static Login of(String service, String username) {
            return new Login(service.toLowerCase(Locale.ROOT), username.toLowerCase(Locale.ROOT));
        }
    }

    /** References to arrays owned by the session or the export; read, never kept. */
    private record Details(char[] password, char[] notes, Category category) {

        boolean sameAs(Details other) {
            return category == other.category && Arrays.equals(password, other.password)
                    && Arrays.equals(orEmpty(notes), orEmpty(other.notes));
        }

        private static char[] orEmpty(char[] value) {
            return value == null ? new char[0] : value;
        }
    }

    private final VaultSessionManager session;
    private final AuditService audit;

    public ImportService(VaultSessionManager session, AuditService audit) {
        this.session = Objects.requireNonNull(session, "session");
        this.audit = Objects.requireNonNull(audit, "audit");
    }

    /** @return one result per entry of {@code export}, in the same order */
    public List<Match> compare(ParsedExport export) throws IOException {
        // Holds the session's lock, so an auto-lock cannot wipe the passwords while comparing.
        return session.withUnlockedEntries(saved -> {
            Map<Login, List<Details>> known = new HashMap<>();
            for (DecryptedEntry entry : saved) {
                known.computeIfAbsent(Login.of(entry.serviceName(), entry.username()),
                        login -> new ArrayList<>())
                        .add(new Details(entry.password(), entry.notes(), entry.category()));
            }
            List<Match> matches = new ArrayList<>(export.entries().size());
            for (NewEntry entry : export.entries()) {
                Details details = new Details(entry.password(), entry.notes(), entry.category());
                List<Details> sameLogin = known.computeIfAbsent(
                        Login.of(entry.serviceName(), entry.username()), login -> new ArrayList<>());
                if (sameLogin.stream().anyMatch(details::sameAs)) {
                    matches.add(Match.DUPLICATE);
                } else {
                    matches.add(sameLogin.isEmpty() ? Match.NEW : Match.SIMILAR);
                    sameLogin.add(details);
                }
            }
            return matches;
        });
    }

    /**
     * Saves everything except duplicates, in one transaction: all of it or none of it.
     *
     * @return how many entries were added
     */
    public int save(ParsedExport export)
            throws IOException, SQLException, GeneralSecurityException {
        long userId = session.vaultUser().orElseThrow().userId();
        List<Match> matches = compare(export); // again: the vault may have changed since the preview
        List<NewEntry> batch = new ArrayList<>();
        for (int i = 0; i < matches.size(); i++) {
            if (matches.get(i) != Match.DUPLICATE) {
                batch.add(export.entries().get(i));
            }
        }
        if (batch.isEmpty()) {
            return 0;
        }
        int added = session.importEntries(batch).size();
        try {
            audit.recordEvent(userId, AuditEventType.IMPORT);
        } catch (SQLException e) {
            // The entries are saved, and each has its own event: do not report a failed import.
        }
        return added;
    }
}
