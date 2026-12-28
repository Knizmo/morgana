package com.morgana.service.importer;

import com.morgana.model.Category;
import com.morgana.service.session.VaultSessionManager.NewEntry;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * What was read from an export file: entries ready to save and the problems found.
 *
 * <p>It holds plaintext passwords, so it must be closed, which wipes them.
 */
public final class ParsedExport implements AutoCloseable {

    static final int MAX_ENTRIES = 10_000;
    static final int MAX_NAME = 500;
    static final int MAX_SECRET = 100_000;

    private static final Instant OLDEST_DATE = Instant.parse("2000-01-01T00:00:00Z");

    /** Something that was not imported. Neither field ever contains a value from the file. */
    public record Problem(String where, String reason) {
    }

    private final ImportFormat format;
    private final List<NewEntry> entries = new ArrayList<>();
    private final List<Problem> problems = new ArrayList<>();

    ParsedExport(ImportFormat format) {
        this.format = format;
    }

    public ImportFormat format() {
        return format;
    }

    public List<NewEntry> entries() {
        return Collections.unmodifiableList(entries);
    }

    public List<Problem> problems() {
        return Collections.unmodifiableList(problems);
    }

    /** Wipes every password and note. */
    @Override
    public void close() {
        for (NewEntry entry : entries) {
            wipe(entry.password());
            wipe(entry.notes());
        }
        entries.clear();
    }

    void problem(String where, String reason) {
        problems.add(new Problem(where, reason));
    }

    /**
     * Checks and adds one entry. Takes ownership of {@code password} and {@code notes}: they are
     * wiped here if the entry is refused, and by {@link #close()} otherwise.
     *
     * @param name shown as the service name; the website is used if it is blank
     * @param changedAt when the password last changed, or {@code null} if the file does not say
     */
    void add(String where, String name, String website, String username, char[] password,
            char[] notes, Category category, Instant changedAt) throws InvalidImportException {
        String service = clean(name).isEmpty() ? host(website) : clean(name);
        String user = clean(username);
        String refusal = null;
        if (service.isEmpty()) {
            refusal = "no name or website";
        } else if (user.isEmpty() && password.length == 0 && notes.length == 0) {
            refusal = "empty";
        } else if (service.length() > MAX_NAME || user.length() > MAX_NAME
                || password.length > MAX_SECRET || notes.length > MAX_SECRET) {
            refusal = "too long";
        }
        if (refusal != null || entries.size() == MAX_ENTRIES) {
            wipe(password);
            wipe(notes);
            if (refusal == null) {
                throw new InvalidImportException("The file has more than " + MAX_ENTRIES + " entries.");
            }
            problem(where, refusal);
            return;
        }
        entries.add(new NewEntry(service, user, password, notes.length == 0 ? null : notes,
                category, plausible(changedAt)));
    }

    /** A wrong date would hide an old password from the auditor or make a new one look old. */
    private static Instant plausible(Instant date) {
        boolean valid = date != null && date.isAfter(OLDEST_DATE)
                && date.isBefore(Instant.now().plus(Duration.ofMinutes(1)));
        return valid ? date : null;
    }

    /** One line, without control or invisible formatting characters that could disguise a name. */
    private static String clean(String text) {
        return text == null ? "" : text.replaceAll("[\\p{Cc}\\p{Cf}\\s]+", " ").strip();
    }

    /** {@code https://www.example.com/login} becomes {@code example.com}. */
    static String host(String website) {
        String host = clean(website).replaceFirst("^[A-Za-z][A-Za-z0-9+.-]*://", "")
                .replaceFirst("[/?#,].*$", "")
                .replaceFirst("^.*@", "")
                .replaceFirst(":\\d*$", "")
                .toLowerCase(Locale.ROOT);
        return host.startsWith("www.") ? host.substring(4) : host;
    }

    static void wipe(char[] secret) {
        if (secret != null) {
            Arrays.fill(secret, '\0');
        }
    }
}
