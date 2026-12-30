package com.morgana.service.importer;

import com.morgana.model.Category;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Turns the CSV exports of the four supported apps into entries. Columns are found by name. */
final class CsvExports {

    /** Firefox exports the keys of its Sync account as if they were a login. */
    private static final String FIREFOX_SYNC = "chrome://FirefoxAccounts";

    /** One row, read through the column names of the first row. */
    private record Cells(Map<String, Integer> columns, CsvReader.Row row) {

        /** A copy the caller owns; empty if the file has no such column. */
        char[] secret(String column) {
            Integer index = columns.get(column);
            return index == null ? new char[0] : row.cells().get(index).clone();
        }

        String text(String column) {
            Integer index = columns.get(column);
            return index == null ? "" : new String(row.cells().get(index));
        }
    }

    private CsvExports() {
    }

    static ParsedExport parse(List<CsvReader.Row> rows) throws InvalidImportException {
        Map<String, Integer> columns = new HashMap<>();
        if (!rows.isEmpty()) {
            List<char[]> header = rows.get(0).cells();
            for (int i = 0; i < header.size(); i++) {
                columns.putIfAbsent(new String(header.get(i)).strip().toLowerCase(Locale.ROOT), i);
            }
        }
        ParsedExport result = new ParsedExport(detect(columns.keySet()));
        try {
            for (CsvReader.Row row : rows.subList(1, rows.size())) {
                String where = "Line " + row.line();
                if (row.damaged() || row.cells().size() != rows.get(0).cells().size()) {
                    result.problem(where, "damaged row");
                } else {
                    add(result, where, new Cells(columns, row));
                }
            }
            return result;
        } catch (InvalidImportException | RuntimeException e) {
            result.close();
            throw e;
        }
    }

    private static ImportFormat detect(Set<String> columns) throws InvalidImportException {
        if (columns.containsAll(Set.of("type", "name", "login_username", "login_password"))) {
            return ImportFormat.BITWARDEN_CSV;
        }
        if (columns.containsAll(Set.of("url", "username", "password", "timepasswordchanged"))) {
            return ImportFormat.FIREFOX_CSV;
        }
        if (columns.containsAll(Set.of("type", "name", "username", "password", "totp"))) {
            return ImportFormat.PROTON_PASS_CSV;
        }
        if (columns.containsAll(Set.of("name", "url", "username", "password"))) {
            return ImportFormat.CHROME_CSV;
        }
        throw new InvalidImportException(
                "This is not an export from Bitwarden, Proton Pass, Chrome or Firefox.");
    }

    private static void add(ParsedExport result, String where, Cells cells)
            throws InvalidImportException {
        switch (result.format()) {
            case BITWARDEN_CSV -> {
                SecretBuffer notes = notes(cells, "notes", "login_uri", "login_totp");
                notes.appendLine("Other fields", cells.secret("fields"));
                result.add(where, cells.text("name"), cells.text("login_uri"),
                        cells.text("login_username"), cells.secret("login_password"), notes.take(),
                        cells.text("type").equals("note") ? Category.NOTE : Category.LOGIN, null);
            }
            case PROTON_PASS_CSV -> {
                String username = cells.text("username");
                SecretBuffer notes = notes(cells, "note", "url", "totp");
                if (!username.isBlank()) {
                    notes.appendLine("Email", cells.secret("email"));
                }
                Category category = switch (cells.text("type")) {
                    case "login", "alias" -> Category.LOGIN;
                    case "creditCard" -> Category.CARD;
                    default -> Category.NOTE;
                };
                result.add(where, cells.text("name"), cells.text("url"),
                        username.isBlank() ? cells.text("email") : username,
                        cells.secret("password"), notes.take(), category,
                        Dates.epoch(cells.text("modifytime")));
            }
            case FIREFOX_CSV -> {
                if (cells.text("url").strip().equalsIgnoreCase(FIREFOX_SYNC)) {
                    result.problem(where, "Firefox's own sync key, not a password");
                    return;
                }
                result.add(where, "", cells.text("url"), cells.text("username"),
                        cells.secret("password"), notes(cells, "note", "url", "totp").take(),
                        Category.LOGIN, Dates.epoch(cells.text("timepasswordchanged")));
            }
            default -> result.add(where, cells.text("name"), cells.text("url"),
                    cells.text("username"), cells.secret("password"),
                    notes(cells, "note", "url", "totp").take(), Category.LOGIN, (Instant) null);
        }
    }

    private static SecretBuffer notes(Cells cells, String note, String website, String code) {
        SecretBuffer notes = new SecretBuffer();
        notes.append(cells.secret(note));
        notes.appendLine("Website", cells.secret(website));
        notes.appendLine("One-time code secret", cells.secret(code));
        return notes;
    }
}
