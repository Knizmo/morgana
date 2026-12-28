package com.morgana.service.importer;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Reads comma-separated text (RFC 4180) into {@code char[]} cells that can be wiped. */
final class CsvReader {

    /**
     * @param line where the row starts in the file, counted from 1
     * @param damaged there is text after a closing quote, so the cells cannot be trusted
     */
    record Row(int line, List<char[]> cells, boolean damaged) {

        void wipe() {
            cells.forEach(cell -> Arrays.fill(cell, '\0'));
        }
    }

    private CsvReader() {
    }

    /** @throws InvalidImportException if a quoted cell never ends; every cell is wiped first */
    static List<Row> read(char[] text) throws InvalidImportException {
        List<Row> rows = new ArrayList<>();
        List<char[]> cells = new ArrayList<>();
        SecretBuffer cell = new SecretBuffer();
        boolean quoted = false;      // inside "..."
        boolean closed = false;      // just after the closing quote
        boolean damaged = false;
        int line = 1;
        int rowLine = 1;

        for (int i = 0; i <= text.length; i++) {
            boolean end = i == text.length;
            char c = end ? '\n' : text[i];
            if (quoted && !end) {
                if (c != '"') {
                    cell.append(c);
                    line += c == '\n' ? 1 : 0;
                } else if (i + 1 < text.length && text[i + 1] == '"') {
                    cell.append('"');
                    i++;
                } else {
                    quoted = false;
                    closed = true;
                }
            } else if (quoted) {
                cell.wipe();
                cells.forEach(value -> Arrays.fill(value, '\0'));
                rows.forEach(Row::wipe);
                throw new InvalidImportException("The file is damaged or incomplete: a quote is never closed.");
            } else if (c == '\r' && (i + 1 == text.length || text[i + 1] == '\n')) {
                continue; // the \n that follows ends the row
            } else if (c == ',' || c == '\n') {
                boolean blankLine = c == '\n' && cells.isEmpty() && cell.length() == 0 && !closed;
                cells.add(cell.take());
                closed = false;
                if (c == '\n') {
                    if (!blankLine) {
                        rows.add(new Row(rowLine, List.copyOf(cells), damaged));
                    }
                    cells.clear();
                    damaged = false;
                    line++;
                    rowLine = line;
                }
            } else if (c == '"' && cell.length() == 0 && !closed) {
                quoted = true;
            } else {
                damaged |= closed;
                cell.append(c);
            }
        }
        return rows;
    }
}
