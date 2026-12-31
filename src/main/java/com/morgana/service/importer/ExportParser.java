package com.morgana.service.importer;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Reads an unencrypted export file from another password manager (#38).
 *
 * <p>The file is untrusted: its size, nesting and entry count are limited, a bad row is reported
 * and skipped, and a file that cannot be understood is refused as a whole. Nothing here writes to
 * the vault. Every buffer is wiped before returning; names and usernames are {@code String}s, as
 * everywhere in the app, and cannot be.
 */
public final class ExportParser {

    public static final int MAX_BYTES = 20 * 1024 * 1024;

    private ExportParser() {
    }

    /** @return the entries found; the caller must close it to wipe them */
    public static ParsedExport parse(Path file) throws IOException, InvalidImportException {
        byte[] bytes;
        try (InputStream in = Files.newInputStream(file)) {
            bytes = in.readNBytes(MAX_BYTES + 1);
        }
        char[] text = null;
        try {
            if (bytes.length > MAX_BYTES) {
                throw new InvalidImportException("The file is too large (more than 20 MB).");
            }
            text = decode(bytes);
            return parse(text);
        } finally {
            Arrays.fill(bytes, (byte) 0);
            ParsedExport.wipe(text);
        }
    }

    private static ParsedExport parse(char[] text) throws InvalidImportException {
        int start = 0;
        while (start < text.length && Character.isWhitespace(text[start])) {
            start++;
        }
        if (start == text.length) {
            throw new InvalidImportException("The file is empty.");
        }
        if (text[start] == '{') {
            Map<String, Object> root = JsonReader.readObject(text);
            try {
                return JsonExports.parse(root);
            } finally {
                JsonReader.wipe(root);
            }
        }
        List<CsvReader.Row> rows = CsvReader.read(text);
        try {
            return CsvExports.parse(rows);
        } finally {
            rows.forEach(CsvReader.Row::wipe);
        }
    }

    private static char[] decode(byte[] bytes) throws InvalidImportException {
        if (startsWith(bytes, "PK")) {
            throw new InvalidImportException(
                    "This is a ZIP file. Extract it first, then choose the .json or .csv file inside.");
        }
        if (startsWith(bytes, "-----BEGIN PGP")) {
            throw new InvalidImportException(
                    "This export is encrypted. Export again without a password.");
        }
        boolean mark = bytes.length >= 3
                && bytes[0] == (byte) 0xEF && bytes[1] == (byte) 0xBB && bytes[2] == (byte) 0xBF;
        ByteBuffer input = mark ? ByteBuffer.wrap(bytes, 3, bytes.length - 3) : ByteBuffer.wrap(bytes);
        CharBuffer output = CharBuffer.allocate(input.remaining()); // UTF-8 never gives more chars
        try {
            var decoder = StandardCharsets.UTF_8.newDecoder(); // reports bad bytes, never guesses
            var status = decoder.decode(input, output, true);
            if (status.isError()) {
                status.throwException();
            }
            decoder.flush(output);
            return Arrays.copyOf(output.array(), output.position());
        } catch (CharacterCodingException e) {
            throw new InvalidImportException("The file is not a text file in UTF-8.");
        } finally {
            Arrays.fill(output.array(), '\0');
        }
    }

    private static boolean startsWith(byte[] bytes, String prefix) {
        byte[] expected = prefix.getBytes(StandardCharsets.US_ASCII);
        return bytes.length >= expected.length
                && Arrays.equals(bytes, 0, expected.length, expected, 0, expected.length);
    }
}
