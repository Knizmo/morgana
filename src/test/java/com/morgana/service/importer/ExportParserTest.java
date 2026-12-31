package com.morgana.service.importer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.model.Category;
import com.morgana.service.importer.ParsedExport.Problem;
import com.morgana.service.session.VaultSessionManager.NewEntry;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Uses the made-up export files in {@code src/test/resources/import}. */
class ExportParserTest {

    private static final String CHROME = "name,url,username,password,note\n";

    @TempDir Path temp;

    @Test
    void readsBitwardenJson() throws Exception {
        ParsedExport export = sample("bitwarden.json");

        assertEquals(ImportFormat.BITWARDEN_JSON, export.format());
        assertEquals(3, export.entries().size());
        check(export, 0, "GitHub", "demo-dev", "caf\u00e9-\"quoted\"-\\9", Category.LOGIN,
                "recovery codes in the safe\nWebsite: https://github.com/login\n"
                        + "One-time code secret: FAKETOTPSECRET\nPIN: 4321");
        assertEquals(Instant.parse("2024-03-01T10:00:00Z"), export.entries().get(0).passwordChangedAt());
        check(export, 1, "Wi-Fi", "", "", Category.NOTE, "guest network");
        check(export, 2, "Test card", "Demo User", "", Category.CARD,
                "Brand: Visa\nNumber: 4111111111111111\nExp month: 4\nExp year: 2030\nCode: 123");
        assertEquals(List.of(new Problem("Item 4", "unknown or damaged item")), export.problems());
    }

    @Test
    void readsBitwardenCsv() throws Exception {
        ParsedExport export = sample("bitwarden.csv");

        assertEquals(ImportFormat.BITWARDEN_CSV, export.format());
        check(export, 0, "Forum", "demo", "pass,with\"quote", Category.LOGIN,
                "line one\nline two\nWebsite: https://forum.example\nOther fields: PIN: 99");
        check(export, 1, "Door code", "", "", Category.NOTE, "ring twice");
    }

    @Test
    void readsProtonPassJson() throws Exception {
        ParsedExport export = sample("protonpass.json");

        assertEquals(ImportFormat.PROTON_PASS_JSON, export.format());
        assertEquals(3, export.entries().size());
        check(export, 0, "Shop", "demo-shop", "fake-shop-pass", Category.LOGIN,
                "Email: demo@example.com\nWebsite: https://shop.example/\nCustomer: C-77");
        check(export, 1, "Newsletter", "alias.demo@example.com", "", Category.LOGIN, null);
        check(export, 2, "Cinema", "demo@example.com", "fake-cinema-pass", Category.LOGIN,
                "Website: https://cinema.example/");
        assertEquals(List.of(new Problem("Item 1", "its passkey (the rest was read)"),
                new Problem("Item 3", "in the Proton Pass trash")), export.problems());
    }

    @Test
    void readsProtonPassCsv() throws Exception {
        ParsedExport export = sample("protonpass.csv");

        assertEquals(ImportFormat.PROTON_PASS_CSV, export.format());
        check(export, 0, "Mail", "demo@example.com", "fake-mail-pass", Category.LOGIN,
                "Website: https://mail.example");
        assertEquals(Instant.ofEpochSecond(1_710_000_000), export.entries().get(0).passwordChangedAt());
        check(export, 1, "Reminder", "", "", Category.NOTE, "buy milk");
    }

    @Test
    void readsChromeAndSkipsBadRows() throws Exception {
        ParsedExport export = sample("chrome.csv");

        assertEquals(ImportFormat.CHROME_CSV, export.format());
        assertEquals(List.of("github.com", "bank.example", "video.example"),
                export.entries().stream().map(NewEntry::serviceName).toList());
        assertEquals(List.of(new Problem("Line 5", "damaged row"),
                new Problem("Line 6", "no name or website")), export.problems());
    }

    @Test
    void readsFirefox() throws Exception {
        ParsedExport export = sample("firefox.csv");

        assertEquals(ImportFormat.FIREFOX_CSV, export.format());
        check(export, 0, "news.example", "demo", "fake-news-pass", Category.LOGIN,
                "Website: https://news.example:8443");
        assertEquals(1, export.entries().size());
        assertEquals(List.of(new Problem("Line 3", "Firefox's own sync key, not a password")),
                export.problems());
        assertEquals(Instant.ofEpochSecond(1_650_000_000), export.entries().get(0).passwordChangedAt());
    }

    @Test
    void acceptsAByteOrderMarkAndWindowsLineEndings() throws Exception {
        ParsedExport export = parse("\uFEFF" + CHROME.replace("\n", "\r\n") + "A,,me,p\u00e4ss,\r\n");
        check(export, 0, "A", "me", "p\u00e4ss", Category.LOGIN, null);
    }

    @Test
    void neverTrustsAnImpossibleDate() throws Exception {
        String header = "url,username,password,timePasswordChanged\n";
        for (String date : List.of("99999999999999", "-5", "0", "soon", "9223372036854775807")) {
            assertNull(parse(header + "https://a.example,me,pw," + date + "\n")
                    .entries().get(0).passwordChangedAt(), date);
        }
    }

    @Test
    void removesInvisibleCharactersFromNames() throws Exception {
        ParsedExport export = parse(CHROME + "\"Ba\u202Enk\n\",,me,pw,\n");
        assertEquals("Ba nk", export.entries().get(0).serviceName());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "", "   \n", "hello", "a,b,c\n1,2,3\n",
        "name,url,username,password\nA,,me,\"never closed\n",
        "{", "{}", "{\"items\": [}", "{\"items\": []} extra", "{\"a\":1,\"a\":2}", "{\"items\": \"text\"}",
        "{\"encrypted\": true, \"items\": []}",
        "PK\u0003\u0004", "-----BEGIN PGP MESSAGE-----"})
    void refusesFilesItDoesNotUnderstand(String content) {
        assertThrows(InvalidImportException.class, () -> parse(content));
    }

    @Test
    void refusesDeepNestingInsteadOfCrashing() {
        assertThrows(InvalidImportException.class, () -> parse("{\"items\":" + "[".repeat(1_000_000)));
    }

    @Test
    void refusesTooManyEntriesTooManyBytesAndOtherEncodings() throws Exception {
        assertThrows(InvalidImportException.class,
                () -> parse(CHROME + "A,,me,pw,\n".repeat(ParsedExport.MAX_ENTRIES + 1)));

        Path file = temp.resolve("bytes.csv");
        Files.write(file, new byte[ExportParser.MAX_BYTES + 1]);
        assertThrows(InvalidImportException.class, () -> ExportParser.parse(file));
        Files.write(file, (CHROME + "A,,me,p\u00e4ss,\n").getBytes(StandardCharsets.ISO_8859_1));
        assertThrows(InvalidImportException.class, () -> ExportParser.parse(file));
    }

    @Test
    void wrongTypesInJsonAreReportedNotFatal() throws Exception {
        ParsedExport export = parse("{\"items\": [null, 5, [], {\"type\": 1, \"name\": {}, \"login\": 3},"
                + "{\"type\": 1, \"name\": \"Good\", \"login\": {\"username\": \"me\", \"password\": \"pw\"}}]}");
        assertEquals(1, export.entries().size());
        assertEquals(4, export.problems().size());
    }

    @Test
    void closingWipesEverySecret() throws Exception {
        ParsedExport export = sample("chrome.csv");
        NewEntry entry = export.entries().get(1);
        assertTrue(entry.password().length > 0 && entry.notes().length > 0);

        export.close();

        assertArrayEquals(new char[entry.password().length], entry.password());
        assertArrayEquals(new char[entry.notes().length], entry.notes());
        assertTrue(export.entries().isEmpty());
    }

    @Test
    void problemsNeverRepeatTheFile() throws Exception {
        ParsedExport export = parse(CHROME + ",,me,TopSecret,\nTopSecret,x\n" + "\"a\"TopSecret,,me,pw,\n");
        assertEquals(3, export.problems().size());
        assertFalse(export.problems().toString().contains("TopSecret"));
    }

    private static void check(ParsedExport export, int index, String service, String username,
            String password, Category category, String notes) {
        NewEntry entry = export.entries().get(index);
        assertEquals(service, entry.serviceName());
        assertEquals(username, entry.username());
        assertEquals(password, new String(entry.password()));
        assertEquals(category, entry.category());
        assertEquals(notes, entry.notes() == null ? null : new String(entry.notes()));
    }

    private static ParsedExport sample(String name) throws Exception {
        return ExportParser.parse(Path.of(ExportParserTest.class.getResource("/import/" + name).toURI()));
    }

    private ParsedExport parse(String content) throws Exception {
        Path file = temp.resolve("export.txt");
        Files.writeString(file, content);
        return ExportParser.parse(file);
    }
}
