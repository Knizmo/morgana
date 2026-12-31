package com.morgana.service.importer;

import com.morgana.model.Category;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Turns the JSON exports of Bitwarden and Proton Pass into entries.
 *
 * <p>Card and identity details go into the (encrypted) notes, not the password: the AI auditor
 * scores every password, and a card number is not one.
 */
final class JsonExports {

    private JsonExports() {
    }

    static ParsedExport parse(Map<String, Object> root) throws InvalidImportException {
        if (Boolean.TRUE.equals(root.get("encrypted"))) {
            throw new InvalidImportException(
                    "This export is encrypted. Export again and choose the unencrypted JSON format.");
        }
        ParsedExport result;
        if (root.get("items") instanceof List<?>) {
            result = new ParsedExport(ImportFormat.BITWARDEN_JSON);
        } else if (root.get("vaults") instanceof Map<?, ?>) {
            result = new ParsedExport(ImportFormat.PROTON_PASS_JSON);
        } else {
            throw new InvalidImportException("This is not an export from Bitwarden or Proton Pass.");
        }
        try {
            int number = 0;
            if (result.format() == ImportFormat.BITWARDEN_JSON) {
                for (Object item : list(root, "items")) {
                    addBitwarden(result, "Item " + ++number, item);
                }
            } else {
                for (Object vault : map(root, "vaults").values()) {
                    for (Object item : list(vault, "items")) {
                        addProton(result, "Item " + ++number, item);
                    }
                }
            }
            return result;
        } catch (InvalidImportException | RuntimeException e) {
            result.close();
            throw e;
        }
    }

    private static void addBitwarden(ParsedExport result, String where, Object item)
            throws InvalidImportException {
        Map<?, ?> login = map(item, "login");
        SecretBuffer notes = new SecretBuffer();
        notes.append(chars(item, "notes"));
        String website = "";
        String username = "";
        char[] password = new char[0];
        Category category = Category.NOTE;

        switch (text(item, "type")) {
            case "1" -> {
                category = Category.LOGIN;
                username = text(login, "username");
                password = chars(login, "password").clone();
                for (Object uri : list(login, "uris")) {
                    website = website.isEmpty() ? text(uri, "uri") : website;
                    notes.appendLine("Website", chars(uri, "uri"));
                }
                notes.appendLine("One-time code secret", chars(login, "totp"));
                if (!list(login, "fido2Credentials").isEmpty()) {
                    result.problem(where, "its passkey (the rest was read)");
                }
            }
            case "2" -> { }
            case "3" -> {
                category = Category.CARD;
                username = text(map(item, "card"), "cardholderName");
                appendAll(notes, map(item, "card"), Set.of("cardholderName"));
            }
            case "4" -> appendAll(notes, map(item, "identity"), Set.of());
            case "5" -> appendAll(notes, map(item, "sshKey"), Set.of());
            default -> {
                notes.wipe();
                result.problem(where, "unknown or damaged item");
                return;
            }
        }
        for (Object field : list(item, "fields")) {
            notes.appendLine(fieldName(text(field, "name")), chars(field, "value"));
        }
        result.add(where, text(item, "name"), website, username, password, notes.take(), category,
                bitwardenPasswordDate(item));
    }

    /** When the newest old password was replaced, or the creation date if there is none. */
    private static Instant bitwardenPasswordDate(Object item) {
        Instant newest = null;
        for (Object old : list(item, "passwordHistory")) {
            Instant replaced = Dates.iso(text(old, "lastUsedDate"));
            if (replaced != null && (newest == null || replaced.isAfter(newest))) {
                newest = replaced;
            }
        }
        return newest != null ? newest : Dates.iso(text(item, "creationDate"));
    }

    private static void addProton(ParsedExport result, String where, Object item)
            throws InvalidImportException {
        Map<?, ?> data = map(item, "data");
        Map<?, ?> content = map(data, "content");
        if (text(item, "state").equals("2")) {
            result.problem(where, "in the Proton Pass trash");
            return;
        }
        SecretBuffer notes = new SecretBuffer();
        notes.append(chars(map(data, "metadata"), "note"));
        String website = "";
        String username = "";
        char[] password = new char[0];
        Category category = Category.NOTE;

        switch (text(data, "type")) {
            case "login" -> {
                category = Category.LOGIN;
                username = text(content, "itemUsername");
                if (username.isBlank()) {
                    username = text(content, "itemEmail");
                } else {
                    notes.appendLine("Email", chars(content, "itemEmail"));
                }
                if (username.isBlank()) {
                    username = text(content, "username"); // exports made before mid-2024
                }
                password = chars(content, "password").clone();
                // Newer exports list {url, mode} objects in autofillUrls and may leave out urls.
                List<?> urls = list(content, "autofillUrls");
                for (Object url : urls.isEmpty() ? list(content, "urls") : urls) {
                    char[] address = url instanceof char[] plain ? plain : chars(url, "url");
                    website = website.isEmpty() ? new String(address) : website;
                    notes.appendLine("Website", address);
                }
                notes.appendLine("One-time code secret", chars(content, "totpUri"));
                if (!list(content, "passkeys").isEmpty()) {
                    result.problem(where, "its passkey (the rest was read)");
                }
            }
            case "alias" -> {
                category = Category.LOGIN;
                username = text(item, "aliasEmail");
            }
            case "creditCard" -> {
                category = Category.CARD;
                username = text(content, "cardholderName");
                appendAll(notes, content, Set.of("cardholderName"));
            }
            case "" -> {
                notes.wipe();
                result.problem(where, "unknown or damaged item");
                return;
            }
            default -> appendAll(notes, content, Set.of()); // note, identity and newer types
        }
        for (Object field : list(data, "extraFields")) {
            Map<?, ?> value = map(field, "data");
            String name = fieldName(text(field, "fieldName"));
            notes.appendLine(name, chars(value, "content"));
            notes.appendLine(name, chars(value, "totpUri"));
        }
        result.add(where, text(map(data, "metadata"), "name"), website, username, password,
                notes.take(), category, Dates.epoch(text(item, "modifyTime")));
    }

    private static String fieldName(String name) {
        return name.isBlank() ? "Field" : name;
    }

    /** Adds every text value of an object, at any depth: {@code expMonth} becomes "Exp month". */
    private static void appendAll(SecretBuffer notes, Map<?, ?> object, Set<String> except) {
        object.forEach((key, value) -> {
            if (!except.contains(key)) {
                appendValue(notes, words((String) key), value);
            }
        });
    }

    private static void appendValue(SecretBuffer notes, String label, Object value) {
        if (value instanceof char[] chars) {
            notes.appendLine(label, chars);
        } else if (value instanceof Map<?, ?> map) {
            appendAll(notes, map, Set.of());
        } else if (value instanceof List<?> list) {
            list.forEach(element -> appendValue(notes, label, element));
        }
    }

    private static String words(String key) {
        String spaced = key.replaceAll("([a-z])([A-Z])", "$1 $2").toLowerCase(Locale.ROOT);
        return spaced.isEmpty() ? "Field" : Character.toUpperCase(spaced.charAt(0)) + spaced.substring(1);
    }

    // Reading a value of the wrong type gives an empty one, so a damaged item never crashes.

    private static Map<?, ?> map(Object object, String key) {
        return object instanceof Map<?, ?> map && map.get(key) instanceof Map<?, ?> value
                ? value : Map.of();
    }

    private static List<?> list(Object object, String key) {
        return object instanceof Map<?, ?> map && map.get(key) instanceof List<?> value
                ? value : List.of();
    }

    /** The array inside the parsed tree, not a copy. */
    private static char[] chars(Object object, String key) {
        return object instanceof Map<?, ?> map && map.get(key) instanceof char[] value
                ? value : new char[0];
    }

    private static String text(Object object, String key) {
        return new String(chars(object, key));
    }
}
