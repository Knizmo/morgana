package com.morgana.service.importer;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small, strict JSON reader for export files.
 *
 * <p>It exists because the usual libraries return {@code String}s, which cannot be wiped. Values
 * become {@code Map<String, Object>}, {@code List<Object>}, {@code Boolean}, {@code null}, or
 * {@code char[]} for both strings and numbers. It only builds these types: nothing in the file can
 * choose a class to create.
 */
final class JsonReader {

    /** Real exports nest about 8 levels; the limit stops a crafted file from exhausting the stack. */
    static final int MAX_DEPTH = 64;

    private final char[] text;
    private int position;

    private JsonReader(char[] text) {
        this.text = text;
    }

    /** @throws InvalidImportException if the text is not one valid JSON object */
    static Map<String, Object> readObject(char[] text) throws InvalidImportException {
        JsonReader reader = new JsonReader(text);
        Map<String, Object> root = new LinkedHashMap<>();
        try {
            reader.skipSpaces();
            reader.object(root, 1);
            reader.skipSpaces();
            if (reader.position != text.length) {
                throw damaged();
            }
            return root;
        } catch (InvalidImportException e) {
            wipe(root);
            throw e;
        }
    }

    /** Zeroes every string and number in {@code value}, at any depth. */
    static void wipe(Object value) {
        if (value instanceof char[] chars) {
            Arrays.fill(chars, '\0');
        } else if (value instanceof Map<?, ?> map) {
            map.values().forEach(JsonReader::wipe);
        } else if (value instanceof List<?> list) {
            list.forEach(JsonReader::wipe);
        }
    }

    /** Containers are filled in place, so a failure further on can still wipe what was read. */
    private void object(Map<String, Object> target, int depth) throws InvalidImportException {
        expect('{');
        skipSpaces();
        if (peek() == '}') {
            position++;
            return;
        }
        while (true) {
            skipSpaces();
            String key = new String(string());
            if (target.containsKey(key)) {
                throw damaged();
            }
            skipSpaces();
            expect(':');
            Object value = startValue(depth);
            target.put(key, value);
            fill(value, depth);
            skipSpaces();
            if (next() == '}') {
                return;
            }
            position--;
            expect(',');
        }
    }

    private void array(List<Object> target, int depth) throws InvalidImportException {
        expect('[');
        skipSpaces();
        if (peek() == ']') {
            position++;
            return;
        }
        while (true) {
            Object value = startValue(depth);
            target.add(value);
            fill(value, depth);
            skipSpaces();
            if (next() == ']') {
                return;
            }
            position--;
            expect(',');
        }
    }

    /** Reads a simple value, or returns an empty container that {@link #fill} then reads. */
    private Object startValue(int depth) throws InvalidImportException {
        skipSpaces();
        char c = peek();
        if (c == '{' || c == '[') {
            if (depth >= MAX_DEPTH) {
                throw damaged();
            }
            return c == '{' ? new LinkedHashMap<String, Object>() : new ArrayList<>();
        }
        return switch (c) {
            case '"' -> string();
            case 't' -> word("true", Boolean.TRUE);
            case 'f' -> word("false", Boolean.FALSE);
            case 'n' -> word("null", null);
            default -> number();
        };
    }

    @SuppressWarnings("unchecked")
    private void fill(Object value, int depth) throws InvalidImportException {
        if (value instanceof Map<?, ?> map) {
            object((Map<String, Object>) map, depth + 1);
        } else if (value instanceof List<?> list) {
            array((List<Object>) list, depth + 1);
        }
    }

    private char[] string() throws InvalidImportException {
        expect('"');
        SecretBuffer result = new SecretBuffer();
        try {
            while (true) {
                char c = next();
                if (c == '"') {
                    return result.take();
                }
                if (c < ' ') {
                    throw damaged();
                }
                result.append(c == '\\' ? escaped() : c);
            }
        } finally {
            result.wipe();
        }
    }

    private char escaped() throws InvalidImportException {
        char c = next();
        return switch (c) {
            case '"', '\\', '/' -> c;
            case 'b' -> '\b';
            case 'f' -> '\f';
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            case 'u' -> {
                int code = 0;
                for (int i = 0; i < 4; i++) {
                    char hex = next();
                    int digit = hex < 128 ? Character.digit(hex, 16) : -1;
                    if (digit < 0) {
                        throw damaged();
                    }
                    code = code * 16 + digit;
                }
                yield (char) code;
            }
            default -> throw damaged();
        };
    }

    /** Numbers are kept as text: exports only use them for types and dates. */
    private char[] number() throws InvalidImportException {
        int start = position;
        while (position < text.length && "+-.eE0123456789".indexOf(text[position]) >= 0) {
            position++;
        }
        if (start == position) {
            throw damaged();
        }
        return Arrays.copyOfRange(text, start, position);
    }

    private Object word(String word, Object value) throws InvalidImportException {
        for (int i = 0; i < word.length(); i++) {
            expect(word.charAt(i));
        }
        return value;
    }

    private void skipSpaces() {
        while (position < text.length && " \t\r\n".indexOf(text[position]) >= 0) {
            position++;
        }
    }

    private char peek() throws InvalidImportException {
        if (position >= text.length) {
            throw damaged();
        }
        return text[position];
    }

    private char next() throws InvalidImportException {
        char c = peek();
        position++;
        return c;
    }

    private void expect(char expected) throws InvalidImportException {
        if (next() != expected) {
            throw damaged();
        }
    }

    private static InvalidImportException damaged() {
        return new InvalidImportException("The file is damaged or incomplete: it is not valid JSON.");
    }
}
