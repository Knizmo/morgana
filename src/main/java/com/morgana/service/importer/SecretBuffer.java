package com.morgana.service.importer;

import java.util.Arrays;

/** A {@code StringBuilder} for secrets: it wipes every array it outgrows. */
final class SecretBuffer {

    private char[] data = new char[64];
    private int length;

    void append(char c) {
        ensureRoomFor(1);
        data[length++] = c;
    }

    void append(CharSequence text) {
        for (int i = 0; i < text.length(); i++) {
            append(text.charAt(i));
        }
    }

    void append(char[] text) {
        ensureRoomFor(text.length);
        System.arraycopy(text, 0, data, length, text.length);
        length += text.length;
    }

    /** Adds {@code label: value} on its own line, or nothing if the value is empty. */
    void appendLine(String label, char[] value) {
        if (value == null || value.length == 0) {
            return;
        }
        if (length > 0) {
            append('\n');
        }
        append(label);
        append(": ");
        append(value);
    }

    int length() {
        return length;
    }

    /** Returns the content and empties this buffer. */
    char[] take() {
        char[] result = Arrays.copyOf(data, length);
        wipe();
        return result;
    }

    void wipe() {
        Arrays.fill(data, '\0');
        length = 0;
    }

    private void ensureRoomFor(int extra) {
        if (data.length - length < extra) {
            char[] bigger = Arrays.copyOf(data, Math.max(data.length * 2, length + extra));
            Arrays.fill(data, '\0');
            data = bigger;
        }
    }
}
