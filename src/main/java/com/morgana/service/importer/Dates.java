package com.morgana.service.importer;

import java.time.DateTimeException;
import java.time.Instant;

/** Reads the dates in export files; anything unreadable is {@code null}, never an error. */
final class Dates {

    private static final long LAST_YEAR_9999_SECOND = 253_402_300_799L;

    private Dates() {
    }

    /** Seconds or milliseconds since 1970: a value too large for seconds is in milliseconds. */
    static Instant epoch(String text) {
        try {
            long value = Long.parseLong(text.strip());
            // 10^11 seconds is the year 5138, 10^11 milliseconds is 1973.
            long seconds = value >= 100_000_000_000L ? value / 1000 : value;
            return seconds > LAST_YEAR_9999_SECOND ? null : Instant.ofEpochSecond(seconds);
        } catch (NumberFormatException | DateTimeException e) {
            return null;
        }
    }

    static Instant iso(String text) {
        try {
            return Instant.parse(text);
        } catch (DateTimeException e) {
            return null;
        }
    }
}
