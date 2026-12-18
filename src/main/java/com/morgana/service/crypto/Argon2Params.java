package com.morgana.service.crypto;

import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * Argon2id parameters for KEK derivation.
 *
 * <p>Defaults follow the RFC 9106 §4 second recommended option and docs/CRYPTO_DESIGN.md §1
 * ({@code m = 65536 KiB}, {@code t = 3}, {@code p = 1}, 32-byte output). The values are stored per
 * user (see {@code users.argon2_params}) so they can be raised later without breaking existing
 * vaults — unlock always uses the stored parameters, never the defaults.
 *
 * @param memoryKiB Argon2 memory cost {@code m} in KiB
 * @param iterations Argon2 time cost {@code t}
 * @param parallelism Argon2 parallelism {@code p}
 * @param hashLength derived KEK length in bytes (must be 32)
 */
public record Argon2Params(int memoryKiB, int iterations, int parallelism, int hashLength) {

    /** Argon2 version 19 ({@code 0x13}), the current RFC 9106 version. */
    public static final int ARGON2_VERSION = Argon2Parameters.ARGON2_VERSION_13;

    /** Morgana defaults: 64 MiB, 3 iterations, 1 lane, 256-bit KEK. */
    public static final Argon2Params DEFAULT = new Argon2Params(65536, 3, 1, 32);

    /** Sane lower bound for stored parameters accepted at unlock (8 MiB). */
    public static final int MIN_MEMORY_KIB = 8 * 1024;

    /** Sane upper bound for stored parameters accepted at unlock (1 GiB). */
    public static final int MAX_MEMORY_KIB = 1024 * 1024;

    public static final int MIN_ITERATIONS = 1;
    public static final int MAX_ITERATIONS = 16;
    public static final int MIN_PARALLELISM = 1;
    public static final int MAX_PARALLELISM = 16;
    public static final int KEK_LENGTH = 32;

    public Argon2Params {
        if (memoryKiB < MIN_MEMORY_KIB || memoryKiB > MAX_MEMORY_KIB) {
            throw new IllegalArgumentException("memoryKiB must be in ["
                    + MIN_MEMORY_KIB + ", " + MAX_MEMORY_KIB + "], was " + memoryKiB);
        }
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException("iterations must be in ["
                    + MIN_ITERATIONS + ", " + MAX_ITERATIONS + "], was " + iterations);
        }
        if (parallelism < MIN_PARALLELISM || parallelism > MAX_PARALLELISM) {
            throw new IllegalArgumentException("parallelism must be in ["
                    + MIN_PARALLELISM + ", " + MAX_PARALLELISM + "], was " + parallelism);
        }
        if (hashLength != KEK_LENGTH) {
            throw new IllegalArgumentException(
                    "hashLength must be " + KEK_LENGTH + " bytes (256-bit KEK), was " + hashLength);
        }
    }

    /** Serializes to the storage format used by {@code users.argon2_params} (version included). */
    public String toStorageString() {
        return "v=" + ARGON2_VERSION + ",m=" + memoryKiB + ",t=" + iterations
                + ",p=" + parallelism + ",h=" + hashLength;
    }

    /**
     * Parses the stored {@code users.argon2_params} value, e.g. {@code v=19,m=65536,t=3,p=1,h=32}.
     *
     * <p>Stored parameters live in an unauthenticated plaintext column, so this is a trust boundary:
     * every value goes through the same constructor bounds, and unknown versions or malformed text
     * are rejected instead of being attempted. {@code h} may be omitted (defaults to 32).
     *
     * @throws IllegalArgumentException if the text is malformed or a value is out of bounds
     */
    public static Argon2Params fromStorageString(String stored) {
        if (stored == null || stored.isBlank()) {
            throw new IllegalArgumentException("Stored Argon2 parameters must not be blank");
        }
        Integer version = null;
        Integer memory = null;
        Integer time = null;
        Integer lanes = null;
        Integer hashLength = null;
        for (String pair : stored.split(",")) {
            String[] keyValue = pair.trim().split("=", 2);
            if (keyValue.length != 2) {
                throw new IllegalArgumentException("Malformed Argon2 parameter: '" + pair + "'");
            }
            String key = keyValue[0].trim();
            int value;
            try {
                value = Integer.parseInt(keyValue[1].trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(
                        "Non-numeric Argon2 parameter: '" + pair + "'", e);
            }
            switch (key) {
                case "v" -> version = value;
                case "m" -> memory = value;
                case "t" -> time = value;
                case "p" -> lanes = value;
                case "h" -> hashLength = value;
                default -> throw new IllegalArgumentException(
                        "Unknown Argon2 parameter key: '" + key + "'");
            }
        }
        if (version == null || version != ARGON2_VERSION) {
            throw new IllegalArgumentException(
                    "Unsupported Argon2 version: " + version + " (expected " + ARGON2_VERSION + ")");
        }
        requirePresent(memory, "m");
        requirePresent(time, "t");
        requirePresent(lanes, "p");
        return new Argon2Params(memory, time, lanes, hashLength == null ? KEK_LENGTH : hashLength);
    }

    private static void requirePresent(Integer value, String key) {
        if (value == null) {
            throw new IllegalArgumentException("Missing Argon2 parameter '" + key + "'");
        }
    }
}
