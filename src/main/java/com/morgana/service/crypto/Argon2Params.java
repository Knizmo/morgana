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
}
