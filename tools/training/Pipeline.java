import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Morgana training-label pipeline (development-time only, never shipped).
 *
 * <p>Phase 1 splits a public wordlist into an attack dictionary and a held-out test set
 * (fixed seed) and writes the test set as MD5 hashes. Phase 2 attacks those hashes with
 * hashcat in four tiers of rising effort and labels each password by the cheapest tier
 * that cracked it (CRITICAL / WEAK / MODERATE / STRONG). Phase 3 adds generated strong
 * samples and writes {@code data/labeled.csv}. See README.md for the full method.
 *
 * <p>No real users' data is involved: the input is a public list of common
 * passwords, and the only hashes created are of those public passwords, locally.
 */
public final class Pipeline {

    /** Fixed seed: the split is identical on every run, so labels can be reproduced. */
    private static final long SEED = 20261218L;

    /** One fifth of the passwords are held back to be labelled; the rest feed the attack. */
    private static final double TEST_FRACTION = 0.20;

    private static final Path DATA = Path.of("tools", "training", "data");
    private static final Path WORDLIST = DATA.resolve("xato-net-10-million-passwords-1000000.txt");
    private static final Path ATTACK = DATA.resolve("attack.txt");
    private static final Path TEST_PLAIN = DATA.resolve("test-plain.txt");
    private static final Path TEST_HASH = DATA.resolve("test.hash");
    private static final Path PWDB = DATA.resolve("Pwdb_top-1000000.txt");
    private static final Path HASHCAT_DIR = Path.of("C:", "tools", "hashcat-7.1.2");
    private static final Path HASHCAT_EXE = HASHCAT_DIR.resolve("hashcat.exe");
    private static final Path POTFILE = DATA.resolve("morgana.potfile");
    // hashcat 7.1.2 ships best66.rule, the successor to the classic best64.rule.
    private static final Path BEST_RULE = HASHCAT_DIR.resolve("rules").resolve("best66.rule");
    private static final Path DIVE_RULE = HASHCAT_DIR.resolve("rules").resolve("dive.rule");

    /** The most common known passwords, joined in pairs by the combinator attack. */
    private static final int TOP_WORD_COUNT = 100_000;
    private static final Path TOP_WORDS = DATA.resolve("top-words.txt");

    /** Placeholder replaced by the hash file: hashcat wants it between options and wordlists. */
    private static final String HASHES = "<hashes>";

    /**
     * Safety limit per attack. Every attack should finish well inside it, so a label depends on
     * the number of guesses and not on how fast this computer is; a warning is printed if not.
     */
    private static final int ATTACK_LIMIT_SECONDS = 1200;

    /** Generated STRONG samples: shapes that breach lists never contain. */
    private static final int PASSPHRASE_SAMPLES = 5000;
    private static final int RANDOM_SAMPLES = 5000;
    private static final Path CSV = DATA.resolve("labeled.csv");
    private static final String RANDOM_CHARS =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+";

    public static void main(String[] args) throws IOException, NoSuchAlgorithmException, InterruptedException {
        List<String> all = readPasswords(WORDLIST);
        System.out.println("read " + all.size() + " passwords");

        // Deterministic shuffle, then cut: same seed -> same attack/test split every run.
        Collections.shuffle(all, new Random(SEED));
        int testSize = (int) Math.round(all.size() * TEST_FRACTION);
        List<String> test = new ArrayList<>(all.subList(0, testSize));
        List<String> attack = new ArrayList<>(all.subList(testSize, all.size()));

        Files.write(ATTACK, attack, StandardCharsets.ISO_8859_1);
        Files.write(TEST_PLAIN, test, StandardCharsets.ISO_8859_1);
        writeMd5(test, TEST_HASH);

        System.out.println("attack dictionary: " + attack.size() + " -> " + ATTACK);
        System.out.println("test set:          " + test.size() + " -> " + TEST_PLAIN);
        System.out.println("test hashes:       " + test.size() + " -> " + TEST_HASH);

        // Phase 2: attack the test hashes in tiers of rising effort.
        // Each tier adds to the shared potfile; the NEW cracks at a tier give its label.
        Files.deleteIfExists(POTFILE);
        Files.write(TOP_WORDS, readPasswords(PWDB).subList(0, TOP_WORD_COUNT),
                StandardCharsets.ISO_8859_1); // Pwdb is sorted, most common first
        String pwdb = PWDB.toAbsolutePath().toString();
        String xato = ATTACK.toAbsolutePath().toString();
        String top = TOP_WORDS.toAbsolutePath().toString();

        // Tier 1 - dictionary: the password is already in a known dump -> CRITICAL.
        attack("-a", "0", HASHES, pwdb, xato);
        Set<String> afterCritical = crackedHashes();

        // Tier 2 - cheap variations of a known password, about 10^10 guesses each -> WEAK:
        // best66 mangles, up to 4 digits before or after, and two common passwords joined.
        attack("-a", "0", "-r", BEST_RULE.toAbsolutePath().toString(), HASHES, pwdb, xato);
        for (String words : List.of(pwdb, xato)) {
            attack("-a", "6", "--increment", HASHES, words, "?d?d?d?d");
            attack("-a", "7", "--increment", HASHES, "?d?d?d?d", words);
        }
        attack("-a", "1", HASHES, top, top);
        Set<String> afterWeak = crackedHashes();

        // Tier 3 - minutes of raw effort on one GPU, up to about 10^13 guesses each -> MODERATE:
        // a large rule set, any 3 characters after a known password, and brute-force masks.
        attack("-a", "0", "-r", DIVE_RULE.toAbsolutePath().toString(), HASHES, pwdb, xato);
        attack("-a", "3", "--increment", HASHES, "?a?a?a?a?a?a");
        attack("-a", "3", "--increment", "--increment-min", "7", "-1", "?l?d", HASHES,
                "?1?1?1?1?1?1?1?1");
        attack("-a", "3", "--increment", "--increment-min", "7", HASHES, "?u?u?u?u?u?u?u?u");
        attack("-a", "3", "--increment", "--increment-min", "9", HASHES, "?d?d?d?d?d?d?d?d?d?d?d?d");
        attack("-a", "3", HASHES, "?l?l?l?l?l?l?l?l?l");
        for (String words : List.of(pwdb, xato)) {
            attack("-a", "6", "--increment", HASHES, words, "?a?a?a");
        }
        Set<String> afterModerate = crackedHashes();

        // Anything still uncracked survived every tier -> STRONG.
        Map<String, String> labels = labelByTier(test, afterCritical, afterWeak, afterModerate);
        printTierCounts(labels);

        // Phase 3: add generated STRONG samples (manager-style + passphrases) that breach
        // lists never contain, so the model learns what genuinely strong passwords look like.
        // A seeded Random (not SecureRandom) keeps the generated set reproducible: these are
        // throwaway training rows, not real secrets, so repeatability matters more than secrecy.
        Random rng = new Random(SEED);
        List<String> pool = wordPool(attack);
        List<String> generated = new ArrayList<>();
        for (int i = 0; i < PASSPHRASE_SAMPLES; i++) {
            generated.add(passphrase(pool, rng));
        }
        for (int i = 0; i < RANDOM_SAMPLES; i++) {
            generated.add(randomPassword(rng));
        }

        writeCsv(labels, generated, CSV);
        System.out.printf("%nwrote %d rows (%d labelled + %d generated STRONG) -> %s%n",
                labels.size() + generated.size(), labels.size(), generated.size(), CSV);
    }

    /** Reads the wordlist, dropping blank lines; keeps duplicates and the given order. */
    private static List<String> readPasswords(Path file) throws IOException {
        List<String> passwords = new ArrayList<>();
        for (String line : Files.readAllLines(file, StandardCharsets.ISO_8859_1)) {
            if (!line.isEmpty()) {
                passwords.add(line);
            }
        }
        return passwords;
    }

    /** Writes one lowercase hex MD5 per password, the format {@code hashcat -m 0} reads. */
    private static void writeMd5(List<String> passwords, Path out)
            throws IOException, NoSuchAlgorithmException {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        List<String> hashes = new ArrayList<>(passwords.size());
        for (String password : passwords) {
            byte[] digest = md5.digest(password.getBytes(StandardCharsets.ISO_8859_1));
            hashes.add(toHex(digest));
        }
        Files.write(out, hashes, StandardCharsets.ISO_8859_1);
    }

    private static String toHex(byte[] bytes) {
        StringBuilder hex = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            hex.append(Character.forDigit((b >> 4) & 0xF, 16));
            hex.append(Character.forDigit(b & 0xF, 16));
        }
        return hex.toString();
    }

    /** Runs one attack on the test hashes; new cracks are added to the shared potfile. */
    private static void attack(String... attackArgs) throws IOException, InterruptedException {
        List<String> args = new ArrayList<>(List.of("-m", "0", "--quiet",
                "--runtime", String.valueOf(ATTACK_LIMIT_SECONDS),
                "--potfile-path", POTFILE.toAbsolutePath().toString(),
                "--outfile", DATA.resolve("cracked.tmp").toAbsolutePath().toString()));
        for (String arg : attackArgs) {
            args.add(arg.equals(HASHES) ? TEST_HASH.toAbsolutePath().toString() : arg);
        }
        int before = crackedHashes().size();
        long start = System.nanoTime();
        int exit = runHashcat(args);
        System.out.printf("  +%d cracked in %d s%s%n", crackedHashes().size() - before,
                (System.nanoTime() - start) / 1_000_000_000L,
                exit == 4 ? "  WARNING: stopped at the time limit, labels depend on this GPU" : "");
    }

    /**
     * Runs hashcat as a child process.
     *
     * <p>The command is an argument <b>list</b>, never a single shell string, so a
     * filename or password can never be interpreted as a shell command (OWASP A05
     * Injection). hashcat is launched from its own folder so it finds its GPU kernels.
     *
     * @return hashcat's exit code: 0 = all cracked, 1 = exhausted (some left),
     *         4 = stopped at the --runtime budget. Anything else is a real error.
     */
    private static int runHashcat(List<String> hashcatArgs)
            throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add(HASHCAT_EXE.toAbsolutePath().toString());
        command.addAll(hashcatArgs);

        System.out.println("\n> hashcat " + String.join(" ", hashcatArgs));
        Process process = new ProcessBuilder(command)
                .directory(HASHCAT_DIR.toFile())
                .redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.INHERIT)
                .start();
        int exit = process.waitFor();

        if (exit != 0 && exit != 1 && exit != 4) {
            throw new IOException("hashcat exited with code " + exit);
        }
        return exit;
    }

    /** The set of hashes cracked so far, read from the shared potfile ({@code hash:plain} lines). */
    private static Set<String> crackedHashes() throws IOException {
        Set<String> cracked = new HashSet<>();
        if (Files.exists(POTFILE)) {
            for (String line : Files.readAllLines(POTFILE, StandardCharsets.ISO_8859_1)) {
                int colon = line.indexOf(':');
                if (colon > 0) {
                    cracked.add(line.substring(0, colon));
                }
            }
        }
        return cracked;
    }

    /**
     * Labels each test password by the first tier that cracked it. The tiers nest
     * (tier 2 re-runs tier 1's dictionary), so a hash in the "after critical" set is
     * CRITICAL even though it is also in the later sets: we test from cheapest up.
     */
    private static Map<String, String> labelByTier(List<String> testPlain,
            Set<String> afterCritical, Set<String> afterWeak, Set<String> afterModerate)
            throws NoSuchAlgorithmException {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        Map<String, String> labels = new LinkedHashMap<>();
        for (String password : testPlain) {
            String hash = toHex(md5.digest(password.getBytes(StandardCharsets.ISO_8859_1)));
            String tier;
            if (afterCritical.contains(hash)) {
                tier = "CRITICAL";
            } else if (afterWeak.contains(hash)) {
                tier = "WEAK";
            } else if (afterModerate.contains(hash)) {
                tier = "MODERATE";
            } else {
                tier = "STRONG";
            }
            labels.put(password, tier);
        }
        return labels;
    }

    private static void printTierCounts(Map<String, String> labels) {
        System.out.println("\n--- tier counts ---");
        for (String tier : List.of("CRITICAL", "WEAK", "MODERATE", "STRONG")) {
            long n = labels.values().stream().filter(tier::equals).count();
            System.out.printf("%-9s %7d (%.1f%%)%n", tier, n, 100.0 * n / labels.size());
        }
    }

    /** A pool of plain lowercase words (4-8 letters) taken from the dictionary, for passphrases. */
    private static List<String> wordPool(List<String> dictionary) {
        List<String> pool = new ArrayList<>();
        for (String word : dictionary) {
            if (word.length() >= 4 && word.length() <= 8
                    && word.chars().allMatch(Character::isLowerCase)) {
                pool.add(word);
                if (pool.size() >= 5000) {
                    break;
                }
            }
        }
        return pool;
    }

    /** A four-word passphrase: {@code Word-word-word-word} plus a 2-digit number. */
    private static String passphrase(List<String> pool, Random rng) {
        StringBuilder phrase = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            String word = pool.get(rng.nextInt(pool.size()));
            if (i == 0) {
                word = Character.toUpperCase(word.charAt(0)) + word.substring(1);
            } else {
                phrase.append('-');
            }
            phrase.append(word);
        }
        return phrase.append(rng.nextInt(100)).toString();
    }

    /** A 16-character password over a mixed charset, the kind a password manager produces. */
    private static String randomPassword(Random rng) {
        StringBuilder password = new StringBuilder(16);
        for (int i = 0; i < 16; i++) {
            password.append(RANDOM_CHARS.charAt(rng.nextInt(RANDOM_CHARS.length())));
        }
        return password.toString();
    }

    /** Writes the {@code password,tier} CSV: every labelled row, then the generated STRONG rows. */
    private static void writeCsv(Map<String, String> labels, List<String> generatedStrong, Path out)
            throws IOException {
        List<String> rows = new ArrayList<>(labels.size() + generatedStrong.size() + 1);
        rows.add("password,tier");
        labels.forEach((password, tier) -> rows.add(csvField(password) + "," + tier));
        for (String password : generatedStrong) {
            rows.add(csvField(password) + ",STRONG");
        }
        Files.write(out, rows, StandardCharsets.ISO_8859_1);
    }

    /** Quotes a CSV field if it contains a comma or quote, so passwords never break the columns. */
    private static String csvField(String field) {
        if (field.indexOf(',') >= 0 || field.indexOf('"') >= 0) {
            return '"' + field.replace("\"", "\"\"") + '"';
        }
        return field;
    }
}
