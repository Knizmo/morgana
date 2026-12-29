package com.morgana.service.session;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Secure-random password and passphrase generator (issue #17).
 *
 * <p>All randomness comes from {@link SecureRandom}. Choices are made with rejection sampling, not
 * plain modulo, so no index or character is favoured when the range is not a power of two. Secrets
 * are returned as {@code char[]}; the caller owns and wipes them.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class PasswordGenerator {

    public static final int MIN_LENGTH = 8;
    public static final int MAX_LENGTH = 128;
    public static final int DEFAULT_LENGTH = 20;
    public static final int MIN_PASSPHRASE_WORDS = 6;
    public static final int DEFAULT_PASSPHRASE_WORDS = 8;
    public static final char DEFAULT_PASSPHRASE_SEPARATOR = '-';

    public static final String LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
    public static final String UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    public static final String DIGITS = "0123456789";
    public static final String SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?";

    /** A built-in word list for passphrase mode; 282 common lowercase words (~8.1 bits each). */
    private static final String[] WORDS = """
            acorn amber anchor apple apron arrow autumn bacon badge bagel baker bamboo
            banana banner barley basket beach beacon beard beaver berry birch biscuit blanket
            blossom blueberry boat boulder branch bread breeze brick bridge broom bucket buffalo
            bunny butter cabin cactus camera candle canyon carpet carrot castle cedar celery
            cherry chestnut chicken cider circle cliff cloud clover coconut coffee comet compass
            copper coral cotton crane creek cricket crow crystal daisy dancer dandelion delta
            desert diamond dolphin donkey dragon driftwood eagle earth echo ember falcon feather
            fern field fig finch firefly fisher flame flint flower flute forest fossil
            fountain fox frog frost garden garlic gecko gem ginger glacier glade goat
            goldfinch goose grape grass gravel harbor hare hawk hazel heather hedgehog hill
            honey horizon horse hummingbird island ivy jade jaguar jasmine jelly jewel journey
            juniper kayak kettle kite koala lake lantern lark lava leaf lemon lightning
            lily lime lion lizard lobster lotus lunar maple marble meadow melon midnight
            mint mirror mist moon moss mountain mushroom nectar needle nest night north
            oak oasis ocean olive onion orchard otter owl paddle panda paper parrot
            peach pear pebble pelican penguin pepper petal piano pine planet plum pond
            poppy potato prairie prism pumpkin quartz quill rabbit radish raven reef ribbon
            river robin rocket rose ruby saddle sage sail salmon sandcastle sandal sapphire
            satin scarf shadow shell shore silver sky sleepy snail snowflake sofa solar
            sparrow spice spring spruce squirrel star stone storm strawberry stream summit sunset
            swan sweetpea table tangerine teapot thistle thunder tiger timber toast tomato topaz
            torch trail treasure tree tulip turtle twilight valley vanilla velvet violet volcano
            walnut walrus water wave wheat whale willow wind window winter wolf woodpecker
            yarn yarrow yellow zebra zenith zephyr
            """.trim().split("\\s+");

    /** Character-class and length options for password mode. */
    public record Options(int length, boolean lowercase, boolean uppercase, boolean digits,
            boolean symbols) {

        public Options {
            if (length < 1) {
                throw new IllegalArgumentException("length must be positive");
            }
            int classes = selectedCount(lowercase, uppercase, digits, symbols);
            if (classes == 0) {
                throw new IllegalArgumentException("select at least one character class");
            }
            if (length < classes) {
                throw new IllegalArgumentException(
                        "length must be at least the number of selected classes (" + classes + ")");
            }
        }

        /** Default options: 20 characters from all four classes. */
        public static Options defaults() {
            return new Options(DEFAULT_LENGTH, true, true, true, true);
        }

        private static int selectedCount(boolean lowercase, boolean uppercase, boolean digits,
                boolean symbols) {
            int count = 0;
            if (lowercase) {
                count++;
            }
            if (uppercase) {
                count++;
            }
            if (digits) {
                count++;
            }
            if (symbols) {
                count++;
            }
            return count;
        }
    }

    private final SecureRandom random;

    /** Production generator backed by a fresh {@link SecureRandom}. */
    public PasswordGenerator() {
        this(new SecureRandom());
    }

    /** Package-visible for deterministic tests. */
    PasswordGenerator(SecureRandom random) {
        this.random = Objects.requireNonNull(random, "random");
    }

    /** Generates a password with the default options (20 chars, all classes). */
    public char[] generate() {
        return generate(Options.defaults());
    }

    /**
     * Generates a password with the given length and character-class options. At least one character
     * from every selected class is guaranteed.
     */
    public char[] generate(int length, boolean lowercase, boolean uppercase, boolean digits,
            boolean symbols) {
        return generate(new Options(length, lowercase, uppercase, digits, symbols));
    }

    /**
     * Generates a password with the given options. At least one character from every selected class
     * is guaranteed; the result is shuffled so the guaranteed characters are not at fixed positions.
     */
    public char[] generate(Options options) {
        Objects.requireNonNull(options, "options");
        List<String> pools = new ArrayList<>(4);
        StringBuilder combined = new StringBuilder();
        if (options.lowercase()) {
            pools.add(LOWERCASE);
            combined.append(LOWERCASE);
        }
        if (options.uppercase()) {
            pools.add(UPPERCASE);
            combined.append(UPPERCASE);
        }
        if (options.digits()) {
            pools.add(DIGITS);
            combined.append(DIGITS);
        }
        if (options.symbols()) {
            pools.add(SYMBOLS);
            combined.append(SYMBOLS);
        }

        char[] result = new char[options.length()];
        int position = 0;
        for (String pool : pools) {
            result[position++] = pool.charAt(nextIndex(pool.length()));
        }
        String all = combined.toString();
        while (position < result.length) {
            result[position++] = all.charAt(nextIndex(all.length()));
        }
        // Fisher-Yates shuffle so the guaranteed class characters are not always first.
        for (int i = result.length - 1; i > 0; i--) {
            int j = nextIndex(i + 1);
            char swap = result[i];
            result[i] = result[j];
            result[j] = swap;
        }
        return result;
    }

    /** Generates an 8-word passphrase joined by {@code -}. */
    public char[] generatePassphrase() {
        return generatePassphrase(DEFAULT_PASSPHRASE_WORDS, DEFAULT_PASSPHRASE_SEPARATOR);
    }

    /** Generates a passphrase with the default separator ({@code -}). */
    public char[] generatePassphrase(int wordCount) {
        return generatePassphrase(wordCount, DEFAULT_PASSPHRASE_SEPARATOR);
    }

    /**
     * Generates a passphrase of {@code wordCount} random words from the built-in word list.
     *
     * @throws IllegalArgumentException if {@code wordCount} is less than
     *     {@value #MIN_PASSPHRASE_WORDS}
     */
    public char[] generatePassphrase(int wordCount, char separator) {
        if (wordCount < MIN_PASSPHRASE_WORDS) {
            throw new IllegalArgumentException(
                    "wordCount must be at least " + MIN_PASSPHRASE_WORDS);
        }
        String[] chosen = new String[wordCount];
        int totalLength = wordCount - 1; // separators
        for (int i = 0; i < wordCount; i++) {
            chosen[i] = WORDS[nextIndex(WORDS.length)];
            totalLength += chosen[i].length();
        }
        char[] result = new char[totalLength];
        int position = 0;
        for (int i = 0; i < wordCount; i++) {
            if (i > 0) {
                result[position++] = separator;
            }
            String word = chosen[i];
            word.getChars(0, word.length(), result, position);
            position += word.length();
        }
        return result;
    }

    /** @return number of words available to passphrase mode */
    static int wordCount() {
        return WORDS.length;
    }

    /**
     * Uniform index in {@code [0, bound)} using rejection sampling: plain {@code value % bound}
     * would bias indices when the random range is not a multiple of {@code bound}.
     */
    int nextIndex(int bound) {
        if (bound <= 0) {
            throw new IllegalArgumentException("bound must be positive");
        }
        int mask = (1 << (32 - Integer.numberOfLeadingZeros(bound - 1))) - 1;
        int value;
        do {
            value = random.nextInt() & mask;
        } while (value >= bound);
        return value;
    }
}
