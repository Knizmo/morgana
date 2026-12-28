package com.morgana.service.auditor;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Optional;
import weka.classifiers.Classifier;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instance;
import weka.core.Instances;

/**
 * {@link PasswordClassifier} backed by the trained Weka Random Forest (#8, #58).
 *
 * <p>The model is a Java-serialized object, so loading it is the project's one deserialization
 * point and is hardened accordingly (OWASP A08): its SHA-256 is verified against the value pinned
 * from training, and it is read behind an {@link ObjectInputFilter} allow-list so only JDK and
 * Weka classes may be instantiated. If loading fails for any reason, {@link #loadFromClasspath()}
 * returns empty and the caller shows "audit unavailable" while the rest of the app keeps working
 * (OWASP A10).
 */
public final class WekaPasswordClassifier implements PasswordClassifier {

    private static final String MODEL_RESOURCE = "/models/auditor.model";

    /** SHA-256 of {@code models/auditor.model}, pinned from #58 (docs/AI_EVALUATION.md).
     *  Retraining the model changes this; update it here and in the doc together. */
    private static final String MODEL_SHA256 =
            "f4cf6bd21fab49975d6a3abfd0d21d757e419d9c46ceb681f4c6b7c391705201";

    /** Only JDK and Weka classes may appear in the serialized graph; everything else is refused. */
    private static final String DESERIALIZATION_ALLOWLIST = "java.**;weka.**;!*";

    /** Below 10^8 guesses zxcvbn scores a password 2 or less out of 4. */
    private static final double EASY_TO_GUESS_LOG10 = 8.0;

    private final Classifier model;
    private final Instances header;

    private WekaPasswordClassifier(Classifier model) {
        this.model = model;
        this.header = buildHeader();
    }

    /**
     * Loads, verifies and wraps the model from the classpath.
     *
     * @return the classifier, or empty if the model is missing, its hash does not match, or
     *         deserialization is refused. Never throws: a missing model is a normal, handled state.
     */
    public static Optional<WekaPasswordClassifier> loadFromClasspath() {
        try {
            byte[] bytes = readResource();
            if (!sha256(bytes).equals(MODEL_SHA256)) {
                return Optional.empty(); // replaced or corrupted model — refuse it
            }
            return Optional.of(new WekaPasswordClassifier(deserialize(bytes)));
        } catch (Exception failure) {
            return Optional.empty();
        }
    }

    @Override
    public StrengthTier classify(PasswordFeatures features) {
        double[] featureValues = features.toModelVector();
        double[] values = new double[featureValues.length + 1]; // +1 for the class slot
        System.arraycopy(featureValues, 0, values, 0, featureValues.length);
        Instance instance = new DenseInstance(1.0, values);
        instance.setDataset(header);
        instance.setClassMissing();
        try {
            int index = (int) Math.round(model.classifyInstance(instance));
            return withSafetyRule(StrengthTier.values()[index], features.zxcvbnLog10());
        } catch (Exception e) {
            throw new IllegalStateException("model failed to classify an entry", e);
        }
    }

    /**
     * Never calls a password STRONG when zxcvbn finds it easy to guess (score 2 or less, the bar a
     * new master password must also clear): the user is warned instead. The model only knows
     * the attacks it was trained on; zxcvbn also knows names, dates and common words.
     */
    public static StrengthTier withSafetyRule(StrengthTier tier, double zxcvbnLog10) {
        boolean easyToGuess = zxcvbnLog10 < EASY_TO_GUESS_LOG10;
        return tier == StrengthTier.STRONG && easyToGuess ? StrengthTier.WEAK : tier;
    }

    private static byte[] readResource() throws IOException {
        try (InputStream in = WekaPasswordClassifier.class.getResourceAsStream(MODEL_RESOURCE)) {
            if (in == null) {
                throw new IOException("model not on classpath: " + MODEL_RESOURCE);
            }
            return in.readAllBytes();
        }
    }

    private static Classifier deserialize(byte[] bytes) throws IOException, ClassNotFoundException {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
            in.setObjectInputFilter(ObjectInputFilter.Config.createFilter(DESERIALIZATION_ALLOWLIST));
            return (Classifier) in.readObject();
        }
    }

    private static String sha256(byte[] bytes) throws java.security.NoSuchAlgorithmException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder hex = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            hex.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return hex.toString();
    }

    /** Rebuilds the training header (12 features + nominal tier) so classified instances match. */
    private static Instances buildHeader() {
        ArrayList<Attribute> attributes = new ArrayList<>();
        for (String name : PasswordFeatures.MODEL_FEATURE_NAMES) {
            attributes.add(new Attribute(name));
        }
        ArrayList<String> tierNames = new ArrayList<>();
        for (StrengthTier tier : StrengthTier.values()) {
            tierNames.add(tier.name());
        }
        attributes.add(new Attribute("tier", tierNames));
        Instances header = new Instances("audit", attributes, 0);
        header.setClassIndex(attributes.size() - 1);
        return header;
    }
}
