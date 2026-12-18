import com.morgana.service.auditor.FeatureExtractor;
import com.morgana.service.auditor.PasswordFeatures;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import weka.classifiers.Evaluation;
import weka.classifiers.rules.OneR;
import weka.classifiers.trees.RandomForest;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instances;
import weka.core.SerializationHelper;
import weka.core.Utils;
import weka.filters.Filter;
import weka.filters.unsupervised.attribute.Remove;

/**
 * Morgana model trainer (development-time only, never shipped).
 *
 * <p>Reads {@code labeled.csv} from the #6 pipeline, turns every password into the 9
 * features via the shared {@link FeatureExtractor}, trains a Weka Random Forest on a
 * held-out 80/20 split, compares it with a zxcvbn-score-only baseline, and serialises the
 * forest to {@code src/main/resources/models/auditor.model}. Prints every metric that
 * {@code docs/AI_EVALUATION.md} records, including the model's SHA-256 (OWASP A08).
 */
public final class TrainModel {

    private static final Path CSV = Path.of("tools", "training", "data", "labeled.csv");
    private static final Path MODEL = Path.of("src", "main", "resources", "models", "auditor.model");
    private static final int SEED = 1;
    private static final double TRAIN_FRACTION = 0.80;
    private static final List<String> TIERS = List.of("CRITICAL", "WEAK", "MODERATE", "STRONG");

    public static void main(String[] args) throws Exception {
        // 1. CSV -> feature rows, using the same FeatureExtractor the app uses at runtime.
        FeatureExtractor extractor = new FeatureExtractor();
        List<double[]> rows = new ArrayList<>();
        List<String> tiers = new ArrayList<>();
        List<String> lines = Files.readAllLines(CSV, StandardCharsets.ISO_8859_1);
        for (String line : lines.subList(1, lines.size())) { // skip the header
            int comma = line.lastIndexOf(',');              // the tier never contains a comma
            String tier = line.substring(comma + 1);
            String password = unquote(line.substring(0, comma));
            rows.add(extractor.extract(password.toCharArray()).toModelVector());
            tiers.add(tier);
        }
        System.out.println("read " + rows.size() + " rows from " + CSV);
        printClassBalance(tiers);

        // 2. Build one Weka dataset, shuffle it, and cut a held-out test set.
        Instances data = toInstances(rows, tiers);
        data.randomize(new Random(SEED));
        int trainSize = (int) Math.round(data.numInstances() * TRAIN_FRACTION);
        Instances train = new Instances(data, 0, trainSize);
        Instances test = new Instances(data, trainSize, data.numInstances() - trainSize);
        System.out.printf("train %d / test %d%n", train.numInstances(), test.numInstances());

        // 3. The model: a Random Forest on all 9 features.
        RandomForest forest = new RandomForest();
        String options = args.length > 0 ? String.join(" ", args) : "-I 60 -depth 9 -num-slots 0 -S 1";
        System.out.println("forest options: " + options);
        forest.setOptions(Utils.splitOptions(options));
        forest.buildClassifier(train);
        Evaluation forestEval = new Evaluation(train);
        forestEval.evaluateModel(forest, test);

        // 4. The baseline: a single rule over the zxcvbn score alone (same rows).
        Remove keepZxcvbn = new Remove();
        int zxcvbn1Based = PasswordFeatures.MODEL_FEATURE_NAMES.indexOf("zxcvbnLog10") + 1;
        keepZxcvbn.setAttributeIndices(zxcvbn1Based + "," + (data.numAttributes()));
        keepZxcvbn.setInvertSelection(true); // keep only those two, drop the rest
        keepZxcvbn.setInputFormat(train);
        Instances zxTrain = Filter.useFilter(train, keepZxcvbn);
        Instances zxTest = Filter.useFilter(test, keepZxcvbn);
        OneR baseline = new OneR();
        baseline.buildClassifier(zxTrain);
        Evaluation baselineEval = new Evaluation(zxTrain);
        baselineEval.evaluateModel(baseline, zxTest);

        // 5. Report.
        System.out.println("\n================ Random Forest (9 features) ================");
        System.out.printf("accuracy: %.2f%%%n", forestEval.pctCorrect());
        System.out.printf("weighted F1: %.4f%n", forestEval.weightedFMeasure());
        System.out.println(forestEval.toMatrixString("confusion matrix (rows = actual)"));
        System.out.println(forestEval.toClassDetailsString());
        System.out.println("================ Baseline: zxcvbn score only (OneR) ================");
        System.out.printf("accuracy: %.2f%%%n", baselineEval.pctCorrect());
        System.out.println(baselineEval.toMatrixString("confusion matrix (rows = actual)"));

        // 6. Serialise the forest and report its SHA-256 (A08 integrity).
        Files.createDirectories(MODEL.getParent());
        SerializationHelper.write(MODEL.toString(), forest);
        System.out.println("\nwrote model -> " + MODEL);
        System.out.println("model size: " + Files.size(MODEL) + " bytes");
        System.out.println("model SHA-256: " + sha256(MODEL));
    }

    /** Builds a Weka dataset: 9 numeric feature attributes plus the nominal tier class. */
    private static Instances toInstances(List<double[]> rows, List<String> tiers) {
        ArrayList<Attribute> attributes = new ArrayList<>();
        for (String name : PasswordFeatures.MODEL_FEATURE_NAMES) {
            attributes.add(new Attribute(name));
        }
        attributes.add(new Attribute("tier", TIERS));
        Instances data = new Instances("passwords", attributes, rows.size());
        data.setClassIndex(attributes.size() - 1);
        for (int i = 0; i < rows.size(); i++) {
            double[] features = rows.get(i);
            double[] values = new double[attributes.size()];
            System.arraycopy(features, 0, values, 0, features.length);
            values[features.length] = TIERS.indexOf(tiers.get(i));
            data.add(new DenseInstance(1.0, values));
        }
        return data;
    }

    private static void printClassBalance(List<String> tiers) {
        System.out.println("class balance:");
        for (String tier : TIERS) {
            long n = tiers.stream().filter(tier::equals).count();
            System.out.printf("  %-9s %7d (%.1f%%)%n", tier, n, 100.0 * n / tiers.size());
        }
    }

    /** Removes the surrounding quotes and doubled-quote escaping that writeCsv added. */
    private static String unquote(String field) {
        if (field.length() >= 2 && field.charAt(0) == '"' && field.charAt(field.length() - 1) == '"') {
            return field.substring(1, field.length() - 1).replace("\"\"", "\"");
        }
        return field;
    }

    private static String sha256(Path file) throws IOException, java.security.NoSuchAlgorithmException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file));
        StringBuilder hex = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            hex.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return hex.toString();
    }
}
