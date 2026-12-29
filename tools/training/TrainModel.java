import com.morgana.service.auditor.FeatureExtractor;
import com.morgana.service.auditor.NgramModel;
import com.morgana.service.auditor.PasswordFeatures;
import com.morgana.service.auditor.StrengthTier;
import com.morgana.service.auditor.WekaPasswordClassifier;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.stream.IntStream;
import weka.classifiers.Evaluation;
import weka.classifiers.rules.OneR;
import weka.classifiers.trees.RandomForest;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instances;
import weka.core.SerializationHelper;
import weka.core.Utils;

/**
 * Morgana model trainer (development-time only, never shipped).
 *
 * <p>Reads {@code labeled.csv} from the labelling pipeline (#6), cuts a held-out 80/20 split,
 * counts the n-gram table on the training part, and trains a Weka Random Forest on the features
 * of the shared {@link FeatureExtractor}. Prints every number {@code docs/AI_EVALUATION.md}
 * records, then writes the model and the n-gram table to {@code src/main/resources/models}.
 *
 * <p>Usage: {@code TrainModel [--cv] [--no-save] [--labels file.csv] [forest options]}
 */
public final class TrainModel {

    private static final Path CSV = Path.of("tools", "training", "data", "labeled.csv");
    private static final Path MODELS = Path.of("src", "main", "resources", "models");
    private static final int SEED = 1;
    private static final double TRAIN_FRACTION = 0.80;
    private static final List<String> TIERS = List.of("CRITICAL", "WEAK", "MODERATE", "STRONG");
    private static final int STRONG = 3;
    private static final int FOLDS = 10;
    private static final String FOREST = "-I 35 -depth 11 -M 50 -num-slots 0 -S 1";

    /** The features of the first model (#8), to measure what the new ones add. */
    private static final int OLD_FEATURE_COUNT = 9;

    /** The pipeline appends its generated passwords last; they are not text people type. */
    private static final int GENERATED_ROWS = 10_000;

    /** Folds used to score each training password with a table it was not counted in. */
    private static final int NGRAM_FOLDS = 5;

    public static void main(String[] args) throws Exception {
        List<String> options = new ArrayList<>(List.of(args));
        boolean crossValidate = options.remove("--cv");
        boolean save = !options.remove("--no-save");
        Path csv = CSV;
        int labels = options.indexOf("--labels");
        if (labels >= 0) {
            csv = Path.of(options.get(labels + 1));
            options.subList(labels, labels + 2).clear();
        }
        String forestOptions = options.isEmpty() ? FOREST : String.join(" ", options);

        // 1. Read the labels and cut the held-out test set before anything is learned.
        List<char[]> passwords = new ArrayList<>();
        List<Integer> tiers = new ArrayList<>();
        List<String> lines = Files.readAllLines(csv, StandardCharsets.ISO_8859_1);
        for (String line : lines.subList(1, lines.size())) { // skip the header
            int comma = line.lastIndexOf(',');              // the tier never contains a comma
            passwords.add(unquote(line.substring(0, comma)).toCharArray());
            tiers.add(TIERS.indexOf(line.substring(comma + 1)));
        }
        System.out.println("read " + passwords.size() + " rows from " + csv);
        printClassBalance(tiers);
        int[] order = shuffledRows(passwords.size());
        int trainSize = (int) Math.round(order.length * TRAIN_FRACTION);
        int[] trainRows = Arrays.copyOfRange(order, 0, trainSize);
        int[] testRows = Arrays.copyOfRange(order, trainSize, order.length);
        System.out.printf("train %d / test %d%n", trainRows.length, testRows.length);

        // 2. Features. The n-gram table only ever counts training passwords. A training row is
        //    scored with a table built from the other folds, so that it looks as unfamiliar to
        //    the table as a password from the test set or a user's vault does.
        int firstGenerated = passwords.size() - GENERATED_ROWS;
        double[][] features = new double[passwords.size()][];
        for (int fold = 0; fold < NGRAM_FOLDS; fold++) {
            List<char[]> counted = new ArrayList<>();
            List<Integer> scored = new ArrayList<>();
            for (int i = 0; i < trainRows.length; i++) {
                if (i % NGRAM_FOLDS == fold) {
                    scored.add(trainRows[i]);
                } else if (trainRows[i] < firstGenerated) {
                    counted.add(passwords.get(trainRows[i]));
                }
            }
            extract(passwords, scored, new NgramModel(ngramTable(counted)), features);
        }
        byte[] table = ngramTable(Arrays.stream(trainRows).filter(row -> row < firstGenerated)
                .mapToObj(passwords::get).toList());
        extract(passwords, Arrays.stream(testRows).boxed().toList(), new NgramModel(table), features);

        int all = PasswordFeatures.MODEL_FEATURE_NAMES.size();
        Instances train = toInstances(features, tiers, trainRows, all);
        Instances test = toInstances(features, tiers, testRows, all);
        Instances oldTrain = toInstances(features, tiers, trainRows, OLD_FEATURE_COUNT);

        // 3. Cross-validation, on the training part only: this is where choices are made.
        if (crossValidate) {
            System.out.println("\n================ " + FOLDS + "-fold cross-validation (training part) ================");
            crossValidate("old " + OLD_FEATURE_COUNT + " features", oldTrain, forestOptions);
            crossValidate("all " + all + " features", train, forestOptions);
        }
        if (!save) {
            return; // the held-out set stays untouched while experimenting
        }

        // 4. The held-out test: the new forest, the old features, and zxcvbn alone.
        RandomForest forest = forest(train, forestOptions);
        report("Random Forest (" + all + " features): " + forestOptions, evaluate(forest, train, test));
        reportWithSafetyRule(forest, test);
        Instances oldTest = toInstances(features, tiers, testRows, OLD_FEATURE_COUNT);
        report("Same labels, old " + OLD_FEATURE_COUNT + " features",
                evaluate(forest(oldTrain, forestOptions), oldTrain, oldTest));
        int zxcvbn = PasswordFeatures.MODEL_FEATURE_NAMES.indexOf("zxcvbnLog10");
        double[][] zxcvbnOnly = Arrays.stream(features)
                .map(row -> new double[] {row[zxcvbn]}).toArray(double[][]::new);
        Instances zxTrain = toInstances(zxcvbnOnly, tiers, trainRows, 1);
        OneR baseline = new OneR();
        baseline.buildClassifier(zxTrain);
        report("Baseline: zxcvbn only (OneR)",
                evaluate(baseline, zxTrain, toInstances(zxcvbnOnly, tiers, testRows, 1)));

        // 5. Write both files and report the model's SHA-256 (A08 integrity).
        Files.createDirectories(MODELS);
        Path model = MODELS.resolve("auditor.model");
        SerializationHelper.write(model.toString(), forest);
        Files.write(MODELS.resolve("ngrams.bin"), table);
        System.out.println("\nwrote " + model + " (" + Files.size(model) + " bytes) and ngrams.bin ("
                + table.length + " bytes)");
        System.out.println("model SHA-256: " + sha256(model));
    }

    /** The same shuffle as Weka's {@code Instances.randomize}, so the split is still that of #8. */
    private static int[] shuffledRows(int count) {
        int[] rows = IntStream.range(0, count).toArray();
        Random random = new Random(SEED);
        for (int i = count - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            int swap = rows[i];
            rows[i] = rows[j];
            rows[j] = swap;
        }
        return rows;
    }

    private static void extract(List<char[]> passwords, List<Integer> rows, NgramModel ngrams,
            double[][] features) {
        ThreadLocal<FeatureExtractor> extractor = ThreadLocal.withInitial(() -> new FeatureExtractor(ngrams));
        rows.parallelStream().forEach(row ->
                features[row] = extractor.get().extract(passwords.get(row)).toModelVector());
    }

    /**
     * Counts every three-character sequence and turns the counts into probabilities. Rare
     * sequences lean on the two-character and one-character counts, so nothing is impossible.
     */
    private static byte[] ngramTable(List<char[]> passwords) {
        int n = NgramModel.SYMBOLS;
        int[] three = new int[NgramModel.TABLE_SIZE];
        int[] two = new int[n * n];
        int[] one = new int[n];
        long total = 0;
        for (char[] password : passwords) {
            int first = NgramModel.BOUNDARY;
            int second = NgramModel.BOUNDARY;
            for (int i = 0; i <= password.length; i++) {
                int third = i < password.length ? NgramModel.symbolOf(password[i]) : NgramModel.BOUNDARY;
                three[NgramModel.index(first, second, third)]++;
                two[second * n + third]++;
                one[third]++;
                total++;
                first = second;
                second = third;
            }
        }
        double backoff = 10; // how many sightings the shorter sequence's estimate is worth
        double[] pTwo = new double[n * n];
        for (int b = 0; b < n; b++) {
            long seen = 0;
            for (int c = 0; c < n; c++) {
                seen += two[b * n + c];
            }
            for (int c = 0; c < n; c++) {
                double pOne = (one[c] + 1.0) / (total + n);
                pTwo[b * n + c] = (two[b * n + c] + backoff * pOne) / (seen + backoff);
            }
        }
        byte[] table = new byte[NgramModel.TABLE_SIZE];
        for (int a = 0; a < n; a++) {
            for (int b = 0; b < n; b++) {
                long seen = 0;
                for (int c = 0; c < n; c++) {
                    seen += three[NgramModel.index(a, b, c)];
                }
                for (int c = 0; c < n; c++) {
                    int at = NgramModel.index(a, b, c);
                    double p = (three[at] + backoff * pTwo[b * n + c]) / (seen + backoff);
                    table[at] = (byte) Math.min(255, Math.round(-Math.log10(p) * NgramModel.SCALE));
                }
            }
        }
        return table;
    }

    private static RandomForest forest(Instances train, String options) throws Exception {
        RandomForest forest = new RandomForest();
        forest.setOptions(Utils.splitOptions(options));
        forest.buildClassifier(train);
        return forest;
    }

    private static Evaluation evaluate(weka.classifiers.Classifier model, Instances train, Instances test)
            throws Exception {
        Evaluation evaluation = new Evaluation(train);
        evaluation.evaluateModel(model, test);
        return evaluation;
    }

    private static void crossValidate(String name, Instances train, String options) throws Exception {
        double[] accuracy = new double[FOLDS];
        double[] twoWay = new double[FOLDS];
        double[] unsafe = new double[FOLDS];
        Instances stratified = new Instances(train);
        stratified.stratify(FOLDS);
        for (int fold = 0; fold < FOLDS; fold++) {
            Instances foldTrain = stratified.trainCV(FOLDS, fold);
            Evaluation result = evaluate(forest(foldTrain, options), foldTrain, stratified.testCV(FOLDS, fold));
            accuracy[fold] = result.pctCorrect();
            twoWay[fold] = twoWayAccuracy(result.confusionMatrix());
            unsafe[fold] = calledStrong(result.confusionMatrix());
        }
        System.out.printf("%-16s accuracy %s | 2-way %s | CRITICAL/WEAK called STRONG %s%n",
                name, meanAndDeviation(accuracy), meanAndDeviation(twoWay), meanAndDeviation(unsafe));
    }

    private static String meanAndDeviation(double[] values) {
        double mean = Arrays.stream(values).average().orElseThrow();
        double variance = Arrays.stream(values).map(v -> (v - mean) * (v - mean)).sum() / (values.length - 1);
        return String.format("%.2f%% (sd %.2f)", mean, Math.sqrt(variance));
    }

    private static void report(String name, Evaluation result) throws Exception {
        double[][] matrix = result.confusionMatrix();
        System.out.println("\n================ " + name + " ================");
        System.out.printf("accuracy: %.2f%%   weighted F1: %.3f%n", result.pctCorrect(), result.weightedFMeasure());
        System.out.printf("2-way accuracy (change it / fine): %.2f%%%n", twoWayAccuracy(matrix));
        System.out.printf("CRITICAL/WEAK called STRONG: %.1f%%%n", calledStrong(matrix));
        System.out.println(result.toMatrixString("confusion matrix (rows = actual)"));
        System.out.println(result.toClassDetailsString());
    }

    /** The same test, scored as the app does: the model followed by its zxcvbn safety rule. */
    private static void reportWithSafetyRule(RandomForest forest, Instances test) throws Exception {
        int zxcvbn = PasswordFeatures.MODEL_FEATURE_NAMES.indexOf("zxcvbnLog10");
        double[][] matrix = new double[TIERS.size()][TIERS.size()];
        double right = 0;
        for (int i = 0; i < test.numInstances(); i++) {
            int actual = (int) test.instance(i).classValue();
            StrengthTier tier = StrengthTier.values()[(int) forest.classifyInstance(test.instance(i))];
            int predicted = WekaPasswordClassifier
                    .withSafetyRule(tier, test.instance(i).value(zxcvbn)).ordinal();
            matrix[actual][predicted]++;
            right += actual == predicted ? 1 : 0;
        }
        System.out.println("================ As shipped: model + safety rule ================");
        System.out.printf("accuracy: %.2f%%%n", 100 * right / test.numInstances());
        System.out.printf("2-way accuracy (change it / fine): %.2f%%%n", twoWayAccuracy(matrix));
        System.out.printf("CRITICAL/WEAK called STRONG: %.1f%%%n", calledStrong(matrix));
        for (double[] row : matrix) {
            System.out.println(Arrays.toString(row));
        }
    }

    /** Accuracy when only "change it" (CRITICAL, WEAK) against "fine" (MODERATE, STRONG) counts. */
    private static double twoWayAccuracy(double[][] matrix) {
        double right = 0;
        double total = 0;
        for (int actual = 0; actual < matrix.length; actual++) {
            for (int predicted = 0; predicted < matrix.length; predicted++) {
                total += matrix[actual][predicted];
                right += (actual < 2) == (predicted < 2) ? matrix[actual][predicted] : 0;
            }
        }
        return 100 * right / total;
    }

    /** The dangerous mistake: share of CRITICAL and WEAK passwords reported as STRONG. */
    private static double calledStrong(double[][] matrix) {
        double strong = matrix[0][STRONG] + matrix[1][STRONG];
        return 100 * strong / (Arrays.stream(matrix[0]).sum() + Arrays.stream(matrix[1]).sum());
    }

    /** Builds a Weka dataset from the first {@code featureCount} features of the given rows. */
    private static Instances toInstances(double[][] features, List<Integer> tiers, int[] rows, int featureCount) {
        ArrayList<Attribute> attributes = new ArrayList<>();
        for (String name : PasswordFeatures.MODEL_FEATURE_NAMES.subList(0, featureCount)) {
            attributes.add(new Attribute(name));
        }
        attributes.add(new Attribute("tier", TIERS));
        Instances data = new Instances("passwords", attributes, rows.length);
        data.setClassIndex(featureCount);
        for (int row : rows) {
            double[] values = Arrays.copyOf(features[row], featureCount + 1);
            values[featureCount] = tiers.get(row);
            data.add(new DenseInstance(1.0, values));
        }
        return data;
    }

    private static void printClassBalance(List<Integer> tiers) {
        System.out.println("class balance:");
        for (int tier = 0; tier < TIERS.size(); tier++) {
            int wanted = tier;
            long n = tiers.stream().filter(t -> t == wanted).count();
            System.out.printf("  %-9s %7d (%.1f%%)%n", TIERS.get(tier), n, 100.0 * n / tiers.size());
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
