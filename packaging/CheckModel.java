import com.morgana.service.auditor.FeatureExtractor;
import com.morgana.service.auditor.StrengthTier;
import com.morgana.service.auditor.WekaPasswordClassifier;

/** Run by Package.java on the files that will ship: the AI model must still load and work. */
public class CheckModel {

    public static void main(String[] args) {
        WekaPasswordClassifier model = WekaPasswordClassifier.loadFromClasspath()
                .orElseThrow(() -> new IllegalStateException("The AI model does not load"));
        FeatureExtractor features = new FeatureExtractor();
        StrengthTier weak = model.classify(features.extract("password123".toCharArray()));
        StrengthTier strong = model.classify(features.extract("x9$kQ!v7Lm2@".toCharArray()));
        if (weak != StrengthTier.CRITICAL || strong != StrengthTier.STRONG) {
            throw new IllegalStateException("Wrong results: " + weak + ", " + strong);
        }
        System.out.println("AI model works");
    }
}
