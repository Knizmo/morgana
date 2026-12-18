# Morgana AI model — evaluation

How Morgana's password-strength model was trained and how well it does. The model is a
Weka Random Forest that classifies a password into one of four tiers
(`CRITICAL`, `WEAK`, `MODERATE`, `STRONG`). It is trained by `tools/training/TrainModel.java`
on the labelled dataset from the hashcat pipeline (#6) and consumed at runtime by the
auditor (#11).

## Dataset

Source: `tools/training/data/labeled.csv` from the #6 pipeline (dev-time only, git-ignored).
210,000 rows: 200,000 real passwords labelled by hashcat cracking effort, plus 10,000
generated STRONG samples (password-manager-style and passphrases) that breach lists never
contain.

| Tier | Count | Share |
| --- | --- | --- |
| CRITICAL | 71,755 | 34.2% |
| WEAK | 36,949 | 17.6% |
| MODERATE | 22,491 | 10.7% |
| STRONG | 78,805 | 37.5% |

The nine features come from the shared `FeatureExtractor` (#7) — the **same class** builds
the vector here and at runtime, so training and scoring can never disagree on feature
order: length, lowercase, uppercase, digits, symbols, classCount, classTransitions,
shannonEntropy, zxcvbnLog10.

## Method

- **Split:** shuffle with seed 1, then an 80/20 held-out split → 168,000 train / 42,000 test.
- **Model:** Weka 3.8.7 `RandomForest`, options `-I 60 -depth 9 -num-slots 0 -S 1`
  (60 trees, max depth 9). Depth is capped to keep the committed model small (3.7 MB); at
  depth 12 / 100 trees the model was 28 MB for +0.5% accuracy, which is not worth the repo
  weight.
- **Baseline:** Weka `OneR` over the **zxcvbn score alone**, trained and evaluated on the
  same rows. This is the "would zxcvbn on its own have done as well?" control.

Training is deterministic: same CSV + same seeds → same model.

## Results (held-out 42,000)

| Model | Accuracy | Weighted F1 |
| --- | --- | --- |
| **Random Forest (9 features)** | **70.22%** | 0.683 |
| Baseline: zxcvbn score only (OneR) | 66.10% | — |

The forest beats the zxcvbn-only baseline by **4.12 points**. zxcvbn already carries much of
the signal (it is one of the nine features), but the character-shape and length features add
real, measurable lift.

### Random Forest confusion matrix (rows = actual)

```
      CRITICAL  WEAK  MODERATE  STRONG   <-- classified as
CRITICAL 10579   999       556    2133
WEAK      2769  2226       645    1720
MODERATE   968   654      2206     665
STRONG    1168   232         0   14480
```

### Per-class

| Class | Precision | Recall | F1 |
| --- | --- | --- | --- |
| CRITICAL | 0.683 | 0.742 | 0.711 |
| WEAK | 0.541 | 0.302 | 0.388 |
| MODERATE | 0.647 | 0.491 | 0.558 |
| STRONG | 0.762 | 0.912 | 0.830 |

STRONG and CRITICAL — the two ends that matter most for a warning — are strong (recall 0.91
and 0.74). WEAK is the hardest class (recall 0.30), and the matrix shows why: WEAK is mostly
confused with CRITICAL, because a `best66` mangle of a known password (WEAK) looks almost
exactly like a known password (CRITICAL). The baseline has the same difficulty. For the
auditor this matters little — both are "change this password".

## Model integrity (OWASP A08)

The serialised model is `src/main/resources/models/auditor.model`.

```
SHA-256: c9f19cd42ff2ebd4178e4c3bdba3187da129fcb1ab7bf512c34ec9997248dd86
size:    3,745,271 bytes
```

Issue #11 pins this SHA-256 as `WekaPasswordClassifier.MODEL_SHA256`, verifies the file's hash
before loading, and deserialises it with an `ObjectInputFilter` allow-list (`weka.*`, `java.*`)
so a swapped or tampered model cannot run arbitrary code during Java deserialisation. Regenerating
the model changes this hash, so update it here and in that constant together.

## Limitations

- **STRONG is a budget label.** It means "resisted the #6 attacks on that hardware within a
  documented 10-minute mask budget" — not "uncrackable". A longer budget or faster hardware
  would reclassify some STRONG passwords as MODERATE. See `tools/training/README.md`.
- **The labels reflect guessability against MD5 cracking of common-password corpora**, which
  is the realistic threat for a leaked database, not a universal measure of strength.
- **WEAK vs CRITICAL is intentionally fuzzy** (see above); treat the model's output as a
  four-level guide, not a precise score.
- **Generated STRONG samples are synthetic.** They teach the model what manager-style and
  passphrase passwords look like, but real strong passwords vary.
- The model is **advisory**. If it fails to load or verify, the auditor must degrade
  gracefully (#11) and the vault stays fully usable.

## Reproducing

1. Build the dataset (see `tools/training/README.md`) so `tools/training/data/labeled.csv`
   exists.
2. Compile the app and assemble the dependency classpath (Weka 3.8.7 and zxcvbn4j are already
   project dependencies):

   ```
   ./mvnw -q compile
   ./mvnw -q dependency:build-classpath -Dmdep.outputFile=target/cp.txt
   ```
3. Compile and run the trainer (`:` classpath separator on Linux/macOS, `;` on Windows):

   ```
   javac -cp "target/classes:$(cat target/cp.txt)" -d target/train tools/training/TrainModel.java
   java  -cp "target/train:target/classes:$(cat target/cp.txt)" TrainModel
   ```

It prints these metrics and writes `src/main/resources/models/auditor.model`. Pass different
`RandomForest` options as arguments to experiment, e.g. `TrainModel -I 100 -depth 12 -S 1`.
