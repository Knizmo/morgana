# Morgana AI model — evaluation

How Morgana's password-strength model was trained and how well it does. The model is a
Weka Random Forest that classifies a password into one of four tiers
(`CRITICAL`, `WEAK`, `MODERATE`, `STRONG`). It is trained by `tools/training/TrainModel.java`
on the labelled dataset from the hashcat pipeline (#6) and consumed at runtime by the
auditor (#11).

This is the second model (#58). The first one (#8) scored 70.22%, but on labels that were too
kind: see [What changed since #8](#what-changed-since-8).

## Dataset

Source: `tools/training/data/labeled.csv` from the labelling pipeline (dev-time only,
git-ignored). 210,000 rows: 200,000 real passwords labelled by hashcat cracking effort, plus
10,000 generated STRONG samples (password-manager-style and passphrases) that breach lists
never contain.

| Tier | Count | Share | In #8 |
| --- | --- | --- | --- |
| CRITICAL | 71,755 | 34.2% | 71,755 |
| WEAK | 66,788 | 31.8% | 36,949 |
| MODERATE | 43,352 | 20.6% | 22,491 |
| STRONG | 28,105 | 13.4% | 78,805 |

The twelve features come from the shared `FeatureExtractor`: the **same class** builds the
vector here and at runtime, so training and scoring can never disagree.

- From #8: length, lowercase, uppercase, digits, symbols, classCount, classTransitions,
  shannonEntropy, zxcvbnLog10.
- New in #58: `longestSequence` (the longest keyboard, alphabet or repeat run, such as `qwerty`,
  `12345`, `aaaa`), `ngramLog10` and `ngramPerCharacter` (how unusual the letter combinations
  are, from the table in `NgramModel`).

## Method

- **Split:** shuffle with seed 1, then an 80/20 held-out split, 168,000 train / 42,000 test. The
  rows are the same as in #8.
- **No leakage:** the n-gram table counts the 160,000 or so real passwords of the training split
  only, without their labels. Each training password is scored with a table built from the other
  four fifths, because a table that has already counted a password finds it too familiar. The table stores
  three-character statistics; no feature looks a password up in the wordlists that made the labels.
- **Model:** Weka 3.8.7 `RandomForest`, options `-I 35 -depth 11 -M 50 -num-slots 0 -S 1`.
  Options were chosen on the training split. Bigger forests (15 to 148 MB) gained less than 0.5
  points.
- **Safety rule:** if the model says STRONG but zxcvbn needs fewer than 10^8 guesses (score 2 or
  less out of 4), the app reports WEAK. This is `WekaPasswordClassifier.withSafetyRule`.
- **Baseline:** Weka `OneR` over the **zxcvbn guess count alone**, on the same rows.

Training is deterministic: same CSV + same seeds → same model.

## Results (held-out 42,000, new labels)

"2-way" asks only whether the user is told the right thing to do: *change it* (CRITICAL, WEAK) or
*fine* (MODERATE, STRONG). The last column is the dangerous mistake.

| Model | Accuracy | 2-way | CRITICAL/WEAK called STRONG |
| --- | --- | --- | --- |
| **As shipped: 12 features + safety rule** | **72.09%** | **86.81%** | **1.7%** |
| 12 features, no safety rule | 72.57% | 87.39% | 2.0% |
| 9 old features, retrained on the new labels | 70.90% | 85.45% | 2.1% |
| Baseline: zxcvbn only (OneR) | 62.38% | 82.48% | 2.3% |
| The model shipped by #8 | 48.83% | 75.59% | 26.6% |

10-fold cross-validation on the training split, mean (standard deviation), before the safety rule:

| Features | Accuracy | 2-way | CRITICAL/WEAK called STRONG |
| --- | --- | --- | --- |
| 9 old features | 71.05% (0.27) | 85.81% (0.21) | 2.10% (0.19) |
| 12 features | 72.76% (0.25) | 87.57% (0.16) | 1.94% (0.19) |

### What changed since #8

- **The labels did most of the work.** #8 only tried dictionaries, `best66` and ten minutes of
  brute force, so `ladylynn` and `zeus8001` were labelled STRONG and the model learned that. The
  attacks added in #58 cracked about 50,000 of the 68,805 real passwords that #8 called STRONG.
- **The new features add 1.7 points** of accuracy (2.0 points 2-way) on the same labels and split.
- **70.22% and 72.09% must not be compared directly**: they were measured on different labels. The
  table above scores every model on the new ones.
- **The safety rule costs 0.6 points 2-way** and is kept on purpose: it stops common shapes such as
  `Summer2024!`, and an unneeded warning is a smaller mistake than a missing one.

### Confusion matrix, as shipped (rows = actual)

```
          CRITICAL  WEAK  MODERATE  STRONG   <-- classified as
CRITICAL      9827  3076      1181     183
WEAK          2784  8940      1391     299
MODERATE       298  1710      6497     246
STRONG          31   447        76    5014
```

### Per-class recall

| Class | As shipped | #8 model on its own labels |
| --- | --- | --- |
| CRITICAL | 0.689 | 0.742 |
| WEAK | 0.666 | 0.302 |
| MODERATE | 0.742 | 0.491 |
| STRONG | 0.901 | 0.912 |

Most remaining mistakes are CRITICAL against WEAK, which cannot be solved from the password alone:
`monika10` is in a leaked list and `colton34` is only a variation of one, but they look the same.
For the user both mean "change this password".

## Model integrity (OWASP A08)

```
src/main/resources/models/auditor.model
SHA-256: f4cf6bd21fab49975d6a3abfd0d21d757e419d9c46ceb681f4c6b7c391705201
size:    3,768,033 bytes

src/main/resources/models/ngrams.bin
SHA-256: 2a6de237df1a048740d45ab48c5129a78fa2939ce702e8ff4c2e794774c4e946
size:    912,673 bytes
```

The model is a serialised Java object, so `WekaPasswordClassifier` checks its hash against
`MODEL_SHA256` before loading and deserialises it with an `ObjectInputFilter` allow-list
(`weka.*`, `java.*`): a swapped or tampered model cannot run arbitrary code. Retraining changes the
hash, so update it here and in that constant together. The n-gram table is plain bytes, checked for
its size and never deserialised.

## Limitations

- **STRONG means "resisted these attacks"**, not "uncrackable". A more determined attacker with
  better wordlists or hardware would crack some of them. See `tools/training/README.md`.
- **About one weak password in ten is still reported as MODERATE**, so it is not listed in the
  dashboard's "Fix these first".
- **The labels reflect cracking of fast hashes (MD5) from common-password corpora**, which is the
  realistic threat for a leaked database, not a universal measure of strength.
- **The corpus is mostly English-speaking and older leaks**; passwords in other languages are
  judged less reliably. `jessica&daniel`, two names joined by a symbol, is still called STRONG.
- **Generated STRONG samples are synthetic** and easy to recognise, which flatters STRONG recall.
- The model is **advisory**. If it or the table fails to load, the dashboard shows "Audit
  unavailable" and the vault stays fully usable.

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

It prints these metrics and writes `auditor.model` and `ngrams.bin`. To experiment, use
`TrainModel --cv --no-save` followed by `RandomForest` options: it cross-validates on the training
split and leaves the held-out set and the model files alone. `--labels <file.csv>` reads other labels.
