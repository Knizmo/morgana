# Morgana training-label pipeline

Development-time only. **Nothing in this folder ships in the application**, and nothing
it produces is committed — `tools/training/data/` is git-ignored (wordlists, hashes,
potfiles, the CSV).

`Pipeline.java` turns a public password corpus into a labelled dataset
(`password,tier`) that issue #8 uses to train the Weka model. Each password is labelled
by **how little effort it took hashcat to crack it**, so the labels reflect real attacker
behaviour rather than a hand-written rule.

## What it does

1. **Split** (fixed seed, reproducible): the xato corpus is shuffled and cut 80/20 into
   an attack dictionary (`attack.txt`) and a held-out **test set** — the passwords we
   label.
2. **Hash** the test set locally as MD5 (`test.hash`). We only ever hash these public
   passwords on this machine; **no real user's password or hash is involved**.
3. **Attack** the test hashes in four tiers of rising effort (see below). hashcat is
   launched through a `ProcessBuilder` **argument list**, never a shell string, so a
   filename can never be read as a command (OWASP A05).
4. **Generate** strong samples — password-manager-style 16-char passwords and four-word
   passphrases — because breach corpora contain no genuinely strong passwords, and the
   model must still learn what they look like.
5. **Write** `data/labeled.csv`.

## Tiers

A password's label is the **cheapest** attack that cracks it. The tiers nest, so we test
from the cheapest up.

| Tier | hashcat attack | Meaning |
| --- | --- | --- |
| CRITICAL | dictionary (`-a 0`) against two real breach lists | the exact password is already in a known dump |
| WEAK | dictionary + `best66.rule` | a small mangle of a known password (`password` → `Password1`) |
| MODERATE | brute-force masks (`-a 3`, `?a`×7, `--increment`), 10-minute budget | raw guessing finds it within the budget |
| STRONG | survived every tier | none of the above cracked it within the budget |

> `best66.rule` is hashcat 7.1.2's successor to the classic `best64.rule` named in #6;
> the older file no longer ships.

### Observed distribution (this hardware, this seed)

```
CRITICAL  71755 (35.9%)
WEAK      36949 (18.5%)
MODERATE  22491 (11.2%)
STRONG    68805 (34.4%)   + 10000 generated = 78805 in labeled.csv
```

**Caveat on STRONG.** The mask tier covers all lengths up to 6 but only ~2.7% of length 7
within the 10-minute budget, so every length-≥7 non-dictionary password survives and is
labelled STRONG. STRONG therefore means **"survived a documented 10-minute budget on this
hardware"**, not "uncrackable". A longer budget would move some STRONG passwords to
MODERATE. #8 should treat the budget as part of the label definition.

## Hardware and budget

| | |
| --- | --- |
| GPU | Intel Arc 140T (integrated, 16 GB) |
| CPU | Intel Core Ultra 7 255H (16 cores) |
| RAM | 31 GB |
| hashcat | v7.1.2, OpenCL on the Arc |
| MD5 speed (`hashcat -b -m 0`) | ~9.4 GH/s |
| Tier-3 budget | `MASK_BUDGET_SECONDS = 600` (10 min) |

The budget is a constant at the top of `Pipeline.java`. On faster hardware, raise it so the
mask tier reaches longer lengths; the label distribution shifts accordingly, so record the
budget whenever you regenerate.

## Reproducing

### 1. hashcat 7.1.2, verified (A03)

Download the binaries and signature from <https://hashcat.net/hashcat/> (the 8.1.0 release
hangs on first start on Windows 11 26H2 — see hashcat issue #5185 — so we pin 7.1.2), then
verify the PGP signature before extracting:

```bash
gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys A70833229D040B4199CC00523C17DA8B8A16544F
gpg --verify hashcat-7.1.2.7z.asc hashcat-7.1.2.7z
```

Expect `Good signature` and fingerprint `A708 3322 9D04 0B41 99CC 0052 3C17 DA8B 8A16 544F`.
Extract it, then set `HASHCAT_DIR` at the top of `Pipeline.java` to wherever it lives
(and `best66.rule`'s path if your layout differs). On Windows, if antivirus holds the
unsigned binary, exclude the hashcat folder and `Unblock-File` it — only because the PGP
signature already established trust.

### 2. Wordlists, pinned and checksummed (A03)

Both come from SecLists at one pinned commit `c205c36a445bff37f8e58a9ec829105cd4975c58`,
into `tools/training/data/`:

| File | Role | SHA-256 |
| --- | --- | --- |
| `xato-net-10-million-passwords-1000000.txt` | test set (what we grade) | `424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51` |
| `Pwdb_top-1000000.txt` | attacker dictionary (a different corpus, so CRITICAL is meaningful) | `e9a88f67aafe65496682dc374559ee714e978bee50314767494c3e37a18c9fc8` |

```bash
curl -fL -o tools/training/data/xato-net-10-million-passwords-1000000.txt \
  https://raw.githubusercontent.com/danielmiessler/SecLists/c205c36a445bff37f8e58a9ec829105cd4975c58/Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt
curl -fL -o tools/training/data/Pwdb_top-1000000.txt \
  https://raw.githubusercontent.com/danielmiessler/SecLists/c205c36a445bff37f8e58a9ec829105cd4975c58/Passwords/Common-Credentials/Pwdb_top-1000000.txt
```

Check each download's SHA-256 against the table before running
(`Get-FileHash <file> -Algorithm SHA256` on Windows; `sha256sum <file>` on Linux).

### 3. Run

From the repository root, with JDK 21:

```
java tools/training/Pipeline.java
```

Tiers 1–2 finish in under a minute; tier 3 runs for the full 10-minute budget. Output:
`tools/training/data/labeled.csv` (210,000 rows).

## Output: `data/labeled.csv`

Two columns, with a header: `password,tier`. A field is quoted only if the password
contains a comma or a double quote. Read and written as ISO-8859-1 so every byte of every
password — including those that are not valid UTF-8 — is preserved exactly and matches what
was hashed.
