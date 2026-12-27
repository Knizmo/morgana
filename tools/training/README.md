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
from the cheapest up. "Known passwords" are the two breach lists, about 1.8 million entries.

| Tier | hashcat attacks | Meaning |
| --- | --- | --- |
| CRITICAL | the known passwords themselves | the exact password is already in a known dump |
| WEAK | known password + `best66.rule`; up to 4 digits before or after it; two of the 100,000 most common ones joined | a cheap variation, about 10^10 guesses per attack: seconds |
| MODERATE | known password + `dive.rule`; up to 3 characters of any kind after it; brute force of every password up to 6 characters, lowercase letters and digits up to 8, uppercase up to 8, digits up to 12, lowercase up to 9 | found by minutes of raw effort, up to about 10^13 guesses per attack |
| STRONG | survived every attack | none of the above cracked it |

> `best66.rule` is hashcat 7.1.2's successor to the classic `best64.rule` named in #6;
> the older file no longer ships.

### Observed distribution (this seed)

```
CRITICAL  71755 (35.9%)
WEAK      66788 (33.4%)
MODERATE  43352 (21.7%)
STRONG    18105 (9.1%)   + 10000 generated = 28105 in labeled.csv
```

The first version (#6) had no hybrid or combinator attacks and ten minutes of brute force. It left
68,805 real passwords (34.4%) as STRONG, among them `ladylynn` and `zeus8001`.

**Caveat on STRONG.** It means **"survived the attacks above"**, not "uncrackable". Each attack is a
fixed amount of work rather than a time budget, so the labels do not depend on the GPU, with one
exception on this hardware: the 9-letter lowercase attack was stopped by the 20-minute limit just
before its end, so a few of those passwords may be STRONG instead of MODERATE.

## Hardware and budget

| | |
| --- | --- |
| GPU | Intel Arc 140T (integrated, 16 GB) |
| CPU | Intel Core Ultra 7 255H (16 cores) |
| RAM | 31 GB |
| hashcat | v7.1.2, OpenCL on the Arc |
| MD5 speed (`hashcat -b -m 0`) | ~9.4 GH/s |
| Limit per attack | `ATTACK_LIMIT_SECONDS = 1200` (20 min) |
| Whole run | about 80 minutes |

The limit is a constant at the top of `Pipeline.java`. The pipeline prints a warning when an attack
reaches it; on slower hardware, raise it so that every attack can finish.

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

Tiers 1–2 finish in about three minutes and tier 3 takes over an hour. Output:
`tools/training/data/labeled.csv` (210,000 rows).

## Output: `data/labeled.csv`

Two columns, with a header: `password,tier`. A field is quoted only if the password
contains a comma or a double quote. Read and written as ISO-8859-1 so every byte of every
password — including those that are not valid UTF-8 — is preserved exactly and matches what
was hashed.
