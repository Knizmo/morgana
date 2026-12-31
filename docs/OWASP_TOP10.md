# OWASP Top 10:2025 — How Morgana Applies It

The [OWASP Top 10:2025](https://top10.owasp.org/2025/) is the security community's list of the ten most important risk categories in software. It is written mostly with web applications in mind; Morgana is an **offline desktop app with no server**, so some risks look different here and a few do not apply at all.

We use the list as a **checklist**: for every category, this document says what the risk means, how it shows up in Morgana, which rules we follow against it, which issue enforces each rule, and whether it is done. Reviewers check PRs against it, and the security test suite (#21) writes one misuse test per applicable category from it.

Threat model and crypto details live in [THREAT_MODEL.md](THREAT_MODEL.md) and [CRYPTO_DESIGN.md](CRYPTO_DESIGN.md) (owned by Yushi5058); this file links risks to rules and issues.

**Status:** ✅ done (merged) · 🔄 in review (PR open) · ⏳ planned (issue open)

## Summary

| # | Risk (2025) | Applies to Morgana? | Main issues | Status |
| --- | --- | --- | --- | --- |
| A01 | Broken Access Control | Yes: only the unlocked owner may read or change entries; the vault file must be private | #9, #36, #12 | Partly done |
| A02 | Security Misconfiguration | Yes: secure defaults, no debug output in releases, least-privilege CI | #32, #10, #12, #22, #35 | Partly done |
| A03 | Software Supply Chain Failures | Yes: third-party libraries, build tools, CI actions | #1, #35, #45, #6, #22 | Mostly done |
| A04 | Cryptographic Failures | Yes: the core of a password manager | #2, #4, #32, #10, #7, #15, #19 | Core done |
| A05 | Injection | Yes: SQL, OS commands (hashcat), imported files | #5, #6, #12, #38 | Partly done |
| A06 | Insecure Design | Yes: threat model, layer rules, misuse tests | #2, #24, #37, #21 | Partly done |
| A07 | Authentication Failures | Yes: the master password is the only way in | #4, #9, #10, #13, #34, #69 | Done |
| A08 | Software or Data Integrity Failures | Yes: the Weka model, backups, installers | #8, #11, #19, #22 | Partly done |
| A09 | Security Logging and Alerting Failures | Yes: audit log and in-app alerts | #9, #18, #20, #33, #34 | Partly done |
| A10 | Mishandling of Exceptional Conditions | Yes: fail closed, never half-written data | #9, #31, #33, #36, #10, #11, #12, #38 | Partly done |

---

## A01 — Broken Access Control

**What it means:** someone can see or change data they should not have access to (another user's records, or anything at all without logging in).

**In Morgana:** there is one local user per database file and no server, so access control means two things: (1) no vault data leaves the session layer unless the vault is **unlocked**, and only the **owner's** rows are ever read or written; (2) other accounts on the same Windows machine cannot read the vault file.

| Rule | Why (what it stops) | Issue | Status |
| --- | --- | --- | --- |
| Every read and write goes through `VaultSessionManager` and throws `VaultLockedException` while locked | Code paths that bypass the lock and read decrypted data | #9 | ✅ |
| No API accepts a foreign `user_id`; the decrypted cache is built only from the owner's rows; `updateEntry`/`deleteEntry` reject ids not in this vault | Reading or modifying entries that are not yours | #9 | ✅ |
| DAO `update` and `deleteById` also filter `AND user_id = ?` | Defense in depth: even a buggy caller cannot touch another user's row | #36 | ✅ |
| Vault database stored in `%APPDATA%\Morgana`, folder readable only by the current Windows user | Other local accounts copying the encrypted file for offline cracking | #12 | ✅ |
| AI code never imports `dao` or `service/crypto`; it only receives `DecryptedEntry` from the session layer | The auditor accidentally becoming a second, unchecked way into the vault | #24 (STRUCTURE.md) | ✅ |

## A02 — Security Misconfiguration

**What it means:** the software is secure only if configured correctly, and the shipped configuration is not (weak defaults, debug features left on, verbose errors, over-privileged accounts).

**In Morgana:** the user should get the secure behaviour without changing any setting, and the release build must not expose internals.

| Rule | Why (what it stops) | Issue | Status |
| --- | --- | --- | --- |
| Secure crypto defaults built in: Argon2id m=64 MiB, t=3, p=1; stored parameters outside safe bounds are rejected, and a master-password change upgrades old parameters to the default | A vault created or tampered with to use cheap, fast-to-crack key derivation | #4, #32 | ✅ |
| Auto-lock on by default after 2 minutes of inactivity | A vault left open on an unattended machine | #10 | ✅ |
| Users see generic error messages; no stack traces or secrets in the UI | Leaking file paths, SQL or key material through error dialogs | #12 | ✅ |
| Release build has no debug flags and no stack traces | Debug features left on in the installer | #22 | ✅ |
| CI runs with a read-only token (`permissions: contents: read`) and does not keep git credentials (`persist-credentials: false`) | A compromised build step pushing code to the repository | #35 | ✅ |

## A03 — Software Supply Chain Failures

**What it means:** your code can be safe while something you depend on is not: a library with a known vulnerability, a hijacked package, a tampered build tool or CI action.

**In Morgana:** the app ships **11 libraries**. It was 47 components before #22: Weka pulled in 33 of them, including unmaintained native code from 2014–2016, and Morgana uses none of those. The build also depends on Maven, Maven plugins and GitHub Actions.

| Rule | Why (what it stops) | Issue | Status |
| --- | --- | --- | --- |
| Every dependency and plugin version pinned in `pom.xml` | Silently picking up a new, possibly compromised version | #1 | ✅ |
| GitHub Actions pinned to full commit SHAs, not tags | A moved or hijacked tag running different code in CI | #35 | ✅ |
| Maven comes from the Maven Wrapper with `distributionSha256Sum` pinned (verified against Apache's published SHA-512) | A tampered Maven download building our app | #35 | ✅ |
| CycloneDX SBOM (`target/bom.json`) generated on every build | Answering "are we affected?" in minutes when a new vulnerability is announced | #35 | ✅ |
| Dependabot: vulnerability alerts, malware alerts, security update PRs, weekly version update PRs | Running a library with a known vulnerability or a malicious release without noticing | #35 | ✅ |
| Every dependency update is reviewed, not only CI-tested; AtlantaFX stays on 2.0.x (2.1.0 needs JavaFX 23) | "Green CI" accepting an incompatible update: tests only cover code that exists | #45 | ✅ |
| `.gitattributes` fixes line endings per file, so wrapper updates show only real changes | A real change hidden inside a fake whole-file diff | #45 | ✅ |
| hashcat and the wordlist downloaded from their official sources; SHA-256 recorded in `tools/training/README` | Training the model with a tampered tool or poisoned data | #6 | ⏳ |
| Weka components Morgana never uses (Swing GUI, clipboard helper, native libraries) are excluded, and `packaging/Package.java` checks that the model still works | Shipping attack surface we don't need | #8, #22 | ✅ |
| The SBOM ships with every release | Users and scanners can check what they run | #22 | ✅ |

## A04 — Cryptographic Failures

**What it means:** sensitive data is not protected by cryptography, or the cryptography is weak or used incorrectly (old algorithms, reused IVs, keys stored next to the data).

**In Morgana:** this is the core of the product. Full design and rationale: [CRYPTO_DESIGN.md](CRYPTO_DESIGN.md).

| Rule | Why (what it stops) | Issue | Status |
| --- | --- | --- | --- |
| Master password → **Argon2id** (memory-hard) → 256-bit KEK, with a random 16-byte salt; the password is never stored | Fast GPU cracking of a stolen database; identical passwords producing identical keys | #4 | ✅ |
| A random 256-bit **DEK** encrypts entries and is stored only **wrapped** by the KEK; no verifier hash is stored | Anything on disk that lets an attacker test password guesses without paying Argon2's cost | #2, #4 | ✅ |
| **AES-256-GCM** with a fresh random 12-byte IV for **every** encrypted field (own IV column) | IV reuse, which breaks GCM; unauthenticated encryption | #3, #4 | ✅ |
| AAD binds each ciphertext to its place: `morgana:v1:entry:<entry_id>\|<field>` for entries, `morgana:v1:dek:<user_id>` for the wrapped DEK; the field label is mandatory | Copying a ciphertext to another row, swapping fields inside a row, or reusing a ciphertext in another context | #32 | ✅ |
| `service_name` is encrypted; only the entry type (`LOGIN`, `CARD`, `API_KEY`, `NOTE`) stays in plaintext | A stolen file revealing which banks and services the user has accounts with | #2, #3 | ✅ |
| No password-derived value is persisted: reuse is detected in memory after unlock; sensitivity is inferred in memory by the auditor | An offline attacker comparing hashes or HMACs to find reused or valuable passwords | #2, #11 | ✅ |
| Keys and secrets live in `byte[]`/`char[]` and are zeroed on lock, timeout and exit, including temporary plaintext copies made while encrypting | Secrets lingering in memory for a memory dump or swap file | #9, #10 | ✅ |
| Code that reads the session's password arrays (the auditor) only reads them: it never changes or wipes them, and a third-party library that wipes its input (zxcvbn4j's `Strength.wipe()`) gets its own copy, wiped afterwards | Scoring silently overwriting every password of the unlocked vault, which an edit-and-save would then encrypt and store for good | #7, #11 | ✅ |
| Copied secrets are cleared from the clipboard after 20 s and kept out of Windows clipboard history and cloud clipboard | Secrets leaking through the shared OS clipboard | #15 | ⏳ |
| Encrypted backups use the same authenticated encryption; nothing is exported in plaintext | Backups becoming the weak copy of the vault | #19 | ✅ |

## A05 — Injection

**What it means:** untrusted text is mixed into a command or query and gets executed as code (SQL injection, OS command injection, script injection).

**In Morgana:** there is no browser page, but there is SQL, an external tool (hashcat, at training time only) and imported files from other password managers.

| Rule | Why (what it stops) | Issue | Status |
| --- | --- | --- | --- |
| All SQL uses `PreparedStatement` with `?` parameters; SQL is never built by string concatenation (tested with an injection-style username) | SQL injection through usernames, service names or any stored text | #5 | ✅ |
| hashcat runs through `ProcessBuilder` with an **argument list**, never one shell command string | A file name or wordlist path being executed as a shell command | #6 | ⏳ |
| No `WebView` in the UI | Bringing HTML/JavaScript injection (and a browser engine) into a desktop app | #12 | ✅ |
| Imported files (Bitwarden, Proton Pass, Chrome, Firefox) are parsed as data only: size limit, malformed rows reported and skipped | A crafted export file breaking the parser or smuggling data into the vault | #38 | ✅ |

## A06 — Insecure Design

**What it means:** the weakness is in the plan, not the code: missing threat modelling, no security requirements, no tests for how an attacker would misuse the feature.

**In Morgana:** security decisions are written down and frozen before code, and each area has one owner.

| Rule | Why (what it stops) | Issue | Status |
| --- | --- | --- | --- |
| Threat model and crypto design written and reviewed before the schema freeze | Discovering design flaws after real data exists | #2 | ✅ |
| Strict layers: UI → services → DAOs; DAOs never do crypto; one AI/Cybersecurity interface (`DecryptedEntry`) | Security logic spread over many places, where one gets it wrong | #24 | ✅ |
| Schema changes are `migration-lock`ed to one owner, append-only, one open migration PR at a time | Conflicting or unreviewed schema changes | WORKFLOW.md | ✅ |
| This OWASP mapping, reviewed by both owners | Categories nobody thought about | #37 | ✅ |
| One **misuse-case** test per applicable category (A01, A03, A04, A07, A08, A10) | Features that work for honest users but fail against an attacker | #21 | ⏳ |

## A07 — Authentication Failures

**What it means:** attackers can log in as someone else: weak passwords allowed, unlimited guessing, sessions that never expire, error messages that reveal which part was wrong.

**In Morgana:** the master password is the only way in, so its strength and the cost of guessing it are everything.

| Rule | Why (what it stops) | Issue | Status |
| --- | --- | --- | --- |
| Argon2id makes every guess expensive (64 MiB of memory per attempt) | Fast online or offline guessing | #4 | ✅ |
| One uniform message ("Invalid credentials") for a wrong username or a wrong password | Learning which part of the login was wrong | #9 | ✅ |
| Changing the master password requires the current password | Someone at an unlocked machine locking the owner out | #9 | ✅ |
| Usernames are unique case-insensitively and never blank (`Alice` = `alice`) | Confusing look-alike accounts in the same database | #34 | ✅ |
| Auto-lock after 2 minutes of inactivity; lock on exit | An unlocked session staying open forever | #10 | ✅ |
| Master password at vault creation: at least 12 characters and a zxcvbn score of 3 or more | A strong vault protected by a weak password | #13 | ✅ |
| Increasing delay after 3 failed unlocks | Guessing at the unlock screen | #13 | ✅ |
| Ask for the master password again before export, with the same growing delay after 3 wrong attempts | Someone at an unlocked machine exporting the whole vault | #13, #69 | ✅ |
| A changed master password follows the same policy as a new one | Weakening the vault after it was created | #69 | ✅ |

## A08 — Software or Data Integrity Failures

**What it means:** code or data is trusted without checking that it is the original: unsigned updates, tampered files, and especially **deserializing** untrusted data (Java deserialization can run attacker code).

**In Morgana:** the AI model is a Java-serialized Weka file, backups are files the user may receive from elsewhere, and installers are downloaded.

| Rule | Why (what it stops) | Issue | Status |
| --- | --- | --- | --- |
| Record the SHA-256 of `auditor.model` when it is trained | Knowing which exact model file is the genuine one | #8, #58 | ✅ |
| Load the model only from the classpath, verify its SHA-256, and deserialize with an `ObjectInputFilter` allow-list (`weka.*`, `java.*`) | A replaced model file running attacker code during Java deserialization | #11 | ✅ |
| Backups: verify the GCM tag **before** parsing anything; no Java deserialization in the backup format | A crafted backup file attacking the importer | #19 | ✅ |
| Publish SHA-256 checksums of the installers | Users running a modified installer | #22 | ✅ |
| JavaFX loads its native libraries from the install folder, not from a copy in the user's home folder | Another program replacing a native library that Morgana loads | #22 | ✅ |
| Ciphertexts are authenticated (GCM + AAD), so any modified byte in the database is detected | Silent tampering with stored entries | #4, #32 | ✅ |

## A09 — Security Logging and Alerting Failures

**What it means:** attacks happen but nobody notices: important events are not logged, logs contain secrets, or nobody is alerted.

**In Morgana:** there is no security team, so "alerting" means telling the user in the app.

| Rule | Why (what it stops) | Issue | Status |
| --- | --- | --- | --- |
| Security events recorded: vault created, unlock, `UNLOCK_FAILED`, lock, entry create/update/delete, master password changed, `TAMPER_DETECTED` | Guessing attempts or tampering leaving no trace | #9 | ✅ |
| Audit timestamps read in UTC; an index on `(user_id, created_at)` for the newest-first view | Wrong event times (9 hours off in Tokyo) and a slow viewer | #33, #34 | ✅ |
| Audit history survives entry deletion (`entry_id` set to NULL, row kept) | Deleting an entry erasing the evidence | #3 | ✅ |
| `event_type` comes from a fixed enum, never free text; `IMPORT` added for #38 | Secrets or attacker-controlled text ending up in the log | #18 | ✅ |
| Passwords and per-entry feature values are never logged | The log becoming a second, unencrypted copy of the secrets | #11 | ✅ |
| The app shows "N failed unlocks since your last unlock" and tamper alerts | Logging events that nobody ever sees | #18, #20 | ✅ |

## A10 — Mishandling of Exceptional Conditions

**What it means:** the software behaves insecurely when something goes wrong: it "fails open" (skips a check), leaves half-written data, or shows internal details in errors. New in the 2025 list.

**In Morgana:** every failure must end in a **locked vault with no partial plaintext** and **no half-written rows**.

| Rule | Why (what it stops) | Issue | Status |
| --- | --- | --- | --- |
| Any `AEADBadTagException` while unlocking: record `TAMPER_DETECTED`, wipe everything decrypted so far, stay locked, never return partial results | Showing some entries from a tampered vault, or silently skipping the bad one | #9 | ✅ |
| Entry insert is one transaction: reserve the id, encrypt with it, write it explicitly, commit; any failure rolls back | Rows whose AAD id does not match their stored id, which could never be decrypted | #31 | ✅ |
| Each migration runs in one transaction | A schema left half-upgraded after a crash | #3, #34 | ✅ |
| A `NULL` timestamp is a clear data-integrity error, not a `NullPointerException` | Corruption surfacing as a confusing crash far from the cause | #33 | ✅ |
| `lock()` always wipes, even if writing its audit event fails | An audit problem keeping the vault unlocked | #9 | ✅ |
| An unknown `category` value on disk raises a checked data-integrity error | Tampered data crashing the app with an unchecked exception | #36 | ✅ |
| The auto-lock timer survives any exception in a tick (and locks if one happens) | Auto-lock silently stopping forever: fail-open | #10 | ✅ |
| Global uncaught-exception handler (default thread and JavaFX thread) locks the vault and shows a generic message | A crash leaving secrets in memory or showing a stack trace | #12 | ✅ |
| If the AI model fails to load or verify: the auditor returns no classifier and the vault stays fully usable; the dashboard (#16) shows "audit unavailable" | The optional AI feature taking the whole app down | #11 | ✅ |
| Import: a fatal error writes nothing | A half-imported vault | #38 | ✅ |

---

## Out of Scope (and why)

| Item | Why it is out of scope |
| --- | --- |
| **Multi-factor authentication / hardware keys** | Morgana is offline with no server to verify a second factor. A TOTP secret or key file stored on the same disk as the vault adds little against the main threat (a stolen database file), which is handled by Argon2id and the master-password policy. |
| **Browser extension and autofill** | Decided at the start of the project: an extension adds a large attack surface (page injection, messaging between browser and app, look-alike sites). Morgana uses copy with a 20-second clipboard clear instead (#15). |
| **Cloud sync, sharing, multi-user vaults** | No server, so the server-side access control problems in A01/A07 do not exist. Each database file has one owner. |
| **Breach-database lookups** | Would require network calls at runtime; Morgana makes none. |
| **Web-only risks (XSS, CSRF, SSRF)** | There is no web page and no server. Banning `WebView` (A05) keeps it that way. |
| **Malware running as the user, or with admin rights** | It can read memory while the vault is unlocked; we limit the window (auto-lock, wiping) but cannot prevent it. Accepted residual risk, see THREAT_MODEL.md §3.2. |
| **Rollback to an older copy of the database file** | Not detectable offline without an external anchor. Accepted risk, see CRYPTO_DESIGN.md Decision 1 and THREAT_MODEL.md §3.1. |

## Keeping This File Up To Date

- When an issue in this file is merged, change its status to ✅ in the same PR (WORKFLOW.md rule 7).
- A new security-relevant rule gets a row here, in the category it protects against, with its issue number.
- The security test suite (#21) has one misuse-case test per applicable category and names the category in the test.
