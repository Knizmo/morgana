# Morgana — Project Overview

## Summary

**Morgana** is an offline desktop password and secret vault built with Java 21 and JavaFX 21. It stores credentials locally in an encrypted SQLite database and includes an offline **AI Security Auditor** that flags weak, reused and aging passwords and ranks what to fix first. Nothing is sent to a server: encryption, decryption and AI scoring all run on the user's machine.

## Problem Statement

People reuse passwords and pick ones that look strong but crack in seconds (keyboard walks, leetspeak, dictionary words with a digit on the end). Cloud password managers solve storage but require trusting a third party, and rule-based strength meters ("8 characters, one symbol") misjudge real crackability. Morgana aims to:

1. Keep secrets local, encrypted with modern authenticated encryption, with no plaintext key material on disk.
2. Judge password strength by how real cracking attacks perform, not by character-class rules.
3. Turn that judgement into a short, ranked to-do list the user can act on.

## Zero-Knowledge as a Design Principle

In Morgana, *zero-knowledge* is a design principle rather than a server guarantee (there is no server): **the app never stores the master password or any key in plaintext.** Only ciphertext and KDF metadata (salt, Argon2id parameters, wrapped DEK) reach the disk. Keys exist only in memory while the vault is unlocked and are zeroed on lock, timeout and exit.

## MVP Scope

### In scope

- Single local user vault per database file
- Vault creation and unlock with a master password (Argon2id → KEK → wrapped DEK)
- Per-field AES-256-GCM encryption, a fresh IV per ciphertext, each ciphertext bound to its entry and field through AAD
- Vault Manager: list, live search, add, edit, delete, reveal, copy
- Clipboard auto-clear (20 s), inactivity auto-lock (2 min), explicit memory wiping
- AI Security Auditor: feature extraction, Weka Random Forest classification (CRITICAL / WEAK / MODERATE / STRONG), in-memory reuse detection, ranked remediation queue
- Security Health Dashboard and audit-log viewer
- Password generator
- Encrypted backup export / import
- Import from other password managers (Bitwarden, Proton Pass, Chrome, Firefox exports)
- Audit logging of security-relevant events
- Standalone bundle via `jlink` / `jpackage`

### Out of scope

- Cloud sync, multi-device, sharing or multi-user vaults
- Browser extensions and autofill
- Mobile clients
- Breach-database lookups or any network calls at runtime
- Hardware keys / 2FA for unlock
- Shipping hashcat, wordlists or training data (training is dev-time only)

## Architecture Overview

Morgana uses a strict four-layer architecture:

```text
com.morgana
├── ui        JavaFX FXML views, controllers, CSS, background Task workers
├── service   VaultSessionManager, CryptoService, AuditService, SecurityAuditorService
├── dao       JDBC Data Access Objects (UserDao, VaultEntryDao, AuditLogDao)
└── model     Domain records: EncryptedEntry (persisted) vs DecryptedEntry (transient)
```

- **UI** never talks to DAOs; it calls services on background `Task` threads.
- **DAOs** only move ciphertext bytes; they never encrypt or decrypt.
- **Crypto and session services** own all key material.
- **SecurityAuditorService** (AI) consumes `DecryptedEntry` records from the session layer and never touches keys, crypto or DAOs. See [STRUCTURE.md](STRUCTURE.md#aicybersecurity-interface).

### Security & Cryptography Design

1. **KEK:** Argon2id (Bouncy Castle) derives a 256-bit Key Encryption Key from the master password and a random 16-byte salt. The password is never stored.
2. **DEK:** A random 256-bit Data Encryption Key encrypts entries. It is stored only wrapped by the KEK, so changing the master password re-wraps the DEK without re-encrypting the vault.
3. **Authenticated encryption:** `AES/GCM/NoPadding`, 128-bit tag, a separate random 96-bit IV for every ciphertext (each field has its own IV column). The AAD binds every ciphertext to its place: `morgana:v1:entry:<entry_id>|<field>` for entry fields and `morgana:v1:dek:<user_id>` for the wrapped DEK, so ciphertexts cannot be moved between rows, swapped between fields or reused in another context. Tampering raises `AEADBadTagException`, and the vault fails closed (stays locked, records `TAMPER_DETECTED`).
4. **Memory hygiene:** keys and secrets live in `byte[]` / `char[]` and are zeroed with `Arrays.fill` on lock, timeout and exit.

Design decisions frozen in issue #2 ([CRYPTO_DESIGN.md](CRYPTO_DESIGN.md)):

- No `verifier_hash`: a successful DEK unwrap (GCM tag check) proves the password.
- No blind HMAC column: password reuse is detected **in memory** after unlock, so no password-derived value is persisted.
- `service_name` is encrypted; only the entry type (`category`: `LOGIN`, `CARD`, `API_KEY`, `NOTE`) is stored in plaintext.
- Service **sensitivity** (Banking > Social > Entertainment) is not stored: the auditor infers it in memory from the decrypted service name.

### Security Baseline: OWASP Top 10:2025

Morgana uses the [OWASP Top 10:2025](https://top10.owasp.org/2025/) as its security checklist. [OWASP_TOP10.md](OWASP_TOP10.md) maps each category (A01–A10) to Morgana, lists every rule we follow against it with the issue that enforces it, and explains what is out of scope (MFA, browser autofill, sync).

### AI Security Auditor

- **Features** (`FeatureExtractor`, shared by training and runtime): length, character-class counts and transitions, Shannon entropy, zxcvbn4j guess estimate (log10). Levenshtein similarity to the username and service name is computed by the same class but used by the auditor as a penalty, not by the model (the training data has no usernames).
- **Classifier:** Weka Random Forest → CRITICAL / WEAK / MODERATE / STRONG.
- **Risk ranking:** class + in-memory reuse count + password age (from `passwordChangedAt`, which only moves when the password itself changes) + service sensitivity weight inferred in memory (e.g. Banking > Social > Entertainment).

### Training Pipeline (dev-time only)

Labels come from real hashcat cracking tiers, not from zxcvbn, so the model does not just relearn zxcvbn:

| Tier | Attack | Label |
| --- | --- | --- |
| 1 | Dictionary only (`-a 0`) | `CRITICAL` |
| 2 | Dictionary + `best64.rule` | `WEAK` |
| 3 | Heavier rules or masks (`-a 3`) | `MODERATE` |
| — | Survives all tiers within the budget | `STRONG` |

A public wordlist is split into an attack dictionary and a held-out test set; the test set is hashed locally (MD5, `hashcat -m 0`). Generated passphrases and random passwords balance the STRONG class. The model is evaluated against a zxcvbn-only baseline (docs/AI_EVALUATION.md). Only the pipeline scripts and the trained `.model` are committed; never wordlists, hashes or potfiles.

### Database (SQLite, schema V2)

| Table | Purpose |
| --- | --- |
| `users` | Username (unique case-insensitively, never blank), KDF salt, Argon2id parameters, wrapped DEK and its IV |
| `vault_entries` | `service_name_enc`, `username_enc`, `password_enc` and optional `notes_enc`, each with its own 12-byte IV column; plaintext `category`; `created_at`, `updated_at`, `password_changed_at` |
| `audit_logs` | Event type, optional risk score snapshot, optional entry reference (kept as NULL when the entry is deleted), timestamp |

All timestamps are stored and read as UTC.

The authoritative schema is `src/main/resources/db/migration/` (owned by Yushi5058, see [WORKFLOW.md](WORKFLOW.md#database-migration-lock-policy)).

## Tech Stack

| Concern | Choice |
| --- | --- |
| Language | Java 21 (LTS) |
| UI | JavaFX 21, FXML, AtlantaFX |
| Database | SQLite (`sqlite-jdbc`), JDBC DAOs, HikariCP |
| Crypto | `javax.crypto` AES-256-GCM, Bouncy Castle (`bcprov-jdk18on`) Argon2id |
| Password analysis | zxcvbn4j, Weka (`weka-stable`) |
| Training labels | hashcat (dev-time only, not shipped) |
| Build / tests | Maven (via the checksum-pinned Maven Wrapper), JUnit 5 |
| CI / supply chain | GitHub Actions (`./mvnw verify` on every PR), Dependabot, CycloneDX SBOM |
| Packaging | `jlink` / `jpackage` |
