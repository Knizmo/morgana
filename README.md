# Morgana

**Morgana** is a zero-knowledge desktop password and secret vault built with **Java**, **JavaFX**, and **JDBC**, featuring an offline **AI Security Auditor** that detects weak password patterns, credential reuse, and prioritized security risks.

---

## Overview

Morgana combines industry-standard authenticated encryption with lightweight machine learning to help users store sensitive credentials locally without relying on third-party cloud servers. All cryptographic operations and AI audits run locally on the user's machine. Here, *zero-knowledge* is a design principle rather than a server guarantee: Morgana never stores the master password or any key in plaintext, so only ciphertext and KDF metadata reach the disk.

### Key Features
* **Zero-Knowledge Encryption:** Two-tier key hierarchy using **Argon2id** for master key derivation and **AES-256-GCM** for per-entry authenticated encryption.
* **AI Security Auditor:** Evaluates real-world crackability using `zxcvbn4j` pattern matching combined with a **Weka** classifier trained on breached password structures (keyboard walks, leetspeak, dictionary mutations, and personal info overlap), with labels produced by real **hashcat** cracking runs (see [Training Pipeline](#training-pipeline)).
* **Blind Reuse Detection:** Identifies duplicate passwords across accounts using keyed **HMAC-SHA256** blind indexes—never exposing plaintext to the database.
* **Smart Remediation Queue:** Ranks vulnerable accounts by crack time, reuse count, password age, and category sensitivity.
* **Desktop Security Hygiene:** Includes an automatic clipboard-clear timer (20s), inactivity auto-lock (2m), and explicit in-memory key wiping (`char[]` / `byte[]` zeroing).
* **Audit Logging & Health Dashboard:** Interactive JavaFX charts visualizing vault health, risk trends, and access history.

---

## System Architecture

Morgana follows a strict four-layer architecture to isolate cryptography, AI inference, persistence, and UI rendering:

```text
com.morgana
├── ui          # JavaFX FXML views, controllers, CSS, and background Task workers
├── service     # VaultSessionManager, CryptoService, SecurityAuditorService
├── dao         # JDBC Data Access Objects (UserDao, VaultEntryDao, AuditLogDao)
└── model       # Domain records separating EncryptedEntry from transient DecryptedEntry

```

---

## Security & Cryptography Design

1. **Master Key Derivation (KEK):**
The master password is never stored. On vault creation, Morgana generates a random 16-byte salt and derives a 256-bit **Key Encryption Key (KEK)** using **Argon2id** (via Bouncy Castle).
2. **Data Encryption Key (DEK):**
A randomly generated 256-bit **DEK** encrypts individual vault entries. The DEK itself is wrapped (encrypted) by the KEK, allowing master password changes without re-encrypting the entire database.
3. **Per-Entry Authenticated Encryption:**
Every credential is encrypted with `AES/GCM/NoPadding`, a unique **96-bit (12-byte) IV**, and a **128-bit authentication tag**. Any tampering with the database file triggers an `AEADBadTagException` on decryption.
4. **Memory Hygiene:**
Active keys and decrypted secrets are held in mutable `byte[]` and `char[]` arrays and overwritten with zeros (`Arrays.fill`) upon vault lock, timeout, or application exit.

---

## AI Security Auditor

Rather than relying on rigid regex rules, Morgana's auditor scores each credential across three dimensions:

* **Feature Extraction:** Password length, Shannon entropy, character-class transitions, `zxcvbn` guess complexity, and Levenshtein similarity to the stored username or service name.
* **ML Classification:** A lightweight Decision Tree / Random Forest model (Weka) classifies entries into `CRITICAL`, `WEAK`, `MODERATE`, or `STRONG`.
* **Risk Prioritization:** Combines the ML classification, blind HMAC reuse count, password age, and service category (e.g., *Banking* > *Social* > *Entertainment*) into an actionable remediation list.

---

## Training Pipeline

The classifier is trained offline, at development time only. Labels come from real cracking runs rather than from zxcvbn, so the model does not simply relearn zxcvbn's scores.

1. **Split:** Randomly split a public wordlist (e.g., RockYou) into an *attack dictionary* and a held-out *test set*. Never attack the list you test on, or everything cracks instantly.
2. **Hash:** Hash the test set yourself (MD5, `hashcat -m 0`). No real users' hashes are ever used.
3. **Crack in tiers** with hashcat, within a fixed time budget documented in the script. The tier that cracks a password sets its label:

| Tier | Attack | Label |
| --- | --- | --- |
| 1 | Dictionary only (`-a 0`) | `CRITICAL` |
| 2 | Dictionary + `best64.rule` | `WEAK` |
| 3 | Heavier rules or masks (`-a 3`) | `MODERATE` |
| — | Survives all tiers within the budget | `STRONG` |

   `STRONG` means "resisted these attacks on this machine", not "uncrackable".
4. **Balance:** Leaks contain almost no strong passwords, so add generated passphrases and random 16-character passwords as extra `STRONG` samples.
5. **Export & train:** Write `password, tier` to CSV, extract the features listed above, and train the Weka Random Forest.
6. **Evaluate:** Report accuracy and a confusion matrix on the held-out set, compared against a zxcvbn-score-only baseline.
7. **Ship only the model:** Commit the pipeline script and the trained `.model` file, never the wordlists or hashes.

hashcat alone covers all tiers. John the Ripper (incremental mode on a small sample) is an optional cross-check.

---

## Database Schema (JDBC / SQLite)

Morgana uses **SQLite** with **HikariCP** connection pooling and parameterized JDBC prepared statements.

| Table | Key Columns | Purpose |
| --- | --- | --- |
| **`users`** | `user_id`, `username`, `kdf_salt`, `argon2_params`, `encrypted_dek`, `dek_iv`, `verifier_hash` | Stores KDF metadata, authentication verifier, and wrapped DEK. |
| **`vault_entries`** | `entry_id`, `user_id` (FK), `service_name`, `username_enc`, `password_enc`, `iv`, `blind_pwd_hmac`, `category`, `updated_at` | Stores AES-GCM ciphertext, per-row IVs, and blind HMACs for reuse detection. |
| **`audit_logs`** | `log_id`, `user_id` (FK), `event_type`, `risk_score_snapshot`, `timestamp` | Records unlock, decrypt, export, and audit events for historical tracking. |

---

## Tech Stack

* **Language:** Java 21+ (LTS)
* **UI Framework:** JavaFX 21+ (FXML + AtlantaFX / MaterialFX styling)
* **Database:** SQLite (`sqlite-jdbc`) + HikariCP
* **Cryptography:** `javax.crypto` (AES-256-GCM) + Bouncy Castle (`bcprov-jdk18on` for Argon2id)
* **AI / Password Analysis:** `zxcvbn4j` + Weka (`weka-stable`); hashcat for training labels (dev-time only, not shipped)
* **Build Tool:** Maven

---

## 4-Week Development Roadmap

* **Week 1 — Database & Cryptography Engine:**
Set up the SQLite schema, HikariCP pool, JDBC DAOs, and `CryptoService` (Argon2id + AES-256-GCM + blind HMAC). Verify tamper detection with JUnit tests.
* **Week 2 — AI Security Auditor:**
Build the password feature extractor, run the hashcat labeling pipeline (see [Training Pipeline](#training-pipeline)), train/integrate the Weka classifier, and implement the risk-ranking formula.
* **Week 3 — JavaFX Desktop Interface:**
Create the Login/Unlock screen, split-pane Vault Manager (`TableView`, live search, detail drawer), and Security Health Dashboard (`PieChart`, remediation queue). Run all crypto/DB operations on background `Task` threads and add clipboard/auto-lock timers.
* **Week 4 — Hardening, Testing & Packaging:**
Add the password generator, encrypted backup export, and audit log viewer. Package Morgana as a standalone desktop bundle using `jlink` / `jpackage`.

---

## Getting Started

### Prerequisites

* JDK 21 or higher
* Maven 3.9+

### Build & Run

```bash
git clone [https://github.com/your-username/morgana.git](https://github.com/your-username/morgana.git)
cd morgana
mvn clean javafx:run

```

### Run Tests

```bash
mvn test

```

```

<ElicitationsGroup message="Ready to start building Morgana?">
  <Elicitation label="Generate the Maven pom.xml with all Morgana dependencies" query="Generate a complete Maven pom.xml for the Morgana project using Java 21, JavaFX, SQLite, HikariCP, Bouncy Castle, zxcvbn4j, and Weka."/>
  <Elicitation label="Write the CryptoService class for Morgana" query="Write the complete Java CryptoService class for Morgana implementing Argon2id key derivation (Bouncy Castle), AES-256-GCM encryption/decryption, and HMAC-SHA256 blind indexing."/>
  <Elicitation label="Create the SQLite schema and JDBC DAO classes" query="Generate the SQLite DDL schema and JDBC DAO classes with HikariCP for Morgana's users, vault_entries, and audit_logs tables."/>
</ElicitationsGroup>

```
