# Morgana

**Morgana** is a zero-knowledge desktop password and secret vault built with **Java 21**, **JavaFX 21**, and **JDBC/SQLite**, featuring an offline **AI Security Auditor** that detects weak password patterns, credential reuse, and prioritized security risks.

---

## Overview

Morgana combines industry-standard authenticated encryption with lightweight machine learning to help users store sensitive credentials locally without relying on third-party cloud servers. All cryptographic operations and AI audits run locally on the user's machine. Here, *zero-knowledge* is a design principle rather than a server guarantee: Morgana never stores the master password or any key in plaintext, so only ciphertext and KDF metadata reach the disk.

### Key Features

* **Zero-Knowledge Encryption:** Two-tier key hierarchy using **Argon2id** (KEK) and a wrapped random DEK, with **AES-256-GCM** per-ciphertext authenticated encryption (fresh IV each time, `entry_id` bound as AAD).
* **AI Security Auditor:** Scores real-world crackability with `zxcvbn4j` features and a **Weka** Random Forest trained on labels from real **hashcat** cracking runs.
* **In-Memory Reuse Detection:** Finds passwords reused across accounts after unlock, without persisting any password-derived value.
* **Smart Remediation Queue:** Ranks vulnerable accounts by predicted strength, reuse count, password age, and category sensitivity.
* **Desktop Security Hygiene:** Clipboard auto-clear (20 s), inactivity auto-lock (2 min), and explicit `char[]` / `byte[]` key wiping.
* **Audit Logging & Health Dashboard:** JavaFX charts for vault health, risk trends, and access history.

### Architecture

```text
com.morgana
├── ui        JavaFX FXML views, controllers, CSS, background Task workers
├── service   VaultSessionManager, CryptoService, AuditService, SecurityAuditorService
├── dao       JDBC Data Access Objects (UserDao, VaultEntryDao, AuditLogDao)
└── model     Domain records: EncryptedEntry (persisted) vs DecryptedEntry (transient)
```

### Tech Stack

Java 21 · JavaFX 21 (FXML + AtlantaFX) · SQLite (`sqlite-jdbc`) + HikariCP · `javax.crypto` AES-256-GCM · Bouncy Castle Argon2id · zxcvbn4j · Weka · Maven · JUnit 5 · hashcat (training labels only, not shipped)

---

## Documentation

* [docs/OVERVIEW.md](docs/OVERVIEW.md): problem statement, MVP scope, architecture, security and AI design
* [docs/STRUCTURE.md](docs/STRUCTURE.md): folder tree, ownership map, and the AI/Cybersecurity interface
* [docs/WORKFLOW.md](docs/WORKFLOW.md): roles, branching and PR rules, migration lock policy, execution roadmap

---

## Getting Started

### Prerequisites

* JDK 21 or higher
* Maven 3.9+
* git
* hashcat (only needed to regenerate training labels for the AI model; not needed to build or run the app)

#### Installing on Windows

1. **JDK 21:** `winget install --id EclipseAdoptium.Temurin.21.JDK -e` (Eclipse Temurin, added to PATH automatically).
2. **Maven 3.9+:** winget has no Maven package. Download the binary zip from [maven.apache.org/download.cgi](https://maven.apache.org/download.cgi), verify its SHA-512 checksum (`Get-FileHash <zip> -Algorithm SHA512`) against the one published there, unzip it (e.g. to `%USERPROFILE%\tools`), and add its `bin` folder to your user PATH.
3. Restart your terminal **and VS Code**, then check:

   ```powershell
   java -version   # 21.x
   mvn -version    # 3.9.x, running on Java 21
   ```

The first build downloads all dependencies and can take a few minutes.

### Build & Run

```bash
git clone https://github.com/Knizmo/morgana.git
cd morgana
mvn clean javafx:run
```

### Run Tests

```bash
mvn test
```

---

## Contributing

All work happens on feature branches with pull requests to `main`; see [docs/WORKFLOW.md](docs/WORKFLOW.md). Tasks are tracked as GitHub issues grouped into four weekly milestones.
