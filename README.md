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
* **Security Health Dashboard:** An overall health score from 0 to 100, a chart of password strength, and a "Fix these first" list of weak, reused and old passwords.
* **Encrypted Backup:** Exports the vault to one encrypted file and adds it back later. The master password can be changed at any time.
* **Import:** Brings passwords over from Bitwarden, Proton Pass, Chrome or Firefox exports, with a preview before anything is saved.
* **Audit Log:** A history of vault access and changes that you can filter, a chart of the health score over time, and a warning about failed unlocks or tampering.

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
* git
* hashcat (only needed to regenerate training labels for the AI model; not needed to build or run the app)

Maven does not need to be installed. The repository includes the **Maven Wrapper** (`mvnw` / `mvnw.cmd`): it downloads the Maven version pinned in `.mvn/wrapper/maven-wrapper.properties` on first use and refuses to run it unless its SHA-256 matches the one pinned there.

* **Windows:** use `.\mvnw.cmd` (PowerShell or cmd). Don't use `./mvnw` in Git Bash: Git Bash has no `unzip`, so the script downloads the `.tar.gz` build instead, whose checksum doesn't match and is rejected.
* **Linux / macOS:** use `./mvnw`. It needs `unzip` (`sudo apt install unzip` if it's missing).

#### Installing on Windows

1. **JDK 21:** `winget install --id EclipseAdoptium.Temurin.21.JDK -e` (Eclipse Temurin, added to PATH automatically).
2. Restart your terminal **and VS Code**, then check:

   ```powershell
   java -version   # 21.x
   .\mvnw.cmd -v   # Apache Maven 3.x, running on Java 21
   ```

The first build downloads Maven and all dependencies and can take a few minutes.

### Build & Run

```bash
git clone https://github.com/Knizmo/morgana.git
cd morgana
./mvnw clean javafx:run      # Windows: .\mvnw.cmd clean javafx:run
```

The vault is stored in `%APPDATA%\Morgana` on Windows and `~/.morgana` on Linux and macOS, in a folder only your user account can open.

### Run Tests

```bash
./mvnw verify                # Windows: .\mvnw.cmd verify
```

`verify` compiles, runs all tests and writes the SBOM (the list of every library Morgana ships) to `target/bom.json`. GitHub Actions runs the same command on every pull request.

### Release

One command builds the installer for the system it runs on. It needs only JDK 21:

```bash
java packaging/Package.java
```

It runs all tests, checks that the AI model works with the files that will ship, and writes the result to `target/release`:

| File | What it is |
| --- | --- |
| `Morgana-<version>.msi` | Windows installer |
| `morgana_<version>_amd64.deb` | Installer for Ubuntu, Debian and similar. Building it needs `sudo apt install fakeroot binutils` |
| `Morgana-<version>-linux-amd64.tar.gz` | Any other Linux, such as Arch, CachyOS or Fedora |
| `Morgana-<version>-<system>-sbom.json` | The list of every library in the app |
| `SHA256SUMS-<system>.txt` | Checksums of the files above |

The installers include their own Java, so users don't need to install anything else. A Windows installer can only be built on Windows, and a Linux one on Linux.

If Maven stops with `PKIX path building failed` on Windows, an antivirus is probably replacing website certificates. Make Java use the certificates Windows trusts, then try again: `$env:MAVEN_OPTS = "-Djavax.net.ssl.trustStoreType=Windows-ROOT"`.

#### Install

- **Windows:** open the `.msi`. It isn't signed, so Windows SmartScreen shows a warning ("Unknown publisher").
- **Ubuntu / Debian:** `sudo apt install ./morgana_<version>_amd64.deb`, then open Morgana from the menu. It needs a desktop; on a system without one, use the `.tar.gz`.
- **Other Linux:** unpack the `.tar.gz` and install it. Morgana then appears in the applications menu. To remove it, run `sudo /opt/morgana/install.sh --uninstall`; your vault is kept.

  ```bash
  tar -xzf Morgana-<version>-linux-amd64.tar.gz
  sudo ./Morgana/install.sh
  ```

  To try it without installing, run `./Morgana/bin/Morgana`.

To check a downloaded file first, compare its checksum with the one in `SHA256SUMS-<system>.txt`:

```bash
sha256sum morgana_0.1.0_amd64.deb                          # Linux
(Get-FileHash .\Morgana-0.1.0.msi).Hash.ToLower()          # Windows (PowerShell)
```

#### Release checklist

- [ ] `main` is up to date and CI is green
- [ ] The version in `pom.xml` is new and has no `-SNAPSHOT`
- [ ] `Package.java` finishes without errors on Windows and on Linux
- [ ] On each system, if possible on a PC without Java: install, create a vault, lock, unlock, open Security Health
- [ ] Installing over the previous version keeps the vault, and uninstalling doesn't delete it
- [ ] A GitHub release `v<version>` contains all the files from both systems

---

## Contributing

All work happens on feature branches with pull requests to `main`; see [docs/WORKFLOW.md](docs/WORKFLOW.md). Tasks are tracked as GitHub issues grouped into four weekly milestones.
