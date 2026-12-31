# Repository Structure & Ownership

Every path has exactly one owner. A branch only edits files in its owner's paths; if you need a change in the other person's area, open an issue for them instead of editing it.

- **Yushi5058 — Cybersecurity** (`area-cybersec`)
- **Knizmo — AI** (`area-ai`), also owns shared build/docs files and merges all PRs

## Folder Tree

```text
morgana/
├── pom.xml                                   Knizmo   (shared; dependency changes via PR labeled `build`)
├── mvnw, mvnw.cmd                            Knizmo   Maven Wrapper scripts (Linux/Mac, Windows)
├── .mvn/wrapper/maven-wrapper.properties     Knizmo   Maven version + pinned SHA-256
├── .github/
│   ├── workflows/ci.yml                      Knizmo   CI: ./mvnw verify on every PR (TZ=Asia/Tokyo)
│   └── dependabot.yml                        Knizmo   weekly Maven + GitHub Actions update PRs
├── .gitignore                                Knizmo   (shared)
├── .gitattributes                            Knizmo   line endings per file type (LF / CRLF / binary)
├── README.md                                 Knizmo   (shared)
├── packaging/                                Knizmo   jlink / jpackage scripts and resources
├── docs/
│   ├── OVERVIEW.md                           Knizmo
│   ├── STRUCTURE.md                          Knizmo
│   ├── WORKFLOW.md                           Knizmo
│   ├── AI_EVALUATION.md                      Knizmo
│   ├── OWASP_TOP10.md                        Knizmo   OWASP Top 10:2025 mapping (rules → issues)
│   ├── CRYPTO_DESIGN.md                      Yushi5058
│   └── THREAT_MODEL.md                       Yushi5058
├── tools/
│   └── training/                             Knizmo   hashcat labeling + Weka training (dev-time only)
│       └── data/                             (git-ignored: wordlists, hashes, potfiles, CSVs)
└── src/
    ├── main/
    │   ├── java/com/morgana/
    │   │   ├── MorganaApp.java               Knizmo   JavaFX entry point (shared app shell): opens the database, session and auto-lock
    │   │   ├── AppFolder.java                Knizmo   private data folder (%APPDATA%\Morgana)
    │   │   ├── model/                        Yushi5058  User, EncryptedEntry, DecryptedEntry, AuditEvent
    │   │   ├── dao/                          Yushi5058  UserDao, VaultEntryDao, AuditLogDao, DataSource
    │   │   ├── service/
    │   │   │   ├── crypto/                   Yushi5058  CryptoService (Argon2id, DEK wrap, AES-GCM)
    │   │   │   ├── session/                  Yushi5058  VaultSessionManager, auto-lock, memory wiping, clipboard, password generator, backup
    │   │   │   ├── audit/                    Yushi5058  AuditService (event logging, read-only query API)
    │   │   │   ├── auditor/                  Knizmo     SecurityAuditorService, FeatureExtractor, NgramModel, PasswordFeatures, WekaPasswordClassifier
│   │   │   └── importer/                 Knizmo     Bitwarden / Proton Pass / Chrome / Firefox import parsers (#38)
    │   │   └── ui/
    │   │       ├── common/                   Knizmo     Navigator, Route, ShellController, BackgroundTasks, CrashHandler (shared shell)
    │   │       ├── auth/                     Yushi5058  Unlock / create-vault screen
    │   │       ├── vault/                    Yushi5058  Vault Manager
    │   │       ├── dashboard/                Knizmo     Security Health Dashboard
    │   │       ├── auditlog/                 Knizmo     Audit log viewer
    │   │       ├── settings/                 Knizmo     Settings: encrypted backup, master password change
│   │       └── importer/                 Knizmo     Import wizard: file chooser, preview, confirm (#38)
    │   └── resources/
    │       ├── db/migration/                 Yushi5058  versioned SQL migrations (migration-lock)
    │       ├── models/                       Knizmo     trained Weka model (auditor.model), letter-pattern table (ngrams.bin)
    │       └── com/morgana/ui/<area>/        same owner as the matching ui/<area> package (FXML, CSS)
    └── test/java/com/morgana/                mirrors the owner of the code under test
```

`src/test` follows the same map: tests for `service/crypto` belong to Yushi5058, tests for `service/auditor` to Knizmo, and so on.

## Ownership Summary

| Owner | Paths |
| --- | --- |
| Yushi5058 (Cybersecurity) | `service/crypto`, `service/session`, `service/audit`, `dao`, `model`, `ui/auth`, `ui/vault`, `resources/db`, `docs/CRYPTO_DESIGN.md`, `docs/THREAT_MODEL.md` |
| Knizmo (AI) | `service/auditor`, `service/importer`, `ui/dashboard`, `ui/auditlog`, `ui/settings`, `ui/importer`, `resources/models`, `tools/training`, `docs/AI_EVALUATION.md`, `docs/OWASP_TOP10.md` |
| Knizmo (shared) | `pom.xml`, `mvnw`, `mvnw.cmd`, `.mvn/`, `.github/`, `.gitignore`, `.gitattributes`, `packaging/`, `README.md`, `docs/OVERVIEW.md`, `docs/STRUCTURE.md`, `docs/WORKFLOW.md`, `MorganaApp.java`, `AppFolder.java`, `ui/common` |

## Adding a Screen

The shell (`ui/common`) already has a route for every screen and shows a "Coming soon" placeholder until the screen's FXML file exists. To add one, create the file at the path its route expects; nothing in `ui/common` has to change.

| Route | FXML file under `resources/com/morgana/ui/` | Issue |
| --- | --- | --- |
| `UNLOCK` | `auth/unlock.fxml` | #13 |
| `VAULT` | `vault/vault.fxml` | #14 |
| `DASHBOARD` | `dashboard/dashboard.fxml` | #16 |
| `AUDIT_LOG` | `auditlog/audit-log.fxml` | #20 |
| `SETTINGS` | `settings/settings.fxml` | #69 |
| `IMPORT` | `importer/import.fxml` | #38 |

- **Controllers** need a public `(VaultSessionManager, Navigator)` constructor, or `(VaultSessionManager, Navigator, AuditService)` if they work with the audit log. Use the objects they receive; never create a second session.
- **Change screen** with `navigator.show(Route.VAULT)`. The menu is hidden on `UNLOCK` and appears on every other route.
- **Slow work** (Argon2id unlock, scoring) goes through `BackgroundTasks.run(work, onSuccess, onError)`. Only the two callbacks may touch the UI.
- **Tests** that need JavaFX call `FxToolkit.start()` (`src/test`, `ui/common`), never `Platform.startup` directly: it may only run once per test run.
- **Locking** needs no extra code: the shell returns to `UNLOCK` whenever the session locks. Screens are rebuilt on every visit, so don't keep decrypted data in static fields.

## AI/Cybersecurity Interface

The two areas meet at exactly one interface: the session/service layer.

```text
Cybersecurity (Yushi5058)                                 AI (Knizmo)
SQLite ─ DAOs ─ CryptoService ─ VaultSessionManager
                                  getEntries()      ──► List<DecryptedEntry> ──► SecurityAuditorService ──► ui/dashboard
                                AuditService
                                  recentEvents()    ──► List<AuditEvent>     ──► ui/auditlog
                                  recordAudit(score) ◄── risk score snapshot ◄── SecurityAuditorService
```

- **Provided by Cybersecurity:** `VaultSessionManager` returns `List<DecryptedEntry>` only while the vault is unlocked (otherwise `VaultLockedException`); locking zeroes the DEK and every cached secret. `model.DecryptedEntry` is a transient record: `entryId`, `serviceName`, `username`, `char[] password`, `char[] notes` (may be `null`), `category`, `updatedAt`, `passwordChangedAt`. Read-only `model.AuditEvent` records come from `AuditService` for the audit-log viewer, which also accepts the audit run's risk score to store as a snapshot.
- **Array ownership:** the `char[]` password and notes arrays are the session's live cache. Callers (UI, auditor, importer) only **read** them: they never modify or wipe them and never keep them after `lock()`, which wipes them.
- **Consumed by AI:** `SecurityAuditorService` scores a `List<DecryptedEntry>` and returns classifications and a ranked remediation list. Reuse detection happens in memory over that list; nothing password-derived is persisted.
- **Writes from the AI side** (the importer, #38) go through `VaultSessionManager.importEntries` (one transaction), never through DAOs.
- **Rules:** AI code never imports `dao`, `service/crypto` or touches key material. Cybersecurity code never imports `service/auditor`. Changes to `DecryptedEntry` or `AuditEvent` are made by Yushi5058 via an issue requested by Knizmo.
