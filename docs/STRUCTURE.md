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
│   ├── CRYPTO_DESIGN.md                      Yushi5058
│   └── THREAT_MODEL.md                       Yushi5058
├── tools/
│   └── training/                             Knizmo   hashcat labeling + Weka training (dev-time only)
│       └── data/                             (git-ignored: wordlists, hashes, potfiles, CSVs)
└── src/
    ├── main/
    │   ├── java/com/morgana/
    │   │   ├── MorganaApp.java               Knizmo   JavaFX entry point (shared app shell)
    │   │   ├── model/                        Yushi5058  User, EncryptedEntry, DecryptedEntry, AuditEvent
    │   │   ├── dao/                          Yushi5058  UserDao, VaultEntryDao, AuditLogDao, DataSource
    │   │   ├── service/
    │   │   │   ├── crypto/                   Yushi5058  CryptoService (Argon2id, DEK wrap, AES-GCM)
    │   │   │   ├── session/                  Yushi5058  VaultSessionManager, auto-lock, memory wiping, clipboard, password generator, backup
    │   │   │   ├── audit/                    Yushi5058  AuditService (event logging, read-only query API)
    │   │   │   └── auditor/                  Knizmo     SecurityAuditorService, FeatureExtractor, ModelLoader
    │   │   └── ui/
    │   │       ├── common/                   Knizmo     navigation, theme, background Task helpers (shared shell)
    │   │       ├── auth/                     Yushi5058  Unlock / create-vault screen
    │   │       ├── vault/                    Yushi5058  Vault Manager
    │   │       ├── dashboard/                Knizmo     Security Health Dashboard
    │   │       └── auditlog/                 Knizmo     Audit log viewer
    │   └── resources/
    │       ├── db/migration/                 Yushi5058  versioned SQL migrations (migration-lock)
    │       ├── models/                       Knizmo     trained Weka model (auditor.model)
    │       └── com/morgana/ui/<area>/        same owner as the matching ui/<area> package (FXML, CSS)
    └── test/java/com/morgana/                mirrors the owner of the code under test
```

`src/test` follows the same map: tests for `service/crypto` belong to Yushi5058, tests for `service/auditor` to Knizmo, and so on.

## Ownership Summary

| Owner | Paths |
| --- | --- |
| Yushi5058 (Cybersecurity) | `service/crypto`, `service/session`, `service/audit`, `dao`, `model`, `ui/auth`, `ui/vault`, `resources/db`, `docs/CRYPTO_DESIGN.md`, `docs/THREAT_MODEL.md` |
| Knizmo (AI) | `service/auditor`, `ui/dashboard`, `ui/auditlog`, `resources/models`, `tools/training`, `docs/AI_EVALUATION.md` |
| Knizmo (shared) | `pom.xml`, `mvnw`, `mvnw.cmd`, `.mvn/`, `.github/`, `.gitignore`, `.gitattributes`, `packaging/`, `README.md`, `docs/OVERVIEW.md`, `docs/STRUCTURE.md`, `docs/WORKFLOW.md`, `MorganaApp.java`, `ui/common` |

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

- **Provided by Cybersecurity:** `model.DecryptedEntry` (transient record: id, service name, username, password as `char[]`, category, `updatedAt`) returned by `VaultSessionManager` only while the vault is unlocked; read-only `model.AuditEvent` records from `AuditService` for the audit-log viewer, which also accepts the audit run's risk score to store as a snapshot.
- **Consumed by AI:** `SecurityAuditorService` scores a `List<DecryptedEntry>` and returns classifications and a ranked remediation list. Reuse detection happens in memory over that list; nothing password-derived is persisted.
- **Rules:** AI code never imports `dao`, `service/crypto` or touches key material. Cybersecurity code never imports `service/auditor`. Changes to `DecryptedEntry` or `AuditEvent` are made by Yushi5058 via an issue requested by Knizmo.
