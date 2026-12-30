# Development Workflow

## Roles

| Person | Area | Label | Responsibilities |
| --- | --- | --- | --- |
| **Yushi5058** | Cybersecurity | `area-cybersec` | Crypto engine and key hierarchy, DB schema / migrations / DAOs, session lifecycle, auto-lock, memory wiping, clipboard clearing, audit logging, password generator, encrypted backup, Unlock and Vault Manager UI, threat model and crypto design |
| **Knizmo** | AI | `area-ai` | hashcat training pipeline, feature extraction, Weka model and evaluation, SecurityAuditorService (scoring, in-memory reuse detection, remediation ranking), Health Dashboard and audit-log viewer UI, build/packaging (`pom.xml`), app shell, merge management |

## Ownership Matrix

| Path | Owner |
| --- | --- |
| `service/crypto`, `service/session`, `service/audit` | Yushi5058 |
| `dao`, `model` | Yushi5058 |
| `ui/auth`, `ui/vault` | Yushi5058 |
| `src/main/resources/db` | Yushi5058 (migration-lock) |
| `docs/CRYPTO_DESIGN.md`, `docs/THREAT_MODEL.md` | Yushi5058 |
| `service/auditor` | Knizmo |
| `ui/dashboard`, `ui/auditlog` | Knizmo |
| `src/main/resources/models`, `tools/training` | Knizmo |
| `service/importer`, `ui/importer` | Knizmo |
| `docs/AI_EVALUATION.md`, `docs/OWASP_TOP10.md` | Knizmo |
| `pom.xml`, `.gitignore`, `.gitattributes`, `.github/` (CI, Dependabot), `.mvn/`, `mvnw`, `mvnw.cmd`, `packaging/`, `README.md`, `docs/OVERVIEW.md`, `docs/STRUCTURE.md`, `docs/WORKFLOW.md`, `MorganaApp.java`, `AppFolder.java`, `ui/common` | Knizmo (shared) |
| `src/test/...` | Same owner as the code under test |

Full tree and the single AI/Cybersecurity interface: [STRUCTURE.md](STRUCTURE.md).

## Issue Rules

- Every issue has exactly one assignee and exactly one area label (`area-cybersec` or `area-ai`), plus its week label, domain labels and the milestone for its week.
- A task that touches both areas is split into two issues, one per owner, linked with "Depends on / Blocks".
- In the original plan, "Depends on" always points to a lower issue number; work issues in number order within your area. Follow-up issues added later (#31 onward) can block lower-numbered issues; their "Blocks" line and this roadmap say which.
- Add `blocked` to an issue while any issue it depends on is still open.

## Branching Conventions

- **Zero direct pushes to `main`.** The only commit made directly on `main` is the repository bootstrap.
- One branch per issue, cut from an up-to-date `main`:

  ```bash
  git checkout main && git pull origin main
  git checkout -b feat/<short-name>
  ```

| Prefix | Use |
| --- | --- |
| `feat/*` | New functionality |
| `fix/*` | Bug fixes |
| `docs/*` | Documentation only |
| `chore/*` | Build, tooling, packaging, test suites |

- Use the branch name suggested in the issue.
- A branch only edits files in its owner's paths (see the ownership matrix). Need something in the other area? Open an issue for its owner.
- Commit messages follow Conventional Commits: `feat: ...`, `fix: ...`, `docs: ...`, `chore: ...`, `test: ...`.
- Never force-push a shared branch. Rebase or merge `main` into your branch to resolve conflicts.

## Pull Request Rules

1. Every PR targets `main` and has the `needs-merge-review` label.
2. The PR description says `Closes #N` for its issue.
3. `./mvnw verify` (Windows: `.\mvnw.cmd verify`) passes locally before requesting review, and the **CI check** (GitHub Actions, `.github/workflows/ci.yml`) is green before merging. CI runs in the `Asia/Tokyo` timezone to catch timezone bugs.
4. **Knizmo reviews and merges every PR** (including their own, after self-review). Nobody else merges.
5. Keep PRs small: one issue per PR.
6. Secrets, wordlists, hashes, potfiles and local `.db` files are never committed (see `.gitignore`).
7. **Docs are updated in the same PR.** Before opening it, check README.md and `docs/` for anything the change affects (setup steps, structure, design decisions, roadmap) and update it. Docs owned by the other area get an issue instead (see [STRUCTURE.md](STRUCTURE.md)).

## Dependency (`pom.xml`) Policy

`pom.xml` is owned by Knizmo. Yushi5058 requests a new or changed dependency through a small PR that only touches `pom.xml`, labeled `build` and `needs-merge-review`, with a one-line reason.

Supply-chain rules (OWASP Top 10:2025 A03):

- Every dependency and plugin version is pinned in `pom.xml`; GitHub Actions are pinned to full commit SHAs.
- **Dependabot** (`.github/dependabot.yml`) opens weekly PRs for Maven and GitHub Actions updates, labeled `build` and `needs-merge-review`. They are reviewed and merged by Knizmo like any PR, only with green CI. Major upgrades of JavaFX and JUnit are ignored on purpose (we stay on JavaFX 21 LTS and JUnit 5). AtlantaFX ignores major **and minor** upgrades: 2.1.0 is built against JavaFX 23, so we stay on 2.0.x (bug fixes only). A green CI is not enough to accept an update: check what the new version requires, because tests only cover code that exists.
- Dependabot security alerts are on; a vulnerability alert is handled before new feature work.
- Maven itself comes from the **Maven Wrapper**. To upgrade it, change `distributionUrl` in `.mvn/wrapper/maven-wrapper.properties` and replace `distributionSha256Sum` with the new file's SHA-256, verified against the checksum Apache publishes.
- Line endings are fixed per file by `.gitattributes`, the same on every machine: `mvnw` and `maven-wrapper.properties` are always LF, `mvnw.cmd` is stored exactly as the wrapper plugin generates it (CRLF), binaries are never converted.
- `./mvnw verify` writes the SBOM to `target/bom.json`; it ships with every release (#22).

## Database Migration Lock Policy

- Schema changes and migrations (`src/main/resources/db/migration/`) are **locked to Yushi5058**. Issues that change the schema carry the `migration-lock` label and are assigned to Yushi5058 only.
- The v1 schema is frozen at the end of Week 1 (#3). After that, any schema change needs a new `migration-lock` issue.
- Migrations are append-only: never edit a merged `V<n>__*.sql`; add `V<n+1>__*.sql`.
- Only one open `migration-lock` PR at a time, so parallel branches never produce conflicting version numbers.
- Knizmo needing a schema change opens an issue for Yushi5058; AI code never touches DAOs or SQL.

## Execution Roadmap

| Issue # | Title | Branch | Assignee | Milestone | Dependencies |
| --- | --- | --- | --- | --- | --- |
| [#1](https://github.com/Knizmo/morgana/issues/1) | [W1-01] Maven project skeleton and pom.xml | `chore/maven-skeleton` | Knizmo | Week 1 | — |
| [#2](https://github.com/Knizmo/morgana/issues/2) | [W1-02] Threat model and crypto design (resolve open crypto/schema issues) | `docs/threat-model-crypto-design` | Yushi5058 | Week 1 | — |
| [#3](https://github.com/Knizmo/morgana/issues/3) | [W1-03] SQLite schema v1, migrations and HikariCP pool (schema freeze) | `feat/db-schema-v1` | Yushi5058 | Week 1 | #1, #2 |
| [#4](https://github.com/Knizmo/morgana/issues/4) | [W1-04] CryptoService: Argon2id KEK, wrapped DEK, AES-256-GCM with AAD | `feat/crypto-service` | Yushi5058 | Week 1 | #1, #2 |
| [#5](https://github.com/Knizmo/morgana/issues/5) | [W1-05] Domain models and JDBC DAOs | `feat/jdbc-daos` | Yushi5058 | Week 1 | #3 |
| [#6](https://github.com/Knizmo/morgana/issues/6) | [W2-01] hashcat tiered labeling pipeline | `feat/hashcat-labeling-pipeline` | Knizmo | Week 2 | — |
| [#7](https://github.com/Knizmo/morgana/issues/7) | [W2-02] Password feature extractor | `feat/feature-extractor` | Knizmo | Week 2 | #1 |
| [#8](https://github.com/Knizmo/morgana/issues/8) | [W2-03] Train and evaluate the Weka model | `feat/weka-model-training` | Knizmo | Week 2 | #6, #7 |
| [#9](https://github.com/Knizmo/morgana/issues/9) | [W2-04] VaultSessionManager: unlock/lock lifecycle and DecryptedEntry API | `feat/session-manager` | Yushi5058 | Week 2 | #4, #5, #31, #32 |
| [#10](https://github.com/Knizmo/morgana/issues/10) | [W2-05] Inactivity auto-lock and memory wiping | `feat/auto-lock-memory-wipe` | Yushi5058 | Week 2 | #9 |
| [#11](https://github.com/Knizmo/morgana/issues/11) | [W2-06] SecurityAuditorService: scoring, in-memory reuse detection, remediation ranking | `feat/security-auditor-service` | Knizmo | Week 2 | #8, #9, #33, #34 |
| [#12](https://github.com/Knizmo/morgana/issues/12) | [W3-01] JavaFX application shell, AtlantaFX theme and navigation | `feat/ui-app-shell` | Knizmo | Week 3 | #1, #45 |
| [#13](https://github.com/Knizmo/morgana/issues/13) | [W3-02] Unlock and vault creation screen | `feat/ui-unlock` | Yushi5058 | Week 3 | #9, #12 |
| [#14](https://github.com/Knizmo/morgana/issues/14) | [W3-03] Vault Manager view (TableView, live search, detail drawer) | `feat/ui-vault-manager` | Yushi5058 | Week 3 | #13, #36 |
| [#15](https://github.com/Knizmo/morgana/issues/15) | [W3-04] Clipboard copy with 20-second auto-clear | `feat/clipboard-clear` | Yushi5058 | Week 3 | #14 |
| [#16](https://github.com/Knizmo/morgana/issues/16) | [W3-05] Security Health Dashboard | `feat/ui-health-dashboard` | Knizmo | Week 3 | #11, #12 |
| [#17](https://github.com/Knizmo/morgana/issues/17) | [W4-01] Password generator | `feat/password-generator` | Yushi5058 | Week 4 | #14 |
| [#18](https://github.com/Knizmo/morgana/issues/18) | [W4-02] Audit logging service | `feat/audit-logging` | Yushi5058 | Week 4 | #5, #9 |
| [#19](https://github.com/Knizmo/morgana/issues/19) | [W4-03] Encrypted backup export and import | `feat/encrypted-backup` | Yushi5058 | Week 4 | #4, #5, #18 |
| [#20](https://github.com/Knizmo/morgana/issues/20) | [W4-04] Audit log viewer | `feat/ui-audit-log-viewer` | Knizmo | Week 4 | #12, #18, #33 |
| [#21](https://github.com/Knizmo/morgana/issues/21) | [W4-05] Security hardening test suite | `chore/security-test-suite` | Yushi5058 | Week 4 | #10, #15, #19, #37 |
| [#22](https://github.com/Knizmo/morgana/issues/22) | [W4-06] Package Morgana with jlink / jpackage | `chore/jpackage-bundle` | Knizmo | Week 4 | #16, #17, #20, #21, #35, #69 |
| [#24](https://github.com/Knizmo/morgana/issues/24) | [W1-06] Project folder structure scaffold | `chore/folder-structure` | Knizmo | Week 1 | — (added later; merge before Week 1 code branches) |
| [#31](https://github.com/Knizmo/morgana/issues/31) | [W2-07] Save entries in one transaction with their ID known first | `fix/entry-insert-transaction` | Yushi5058 | Week 2 | — (blocks #9, #36) |
| [#32](https://github.com/Knizmo/morgana/issues/32) | [W2-08] Crypto contract: required field label, AAD prefix, stored Argon2 params, exact wrap length | `fix/crypto-aad-contract` | Yushi5058 | Week 2 | — (blocks #9) |
| [#33](https://github.com/Knizmo/morgana/issues/33) | [W2-09] Read timestamps as UTC and fail clearly on missing timestamps | `fix/dao-utc-timestamps` | Yushi5058 | Week 2 | — (blocks #11, #20) |
| [#34](https://github.com/Knizmo/morgana/issues/34) | [W2-10] V2 migration: password_changed_at, case-insensitive usernames, audit index | `feat/v2-password-changed-at` | Yushi5058 | Week 2 | — (blocks #11) |
| [#35](https://github.com/Knizmo/morgana/issues/35) | [W2-11] CI and supply chain: tests on every PR, Dependabot, SBOM, Maven wrapper | `chore/ci-supply-chain` | Knizmo | Week 2 | — (blocks #22) |
| [#36](https://github.com/Knizmo/morgana/issues/36) | [W3-06] DAO hardening: unknown category, category queries, owner-scoped writes | `fix/dao-hardening` | Yushi5058 | Week 3 | #31 |
| [#37](https://github.com/Knizmo/morgana/issues/37) | [W3-07] OWASP Top 10:2025 mapping and shared docs update | `docs/owasp-top10-mapping` | Knizmo | Week 3 | — (blocks #21) |
| [#38](https://github.com/Knizmo/morgana/issues/38) | [W4-07] Import from Bitwarden, Proton Pass, Chrome and Firefox | `feat/password-manager-import` | Knizmo | Week 4 | #9, #12, #18 |
| [#58](https://github.com/Knizmo/morgana/issues/58) | [W4-08] Improve the AI auditor model accuracy beyond 70% | `feat/model-accuracy` | Knizmo | Week 4 | #6, #7, #8, #11 |
| [#69](https://github.com/Knizmo/morgana/issues/69) | [W4-09] Settings screen: encrypted backup and master password change | `feat/ui-settings` | Knizmo | Week 4 | #4, #9, #13, #19, #20 |
| [#45](https://github.com/Knizmo/morgana/issues/45) | [W2-12] Dependabot AtlantaFX pin, wrapper line endings (.gitattributes), version-neutral README | `chore/dependabot-line-endings` | Knizmo | Week 2 | — (blocks #12, Dependabot #43) |

Milestones:

1. Week 1: Database & Cryptography Engine (Schema Freeze)
2. Week 2: AI Security Auditor & Session Layer
3. Week 3: JavaFX Desktop Interface
4. Week 4: Hardening, Testing & Packaging

Critical-path issues (`priority-high`): #1, #2, #3, #4, #8, #9, #11, #13, #22, #31, #32, #33.
