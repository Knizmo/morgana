# Morgana — Cryptographic Design

> Companion document: [THREAT_MODEL.md](THREAT_MODEL.md).
> This document is the **authoritative crypto specification** for Morgana and settles all open crypto/schema decisions **before the Week 1 schema freeze** ([#3](https://github.com/Knizmo/morgana/issues/3)). Issues #3 (schema) and #4 (CryptoService) must implement exactly what is specified here.

## 1. Key Derivation Function (KEK)

| Parameter | Value | Notes |
| --- | --- | --- |
| Algorithm | **Argon2id** | Via Bouncy Castle `Argon2BytesGenerator` (`org.bouncycastle.crypto.generators.Argon2BytesGenerator`, `Argon2Parameters.ARGON2id`) |
| Memory cost `m` | **65536 KiB (64 MiB)** | OWASP recommended minimum for Argon2id |
| Time cost `t` | **3 iterations** | OWASP recommended |
| Parallelism `p` | **1** | Desktop single-user workload; p=1 is the OWASP baseline |
| Salt | **16 random bytes** | `SecureRandom`, generated once per vault (per user) |
| Derived output | **256-bit (32-byte) KEK** | Direct Argon2id output; no additional HKDF step needed |
| Password input | `char[]` → bytes | Zeroed immediately after derivation |

### Stored KDF metadata (per user, in `users`)

To support **future parameter upgrades** without breaking existing vaults, each user row stores:

- `kdf_salt` — the 16-byte salt (public by design).
- `argon2_params` — the parameters used for *this* user's KEK (serialized, e.g. `m=65536,t=3,p=1` or a versioned JSON/INTEGER tuple). The app reads the *stored* parameters at unlock time, never hardcoded defaults, so raising `m`/`t` later only affects newly created or re-wrapped vaults. A parameter upgrade re-derives the KEK and re-wraps the DEK (§2) — no vault re-encryption.

Unlock flow: `master_password + kdf_salt + argon2_params → Argon2id → KEK (32 bytes)`.

## 2. Two-Tier Key Hierarchy (DEK Wrapping)

```text
master password (char[], transient)
        │  Argon2id(kdf_salt, argon2_params)
        ▼
   KEK (256-bit, transient)  ── wraps/unwrap ──►  encrypted_dek (on disk)
                                                      ▲
random DEK (256-bit, SecureRandom) ───────────────────┘
        │  AES-256-GCM per field
        ▼
   service_name / username / password / notes ciphertexts
```

1. **Generate** a random 256-bit **Data Encryption Key (DEK)** per user/vault using `SecureRandom` at vault creation. The DEK is the single root key for all vault-entry encryption.
2. **Wrap** (encrypt) the DEK with the KEK using **AES-256-GCM** (fresh random 12-byte IV, `user_id` bound as AAD — see Decision 1), storing `encrypted_dek` + `wrapped_dek_iv` in `users`.
3. **Unwrap** at unlock: derive KEK → AES-GCM decrypt `encrypted_dek`. A wrong master password produces a GCM tag mismatch → unlock fails (see Decision 2).
4. **Master password change** re-wraps the *same* DEK under a newly derived KEK — **no vault entry is re-encrypted**. This is the core benefit of the two-tier hierarchy: password change is O(1) instead of O(n) over entries, and is a single atomic transaction (new salt + params + wrapped DEK written together).

The unwrapped DEK lives only in the unlocked session's volatile memory and is zeroed on lock/timeout/exit (see Decision 5).

## 3. Authenticated Encryption (AES-256-GCM)

| Parameter | Value |
| --- | --- |
| Cipher | `AES/GCM/NoPadding` (`javax.crypto`) |
| Key size | 256-bit (32 bytes) — both KEK (wrapping) and DEK (entries) |
| IV / nonce | **96-bit (12-byte), random per ciphertext**, `SecureRandom` |
| Authentication tag | **128-bit** (GCM default `authTagLength=128`) |
| AAD | `entry_id` for vault entries; `user_id` for DEK wrapping (see Decision 1) |

- Every encryption call generates a **fresh 12-byte IV**; IVs are stored alongside their ciphertext (own column). IV uniqueness within a key is the caller's responsibility and is guaranteed by `SecureRandom` over the 96-bit space (collision probability negligible at vault scale).
- Any bit-flip in ciphertext, IV, or AAD — or a ciphertext copied to another row/user — causes decryption to fail with `AEADBadTagException`. There is no unauthenticated decryption path.
- Plaintext is never written unauthenticated; there is no `AES/CBC`, no `AES/ECB`, no custom MAC construction — GCM's tag is the MAC.

## 4. Settled Design Decisions (Mandatory)

These five decisions are **frozen** for the Week 1 schema freeze. Issues #3 and #4 must implement them exactly.

### Decision 1 — Separate Random IV per Ciphertext + AAD Binding

- **Never reuse one IV across multiple ciphertexts.** There is no "one IV per row": every encrypted field in `vault_entries` has its **own dedicated random 12-byte IV**:

  | Ciphertext column | IV column |
  | --- | --- |
  | `service_name_enc` | `service_name_iv` |
  | `username_enc` | `username_iv` |
  | `password_enc` | `password_iv` |
  | `notes_enc` | `notes_iv` |

  (Likewise `encrypted_dek` has its own `wrapped_dek_iv` in `users`.) Reusing an IV under the same key catastrophically leaks XOR of plaintexts and compromises GCM authentication — a single shared IV is forbidden.

- **AAD binding:**
  - Vault-entry ciphertexts: **`entry_id`** is the Additional Authenticated Data. A ciphertext moved to a different row (different `entry_id`) fails its tag check → **cross-row ciphertext swapping / replay is detected**.
  - DEK wrapping: **`user_id`** is the AAD. A `wrapped_dek` copied between user rows fails to unwrap → **cross-user ciphertext swapping is detected**.

### Decision 2 — Drop `verifier_hash`

- **Remove `verifier_hash` from the `users` table.** No password verifier of any kind is persisted.
- Master password validity is verified **exclusively by unwrapping `encrypted_dek`** with the derived KEK: a correct password produces the right KEK → GCM unwrap succeeds (valid 128-bit tag). An incorrect password produces the wrong KEK → tag check fails → `AEADBadTagException` → unlock rejected.
- Rationale: a stored verifier is a second, potentially cheaper offline-cracking target (and an obvious dictionary-attack oracle). The wrapped DEK *is* the verifier, at full GCM-tag strength, with no extra artifact to attack.

### Decision 3 — Drop `blind_pwd_hmac`

- **Remove `blind_pwd_hmac` from `vault_entries`.** No password-derived digest is persisted for any purpose.
- Rationale: even a "blind"/HMAC digest of a stored password is an **offline dictionary-cracking target** against the SQLite file (attacker tests wordlists against the digest exactly like a password hash). Eliminating it removes that exposure entirely.
- Password **reuse detection** is performed **strictly in memory** across *decrypted* entries after the vault is unlocked (the AI Security Auditor compares plaintext passwords in the trusted session). Nothing about reuse is ever written to disk.

### Decision 4 — Encrypt `service_name`; Justify Plaintext `category`

- **`service_name` is encrypted** as `service_name_enc` with its **own 12-byte IV** (`service_name_iv`) and **`entry_id` as AAD** (per Decision 1). Rationale: service names are high-value metadata — an attacker with only the SQLite file must not be able to enumerate which banks, exchanges, email providers, or work systems the user has accounts with. Username, password, and notes were already encrypted; leaving service names in plaintext would defeat the point.
- **`category` stays in plaintext**, deliberately. It is a **small fixed enum** — `LOGIN`, `CARD`, `API_KEY`, `NOTE` (closed set, not free text). Benefits:
  - SQL-level filtering (`WHERE category = 'CARD'`) and category counts / dashboard aggregates run directly in SQLite **without decrypting the entire vault** — a search or count would otherwise require full-decrypt, which is slow and needlessly expands plaintext exposure in memory.
  - No user- or service-specific information is revealed: the set of possible values is public knowledge and identical for every user.
- **Documented trade-off:** an attacker with the database learns the *distribution* of entry types (e.g., "14 logins, 2 cards") and timestamps. This low-sensitivity, fixed-vocabulary metadata is judged an acceptable cost for query performance; it reveals nothing about *which* services the user holds. If threat requirements later tighten, migrating `category` to encrypted storage is a schema change via the migration-lock process (post-freeze).

### Decision 5 — Zero-Knowledge Enforcement & Memory Hygiene

- Reiterate the zero-knowledge constraints from [THREAT_MODEL.md](THREAT_MODEL.md): **master password, KEK, and unwrapped DEK are never persisted** to disk, SQLite, logs, or any network endpoint; all crypto and AI operations run locally.
- **Mandatory `Arrays.fill` zeroing** of sensitive `byte[]`/`char[]` buffers:
  - on **vault lock** (explicit lock or 2-minute inactivity timeout),
  - on **shutdown** (JVM shutdown hook),
  - and immediately after each transient use (password after KDF, KEK after unwrap/wrap, intermediate buffers in `finally`).
- No `String` is used to hold secrets that could be held in `char[]`/`byte[]` (Strings are immutable and cannot be zeroed); secrets live in mutable arrays with a single owner that zeroes them.

## 5. Summary Reference Schema (Preview for Issue #3)

Column-level preview of the frozen v1 schema reflecting all five decisions. Issue #3 (`V1__init.sql`) is the implementation; this table is the contract. *(Notable by absence: no `verifier_hash`, no `blind_pwd_hmac`.)*

### `users`

| Column | Type | Notes |
| --- | --- | --- |
| `user_id` | INTEGER PK | AAD for DEK wrapping |
| `username` | TEXT | Local identifier (single-user MVP) |
| `kdf_salt` | BLOB (16 bytes) | Argon2id salt, per user |
| `argon2_params` | TEXT | Stored params, e.g. `m=65536,t=3,p=1` (upgrade-capable) |
| `encrypted_dek` | BLOB | DEK wrapped by KEK, AES-256-GCM |
| `wrapped_dek_iv` | BLOB (12 bytes) | Dedicated IV for the wrapped DEK |
| `created_at` / `updated_at` | TIMESTAMP | |

### `vault_entries`

| Column | Type | Notes |
| --- | --- | --- |
| `entry_id` | INTEGER PK | AAD for every field ciphertext in this row |
| `user_id` | INTEGER FK → users | `ON DELETE CASCADE` |
| `service_name_enc` | BLOB | **Encrypted** (Decision 4) |
| `service_name_iv` | BLOB (12 bytes) | Own IV (Decision 1) |
| `username_enc` | BLOB | Encrypted |
| `username_iv` | BLOB (12 bytes) | Own IV (Decision 1) |
| `password_enc` | BLOB | Encrypted |
| `password_iv` | BLOB (12 bytes) | Own IV (Decision 1) |
| `notes_enc` | BLOB | Encrypted |
| `notes_iv` | BLOB (12 bytes) | Own IV (Decision 1) |
| `category` | TEXT | **Plaintext** fixed enum: `LOGIN`, `CARD`, `API_KEY`, `NOTE` (Decision 4) |
| `created_at` / `updated_at` | TIMESTAMP | `updated_at` drives password-age checks |

> Removed by decision: `verifier_hash` (users), `blind_pwd_hmac` (vault_entries).

### `audit_logs`

| Column | Type | Notes |
| --- | --- | --- |
| `log_id` | INTEGER PK | |
| `user_id` | INTEGER FK → users | `ON DELETE CASCADE` |
| `event_type` | TEXT | e.g. `UNLOCK`, `LOCK`, `CREATE_ENTRY`, `COPY_PASSWORD`, `FAILED_UNLOCK` |
| `risk_score` | INTEGER | Snapshot of auditor risk at event time (nullable) |
| `entry_id` | INTEGER FK → vault_entries | Nullable; no secret material |
| `created_at` | TIMESTAMP | |

Audit logs contain **no secret material** (no passwords, keys, or plaintext fields) — see [THREAT_MODEL.md](THREAT_MODEL.md) §2 asset A5.
