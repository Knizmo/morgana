# Morgana — Threat Model

> Companion document: [CRYPTO_DESIGN.md](CRYPTO_DESIGN.md).
> Security baseline: [OWASP Top 10:2025 mapping](OWASP_TOP10.md) — how each risk category is covered and by which issue.
> Scope: application-level threat model for the Morgana desktop vault (Java 21 / JavaFX, local SQLite database, no server component).

## 1. Zero-Knowledge Design Principle

Morgana has no server: *zero-knowledge* is a design principle, not a server-side guarantee. Formally, for this application:

> **No plaintext secret ever crosses the boundary from process memory into persistent storage or out of the machine.**

Concretely:

1. The user's **master password** is accepted as a transient `char[]`/`byte[]` in RAM and is never persisted — not to disk, not to SQLite, not to logs, not to crash dumps, not to any external network endpoint.
2. The **Key Encryption Key (KEK)** derived from the master password by Argon2id exists only in memory for the duration of the unlock operation, then is zeroed.
3. The **Data Encryption Key (DEK)** exists in memory only while the vault is unlocked. On disk it exists exclusively *wrapped* (encrypted) by the KEK; the unwrapped DEK is never written anywhere.
4. All cryptographic operations (KDF, wrapping/unwrapping, AES-GCM) and all AI operations (feature extraction, Weka inference, password-reuse detection) execute **strictly locally** on the user's machine. Morgana performs no network calls at runtime; no secret or key material can leak over a network socket.
5. Only ciphertext and public KDF metadata (salt, Argon2id parameters, wrapped DEK + IV) are stored.

What reaches disk is therefore *useless to an attacker who does not already possess the master password*: the database reveals nothing beyond the existence of ciphertext blobs and non-secret KDF parameters.

## 2. Protected Assets

| # | Asset | Where it lives | Sensitivity |
| --- | --- | --- | --- |
| A1 | Master password | RAM only, during vault creation / unlock (`char[]`) | Critical — grants full vault access |
| A2 | KEK (256-bit, Argon2id-derived) | RAM only, during unwrap/wrap operations (`byte[]`) | Critical — unwraps the DEK |
| A3 | DEK (256-bit, random) | RAM only while unlocked (`byte[]`); wrapped on disk | Critical — decrypts every vault entry |
| A4 | Encrypted vault entries: service names, usernames, passwords, notes | SQLite `vault_entries` (ciphertext) + RAM while unlocked (plaintext) | Critical — the credentials themselves |
| A5 | Audit logs | SQLite `audit_logs` | Moderate — security event history, metadata about vault activity |
| A6 | KDF metadata (salt, Argon2id params, wrapped DEK, IVs) | SQLite `users` table | Low — salt/params are public by design (and unauthenticated — bounds-checked at unlock); `encrypted_dek` + IV are GCM-authenticated |

## 3. Adversaries & Threat Scenarios

### 3.1 Offline SQLite Database Theft

**Adversary:** An attacker who obtains a copy of the SQLite `.db` file — via backup leak, synced folder exposure, device theft while the vault is locked, filesystem-level exfiltration — but who is *not* running code on the machine while the vault is unlocked.

**Attacks considered:**

- **Offline brute-force / dictionary attack** against the master password by repeatedly running Argon2id and attempting to unwrap `encrypted_dek`.
  - *Mitigation:* Argon2id with high memory/iteration cost (see CRYPTO_DESIGN.md §1) makes each guess expensive; the 128-bit GCM tag makes a guess trivially verifiable *only by the attacker* — we accept this because the KDF cost is the defense. No password verifier (see Decision 2) or password-derived digest (see Decision 3) is stored, so there is no cheaper target than the wrapped DEK itself.
- **Metadata correlation:** reading plaintext structure from the database (which services the user has, category counts, entry counts, timestamps).
  - *Mitigation:* `service_name` is encrypted (Decision 4); only the low-sensitivity `category` enum, counts, and timestamps remain in plaintext. No plaintext usernames, passwords, or notes exist in the file.
- **Ciphertext tampering / deletion:** flipping bits in the database to corrupt entries or inject forged rows.
  - *Mitigation:* AES-GCM authentication tags over every ciphertext, with AAD = `entry_id` **+ field label** (see CRYPTO_DESIGN Decision 1); bit-flips, cross-row moves, and within-row field swaps (e.g. `password_enc` pasted over `username_enc`) all fail decryption with `AEADBadTagException`.

**Residual risk (accepted):**
- An attacker learns that *n* entries exist, their categories, and their create/update timestamps.
- **Rollback is undetectable:** restoring an older full copy of the database from a backup is indistinguishable from the current state — GCM provides no freshness and an offline app has no server-side anchor. An attacker who can *replace* the file can replay old ciphertexts wholesale. (Row IDs are never reused — `AUTOINCREMENT` — so old ciphertexts cannot be re-bound to *new* rows; only wholesale file rollback remains open.) This is the documented trade-off for SQL-level filtering (see Decision 4).

### 3.2 Local Malware / Memory Scraping

**Adversary:** A malicious user-space process running on the same machine, or malware with the ability to read process memory or modify files the app writes.

**Attacks considered:**

- **Heap scraping while unlocked:** reading the unlocked JVM's heap to find the DEK, KEK, or decrypted entry secrets (`DecryptedEntry` records, `String`/`char[]` password buffers).
  - *Mitigation (partially):* secrets are kept in `byte[]`/`char[]` and zeroed with `Arrays.fill` on lock, inactivity timeout, and shutdown (see §4 lifecycle rules). Reduced window: secrets exist in memory only while the vault is unlocked.
  - *Limitation:* a same-user malicious process can read live memory of an unlocked vault — via `ptrace`/`/proc/<pid>/mem` on Linux or `ReadProcessMemory` on Windows. Morgana cannot defend against an attacker who can already execute arbitrary code as the user while the vault is unlocked — this is bounded by the out-of-scope list (§5) but the *practical* mitigation is the auto-lock timer (2 min inactivity) minimizing the exposure window.
- **Heap scraping while locked:** reading memory after lock.
  - *Mitigation:* all sensitive buffers zeroed on lock; only ciphertext handles remain.
- **Ciphertext tampering in the database file:** modifying `password_enc` etc. offline so the app decrypts attacker-controlled data (e.g., substituting a known password).
  - *Mitigation:* GCM tag verification with AAD = `entry_id` + field label — any swapped or modified ciphertext (across rows *or within* a row) fails authentication and is reported, not silently accepted.
- **Reading logs:** attempting to find secrets in application logs.
  - *Mitigation:* logging policy — never log password material, keys, or decrypted fields; audit logs store event type and risk-score snapshots only (asset A5).

### 3.3 Shoulder Surfing & Clipboard Exposure

**Adversary:** A physical observer viewing the screen, or a malicious process reading the OS clipboard after the user copies a secret.

**Attacks considered:**

- **Visual observation** of credentials revealed on screen (password reveal, vault list).
  - *Mitigation:* masked-by-default password fields, explicit reveal action, short reveal windows; UI-level control (out of scope: full screen-privacy filters).
- **Clipboard exposure:** a copied password lingering in the system clipboard indefinitely, readable by any other application with clipboard access.
  - *Mitigation:* automatic clipboard auto-clear after 20 s; explicit "clear clipboard" action; copy events audited.
- **Clipboard snooping within the 20 s window:** accepted residual risk — the OS clipboard is inherently shared and outside Morgana's trust boundary (§4).

### 3.4 Windows clipboard history and cloud clipboard (issue #15)

Windows keeps clipboard history (Win+V) and optional cloud clipboard sync, and clipboard monitors
can observe copied text. To opt a copied value out of those, a Windows application sets the
registered clipboard formats `ExcludeClipboardContentFromMonitorProcessing`,
`CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard` alongside the text; the latter two
carry a zero DWORD.

**Result of the spike:** `DataFormat` accepts arbitrary identifier strings (custom formats are valid
in `ClipboardContent` with a `ByteBuffer` payload), and OpenJFX's Windows clipboard implementation
passes those names to `RegisterClipboardFormat` — so no native JNA/JNI call is needed.
`SystemClipboardAccess.setText` now puts the three Windows formats with a zero DWORD on the
clipboard next to the plain text. This was confirmed by a clipboard round-trip test (all three
custom `DataFormat`s appear in `getContentTypes`) and by reading the OpenJFX
`WinSystemClipboard`/`GlassClipboard.cpp` implementation; Win+V / cloud-sync behaviour on real
Windows still needs a manual check.

**Remaining risk:** clipboard monitors can still read a copied value during the 20-second window
(or before a lock/exit clear); the marker formats are advisory and only honoured by Windows
components that support them. The 20-second auto-clear (only when the clipboard still holds
Morgana's value), immediate clear on lock/exit, and the countdown toast remain the primary
mitigations.

## 4. Trust Boundaries

Morgana defines three zones. Data only ever flows *from* untrusted zones *into* the trusted zone for the minimum time needed.

```text
┌─────────────────────────────────────────────────────────────┐
│  TRUSTED — Volatile Memory (Unlocked JVM Session)           │
│  master password, KEK, DEK, plaintext DecryptedEntry,       │
│  derived audit context                                      │
│  ─────────────────────────────────────────────────────────  │
│  Boundary crossing: unlock (KDF in → KEK unwraps DEK),      │
│  decrypt (DEK + ciphertext in → plaintext), lock (zero out) │
└──────────────────────────┬──────────────────────────────────┘
                           │ writes only ciphertext
                           ▼
┌─────────────────────────────────────────────────────────────┐
│  UNTRUSTED — Persistent Storage (SQLite Database on Disk)   │
│  ciphertext columns + IVs, wrapped DEK, salt, argon2_params,│
│  category enum, audit logs, timestamps                      │
│  ─────────────────────────────────────────────────────────  │
│  Ciphertext columns + wrapped DEK: GCM-authenticated.      │
│  Plaintext columns (category, timestamps, argon2_params,   │
│  audit_logs): NOT integrity-protected — audit logs are not  │
│  tamper-proof; argon2_params validated against sane bounds │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│  UNTRUSTED — OS Clipboard / Display                         │
│  copied secrets (20 s window), revealed passwords on screen │
│  ─────────────────────────────────────────────────────────  │
│  Data exits the app only on explicit user action;           │
│  clipboard cleared automatically after 20 s                 │
└─────────────────────────────────────────────────────────────┘
```

### Boundary rules

1. **Trusted → Untrusted (disk):** only ciphertext and public KDF metadata may be written. No key, password, or decrypted field ever crosses this boundary.
2. **Untrusted → Trusted (disk):** every *ciphertext* read from SQLite is authenticated with AES-GCM before use; a tag failure aborts the operation (tamper alarm), it never falls back to unauthenticated data. **Plaintext columns are the exception:** `category`, timestamps, `argon2_params`, and all of `audit_logs` carry no GCM tag — an attacker can edit or delete them undetected (audit logs are tamper-*evident* at best through app-level consistency checks, **not** tamper-proof). Mitigations: `argon2_params` is bounds-checked before use (a tampered huge memory cost must not freeze the app at unlock), and `category` is a constrained enum so tampering cannot inject arbitrary data into queries.
3. **Trusted → Untrusted (clipboard/display):** secrets leave the trusted zone only on explicit user action (copy, reveal) and are time-boxed (clipboard auto-clear, reveal masking).
4. **No network boundary:** Morgana makes no runtime network calls; there is no egress zone.

### Lifecycle rules for secrets (zeroing `byte[]` / `char[]`)

| Event | Action |
| --- | --- |
| After KEK derivation / unwrap completes | Zero the password `char[]` and KEK `byte[]` with `Arrays.fill` |
| **Vault lock** (explicit or inactivity timeout, 2 min) | Zero DEK, all plaintext entry buffers, and any cached derived keys |
| **Application exit / shutdown hook** | Zero every live secret buffer before JVM teardown |
| Clipboard auto-clear (20 s) | Overwrite clipboard contents |
| Any exception during crypto ops | Zero intermediate buffers in `finally` |

Rule of thumb: **every sensitive `byte[]`/`char[]` has exactly one owner and is zeroed by that owner on the earliest of {use-complete, lock, timeout, exit}.**

## 5. Out-of-Scope Threats

The following are explicitly **outside** Morgana's application-level threat model. Morgana assumes a reasonably healthy host environment for these:

1. **Compromised OS kernel / rootkit** — kernel-level malware can read any process memory, intercept file I/O before it reaches disk, and hook the JVM. No user-space application can defend against this.
2. **Hardware keyloggers / malicious input devices** — capture the master password at the point of entry, before Morgana sees it.
3. **Physical cold-boot / DMA attacks while unlocked** — extracting keys from RAM by physical means while the vault is unlocked (the unlocked session is, by definition, trusted-zone plaintext).
4. **Compromised JDK / dependency supply chain** — a backdoored JVM, `bcprov-jdk18on`, or any other dependency can exfiltrate keys from inside the trusted zone. (Mitigated only by supply-chain hygiene, not by this threat model.)
5. **Arbitrary code execution as the user while the vault is unlocked** — beyond memory-scraping *opportunism*, a fully compromised user session defeats any user-space secret storage.
6. **Shoulder surfing with cameras/microphones** beyond on-screen disclosure, and physical coercion.
7. **Attacks on the AI training pipeline** (dev-time only, not shipped) — training data and models are outside the runtime threat model.

**Assumption of trust:** the user's machine is not hostile while the vault is unlocked; the auto-lock timeout exists to shrink, not eliminate, this window.

## 6. Residual Risks Found by the Security Hardening Suite (#21)

`src/test/java/com/morgana/security/` proves the properties above end to end against the real
SQLite file, the crypto/session services, timers, backups and the OWASP Top 10:2025 misuse cases.
Writing those tests confirmed several accepted residual risks that are worth recording:

- **A tampered `encrypted_dek` (or its IV/salt) looks like a wrong master password.** GCM tag
  verification cannot distinguish a modified wrapped DEK from a wrong password, so unlock reports
  `AuthenticationFailedException` / `UNLOCK_FAILED` rather than `TAMPER_DETECTED`; the vault still
  stays locked and no plaintext is returned. Malformed `argon2_params` (outside bounds) is rejected
  before derivation with `TAMPER_DETECTED`. An attacker with write access to the file can cause a
  lockout, but cannot obtain plaintext or bypass Argon2id.
- **Plaintext columns remain unauthenticated** (`category`, timestamps, `argon2_params`, all
  `audit_logs`). Changing `category` to another valid enum value or editing timestamps/log rows is
  not detectable; an unknown category is rejected as a checked data-integrity error. This remains
  the documented trade-off of Decision 4.
- **The n-gram scoring table (`resources/models/ngrams.bin`) is size-checked but not SHA-256
  pinned** (unlike `auditor.model`, which is hash-verified before deserialization). It is plain
  bytes and cannot execute code, and the audit result is advisory; a replaced table could only
  skew strength advising. `auditor.model` hash pinning is verified by the suite.
- **Memory wiping covers buffers Morgana owns** (`DEK`, cached `char[]` passwords/notes, temporary
  crypto buffers); immutable `String`s required by JavaFX controls/clipboard APIs and caller-owned
  arrays cannot be zeroed by the service. The UI clears password fields immediately and caller
  arrays remain the caller's responsibility.
- **Auto-lock cannot interrupt a session method that is holding the session monitor** (for example
  a long backup snapshot); those operations are short-lived and the lock runs immediately after
  they release it. The timer survives a throwing tick and fails closed (locks), covered by tests.
- **Clipboard clearing only acts while the clipboard still holds Morgana's copied value**; if
  another application replaced it, it is left alone. Clipboard monitors can read a value during the
  20-second window; Windows clipboard-history marker formats are advisory and only honoured by
  components that support them (see §3.4).
