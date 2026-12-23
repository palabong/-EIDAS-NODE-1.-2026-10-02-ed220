# Project Bilanx (DK-SVS) — Technical Truths & Build State (Nov 2026)

**Canonical Commit:** `1b9982f` (`main`)

---

## 1. Cryptographic & Protocol Architecture (Immutable Facts)

| Layer | Verified Implementation |
| :--- | :--- |
| **Dual-Key Binding** | **Key 1 (Institutional Binding):** ECDSA P-256 signed challenge/clearance envelopes with JWKS publication & key rotation.<br>**Key 2 (Consumer Zero-Knowledge Age-Gate):** Pedersen commitments on ECDSA P-256 with NUMS generator $H$ + 8-bit NIZKP bit-decomposition range proof (**Scheme B2**). |
| **Proof Size** | Fixed **1,355-byte** binary payload (`src/lib/crypto/zkp/range_b2_codec.ts`). |
| **Measured Latency** | Pure-JS E2E: **~680–850 ms** (server-side ZKP verify: **~170–240 ms**). Never claim sub-150 ms pure-JS latency. |
| **Hardware Binding** | WebAuthn / CTAP2 cross-platform roaming authenticators (e.g., YubiKey 5 Series), packed X.509 attestation chain validation, monotonic `signCount` anti-cloning revocation. |
| **eIDAS 2.0 / SAML Bridge** | Python `saml_engine` with XML Signature / DTD / XSW hardening + Node/Express bridge (`src/server/samlBridge.ts`), mapping LoA (`Substantial` / `High`) and age flags (`isOver18`, `isOver21`) **without storing numeric DOB**. |
| **Offline POS Clearance** | Canonical signed clearance envelopes + QR payload verification + Swiss FADP audit certificate PDF generation. |
| **Maturity Boundary** | **TRL 4** lab-validated core ZKP; **TRL 6** pilot sandbox (`ALLOW_PILOT_DEMO=true`). **No** live embedded government eIDAS-Node runtime yet. |

---

## 2. Cloud Persistence & Security Hardening (Latest Build)

### Dual-Backend Persistence
1. **Fly.io Single-Node Durable Storage (`fly.toml`):**
   - Encrypted 1 GB volume `bilanx_data` (`vol_458dnw0d72j2ojj4`, region `fra`) mounted at `/app/data`.
   - `SECURITY_STORE=file` persists sessions (`/app/data/security-store/sessions.json`), institutional challenges, WebAuthn credentials, and `access_logs.json` across machine auto-stops (`auto_stop_machines='stop'`) and redeployments.
2. **Google Cloud Run / AI Studio External Storage (`src/server/firestoreRest.ts`):**
   - Cloud Firestore v1 REST read/write/clear integration for `access_logs` (`accessLogDb.ts`) and `bilanx_sessions` (`sessionManager.ts`), activated automatically when `GOOGLE_CLOUD_PROJECT` + (`K_SERVICE` | `FIRESTORE_DATABASE_ID` | `USE_FIRESTORE=true`) are set.
   - Local development & CI remain zero-config in-memory (`MemoryDurableMap`).

### Auth & Audit RBAC
- `POST /api/auth/verify-google`: Verifies Google OAuth2 ID Token and issues an `OPERATOR` session (`AUDIT_LOG_ADMIN`).
- `POST /api/auth/sandbox-session`: Gated by `ALLOW_PILOT_DEMO=true` (or non-production); mints server-backed operator sessions for Swiss Demo & Access Audit modal auto-hydration.
- Unauthenticated `/api/access-logs` returns **`401`**; consumer/POS SAML sessions (`CASHIER`, `STORE_MANAGER`) return **`403`** on list/export/clear.
- **Zero hardcoded secrets:** All keys (`GEMINI_API_KEY`, `GOOGLE_CLIENT_ID`, `INSTITUTIONAL_KEY_JSON`) injected via Secret Manager; ephemeral dev keys generated in OS temp storage when unset.

---

## 3. Verified Test Suite Benchmarks (Run on `1b9982f`)

| Suite | Result | Scope |
| :--- | :--- | :--- |
| `npm run lint && npm run build` | **PASS** | TypeScript `--noEmit` (0 errors) + Vite + `esbuild` production bundle (`dist/server.cjs`). |
| `tests/pilot_sandbox_e2e_test.ts` | **243 PASSED / 0 FAILED** | SAML presets, WebAuthn CTAP2 anti-cloning, B2 ZKP clearance, QR/PDF, durable store, PII-free audit logs, RBAC. |
| `tests/solidity_stress_test.ts` | **50 PASS / 0 FAIL / 0 crashes** | Parallel replay attacks (25-way), stock/clearance load, malformed XML/DTD injection, memory caps. |
