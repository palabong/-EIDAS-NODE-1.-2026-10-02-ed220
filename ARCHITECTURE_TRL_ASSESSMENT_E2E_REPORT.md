# Architectural Mapping, TRL Assessment & E2E Implementations Report

**Project**: `PROJECT-BILANX / EIDAS-NODE-1`  
**System Designation**: Bilanx Dual-Key Sovereign Validation System (DK-SVS)  
**Date**: 16 November 2026  
**Assessed tree**: `1b9982fd2ee215aeb0b90e517feb8508542ea3cd` (`main`, even with `origin/main`)  
**Commit**: `feat(db): wire external Cloud Firestore read/write persistence for access logs and sessions` (16 Nov 2026, 18:16 -0500)  
**Document type**: From-scratch architectural audit and technology readiness evaluation  
**Supersedes**: the October 2026 text of this file. That text described an earlier tree. Git history keeps it.

> **Evidence rule**: Scores below come from the source at `1b9982f`, from `npx tsc --noEmit`, from `npm test` on this machine, and from a read-only probe of the Fly app. `docs/audit/` was realigned on 6 October 2026 and was not used as current evidence. UI strings and test banners that say TRL 5 or TRL 6 are labels. `src/sandbox/SandboxDossier.tsx` states that the project does not claim TRL 6 or 7.

**Scale**: European Commission / Horizon Europe technology readiness levels. TRL 4 is technology validated in the laboratory. TRL 5 is technology validated in a relevant environment. TRL 6 is technology demonstrated in a relevant environment. A public URL of the same laboratory is still TRL 4.

---

## 1. Verdict

The integrated node is **TRL 4**.

The laboratory integration is tighter than the October tree. One clearance now requires a live institutional nonce, a user ECDSA signature over `challengeId:secondFactorHash:proofSha256`, a 1,355-byte range proof whose threshold byte is 18, a resolved session with `isOver18 === true` (and Italian LoA High when the institution is Italian), and a WebAuthn assertion whose credential id hashes to that second factor. Success returns a five-minute envelope signed by the institutional P-256 key. Stock clearance adds a catalog row whose manufacturer signature verifies.

That integration was exercised on localhost against fixtures, preset citizens, and a software CTAP2 authenticator. It has also been deployed. The deployment still runs the laboratory: `ALLOW_PILOT_DEMO=true`, fixture SAML, a static product catalog, and a software institutional key. Those facts hold the platform at TRL 4.

| Subsystem | TRL | What the score rests on |
| :--- | :---: | :--- |
| **Integrated platform** | **4** | One Express process ties proof, session, WebAuthn, catalog, and signed envelope. Identity is a fixture or a preset. The hosted app is that same sandbox. |
| **Base-2 range proof** | **4** | `@noble/curves` Pedersen commitments and an 8-bit sigma proof. HTTP rejects any threshold other than 18. The committed secret is the client's integer. |
| **Clearance handshake and signed envelope** | **4** | Nonce, signature, proof digest, session policy, and envelope are one server path, covered by the dual-key, Swiss, adversarial, and pilot harnesses. |
| **WebAuthn ceremony and clearance binding** | **4** | Origin, RP ID hash, user verification, and sign counter are checked. Clearance requires a fresh assertion. No FIDO Metadata Service. The pilot flag allows `fmt:none`. |
| **eIDAS SAML engine** | **4** | Python engine checks fixture signatures, audience, time, replay, and `DateOfBirth`. Expat refuses a DTD. No national IdP. |
| **Catalog authenticity gate** | **4** | ECDSA P-256 over `UID\|category\|status` against a key compiled into `src/server/rfidCatalog.ts`. Fail-closed for unknown, unsigned, tampered, counterfeit, and recalled rows. |
| **Physical UHF RFID** | **2** | The scan is a lookup in that catalog. No reader driver, LLRP, or serial/USB interface. |
| **Institutional key custody** | **3** | The signer is a P-256 JWK imported into the process from the environment or a file. `INSTITUTIONAL_KEY_SOURCE=kms` fails closed. No KMS or PKCS#11 adapter is shipped. |
| **Durability seam** | **3** | `SECURITY_STORE=file` is a single-writer JSON snapshot. Firestore in this commit covers sessions and access logs only, and the live app does not enable it. |

---

## 2. What was executed

Toolchain on this machine: Node `v24.18.0`, Python `3.14.6`, TypeScript `5.8.3`.

| Command | Result |
| :--- | :--- |
| `npx tsc --noEmit` | Exit 0 |
| `npm test` (`test:all`) | Exit 0 |
| `python3 -m unittest saml_engine/test_engine.py` | 32 tests, 1.758s, OK |
| `tests/saml_e2e_server_test.ts` | 16 passed, 0 failed |
| `tests/b2_acceptance_harness.ts` | 14/14. Proof length 1,355. Prove 199.72 ms. Verify 225.04 ms |
| `tests/e2e_dualkey_agegate_harness.ts` | 7/7. Sample age-18 total 497.19 ms (prove 193.48 ms, verify 232.44 ms, dual-key 303.69 ms) |
| `tests/webauthn_e2e_test.ts` | 12 passed, 0 failed |
| `tests/swiss_unified_e2e_test.ts` | 48/48 |
| `tests/adversarial_security_stress_test.ts` | 27/27 |
| `tests/pilot_sandbox_e2e_test.ts` | 243 passed, 0 failed |
| `npm run test:stress` | Not run in this pass |

`npm test` does not include `tests/solidity_stress_test.ts`.

The October run stopped after the Python suite with `listen EPERM` on a `tsx` pipe. This run did not hit that error. The TypeScript harnesses completed.

---

## 3. Architecture as it is in this tree

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ CLIENT / SANDBOX                                                             │
│  Preset citizen (pilotProfiles.ts)                                           │
│  Age integer ── generateProof(age, 18) ── 1,355-byte Base-2 proof            │
│  WebAuthn assertion (browser or Ctap2HardwareKeyHarness)                     │
│  User ECDSA P-256 signature over challengeId:secondFactorHash:proofSha256    │
│  Till QR / jsPDF copy the server envelope; they do not create it             │
└───────────────────────────────▲──────────────────────────────────────────────┘
                                │ HTTPS
┌───────────────────────────────▼──────────────────────────────────────────────┐
│ EXPRESS (server.ts → createApp)                                              │
│  POST /api/institutional-challenge     nonce, 60s TTL, cap 5,000             │
│  POST /api/v1/age-gate/verify          ┐                                     │
│  POST /api/v1/dual-key/verify          ├─ verifyClearance                    │
│  POST /api/institutional-challenge/verify ┘                                  │
│  POST /api/v1/stock/verify             catalog ECDSA check                   │
│  POST /api/v1/envelope/verify          institutional signature, TTL, key id  │
│  GET  /api/v1/jwks                     current key + retired keys inside TTL │
│  POST /saml/acs                        python3 -m saml_engine.cli            │
│  WebAuthn register / authenticate      in-process ceremony                   │
│  GET  /api/health   GET /api/metrics                                         │
└──────────────────────────────────────────────────────────────────────────────┘
        │                    │                         │
        ▼                    ▼                         ▼
  saml_engine           SECURITY_STORE=file      INSTITUTIONAL_KEY_JSON
  fixtures + expat      or process memory        (KMS selector fails closed)
        │
        ▼
  optional Firestore (sessions + access logs only)
  enabled when GOOGLE_CLOUD_PROJECT is set and one of
  K_SERVICE, FIRESTORE_DATABASE_ID, USE_FIRESTORE=true
```

### 3.1 Clearance

`verifyClearance` in `src/server/clearance.ts` is the single HTTP verifier for the age-gate, dual-key, and institutional-challenge routes.

Order that matters:

1. Payload version must be `1`, with a P-256 user JWK, a user signature, a second-factor hash, a challenge id, and a base64 proof.
2. The challenge must exist, be unconsumed, and be younger than 60 seconds. It is marked in flight before the first `await`. A second caller is a replay. A failed check clears the in-flight flag. The nonce is consumed only after every check below succeeds.
3. The user signature must verify over `challengeId:secondFactorHash:proofSha256` (`src/lib/crypto/clearanceMessage.ts`). `proofSha256` is the SHA-256 of the raw proof bytes.
4. `verifyAgeProof` accepts the proof only when byte 1 equals `AGE_GATE_POLICY_THRESHOLD` (18). `verifyProof` still honours the threshold written in the buffer; the HTTP layer is what pins it to 18.
5. A missing session token is `session_required`. An unknown token is `session_invalid`. `isOver18 !== true` is `session_underage`. An Italian institution with a session LoA other than High is `loa_insufficient`. The nonce is released on each of these.
6. A non-empty `productUid` must match an authentic, signature-verified catalog row. Counterfeit, recalled, unsigned, and tampered rows are `product_rejected`.
7. `credentialId` plus a WebAuthn assertion must verify for the request origin and RP ID, with user verification required. `secondFactorHash` must equal SHA-256 of that credential id.
8. The server signs the allow-listed envelope with the institutional key for the institution's jurisdiction. `sessionAgeGatePassed` is set true by the signer. `loaHigh` is true only when the jurisdiction is `IT`. `ageOver18` is the constant `true`. TTL is 5 minutes.

The signed fields are `v`, `keyId`, `jurisdiction`, `sessionAgeGatePassed`, `loaHigh`, `proofSha256`, `secondFactorHash`, `iat`, `exp`, `ageOver18`, `receiptSha256`, `retailSale`, and, for a sale, `productUid`, `productCategory`, `productStatus`, and `excise`. `receiptSha256` is SHA-256 of `proofSha256|secondFactorHash|jurisdiction` plus `|uid|category|status` when a product is bound. Names, dates of birth, and the raw proof are not fields.

`GET /api/v1/jwks` publishes the active public key and a key retired inside the envelope TTL. `POST /api/v1/envelope/verify` checks the signature against the published key id and rejects unsigned, malformed, expired, and bad signatures.

Jurisdiction is derived from the institution id (`AGCOM`, `-IT-`, `ITAL` → IT, otherwise CH). It is not taken from the session. With no Italian key configured, the primary key signs both.

### 3.2 Range proof

`src/lib/crypto/zkp/pedersen.ts` commits with `C = x·G + r·H` on NIST P-256 through `@noble/curves`. `G` is the base point. `H` is `hashToCurve` of the UTF-8 string `Bilanx NUMS H Generator`. Point multiplication does not use WebCrypto.

`range_b2_codec.ts` encodes 1,355 bytes: version, threshold, 33-byte compressed commitment, eight 161-byte bit tuples (`C_i`, `c_0`, `c_1`, `s_0`, `s_1`), and a 32-byte `r_diff`. The B2 harness rejects age 17 at T=18, accepts 18 and the upper edge, rejects 274 (T+256), and rejects a flipped commitment byte. The accepted delta is an integer in `0..255`.

The age passed to `generateProof` is the number on the client profile (`runSwissDemonstration.ts`, `runDualKeyAgeGate.ts`). The SAML `DateOfBirth` is a separate input. The session stores the boolean `isOver18` computed from that date. The proof does not commit to the assertion's date of birth, and the session boolean does not commit to the integer inside the proof.

### 3.3 Session and SAML

`saml_engine/xml_parser.py` parses with `xml.parsers.expat` and refuses a doctype, an entity declaration, or an external entity before `ElementTree.fromstring`. `defusedxml` is not a dependency. The Node ACS in `samlRoutes.ts` also rejects a body matching `<!\s*(DOCTYPE|ENTITY)` before it spawns Python.

`mapping.py` requires `DateOfBirth`, computes age in UTC, and sets `is_over_18` / `is_over_21`. A minor is mapped to the cashier role. The ACS stores a placeholder name and email (`eIDAS User`, `verified@eidas.europa.eu`), the LoA, the two age booleans, the role, and the issuer. It does not store the given name, family name, or date of birth on the session.

Trust anchors are the fixture certificates under `saml_engine/`. `src/server/samlBridge.ts` spawns `python3 -m saml_engine.cli`. There is no live SPID, CIE, or eIDAS connector.

Preset minting (`POST` a known preset name and receive fixture XML) is allowed when `ALLOW_PILOT_DEMO=true`, when the harness sets `isTest`, or when the local dev server sets `allowLocalDemoPresets`. Production without the pilot flag returns 403. The committed `fly.toml` sets the flag.

### 3.4 WebAuthn

`webauthnServer.ts` checks the client-data origin, the RP ID hash (`timingSafeEqual`), the user-presence and user-verification flags, and the signature counter. A counter that does not increase revokes the credential. Packed attestation with an `x5c` chain checks certificate time and the link signatures. `fmt:none` and packed self-attestation are refused when `NODE_ENV=production` and the pilot flag is off. They are accepted when the flag is on.

`KNOWN_AAGUIDS` is a static name table, including the all-zero simulator id. There is no FIDO Metadata Service client. The pilot "YubiKey" cases use `Ctap2HardwareKeyHarness`, which writes an AAGUID the table then names.

The user signing key and the WebAuthn credential are different keys. Clearance checks that the second-factor hash matches the credential that just authenticated. It does not require the user JWK to equal the COSE key.

Caps, each returning 429 without dropping existing entries: 10,000 credentials, 5,000 WebAuthn challenges, 5,000 institutional challenges. Pilot group 7 passed these three.

### 3.5 Catalog

Eight rows live in `rfidCatalog.ts`. The manufacturer public key is a P-256 JWK in that file. The private key is not in the repository. Authentic, counterfeit, and recalled rows can carry a valid signature; status still fail-closes counterfeit and recalled. Unsigned and bad-signature rows fail closed. `POST /api/v1/stock/verify` exposes the same decision. No radio, reader, or tag is contacted.

### 3.6 Keys, store, and process model

`institutionalKey.ts` loads `INSTITUTIONAL_KEY_JSON` or `INSTITUTIONAL_KEY_PATH`, with an optional Italian pair. Production without a key throws. Development may generate an ephemeral key. Rotation keeps in-flight nonces and publishes the previous public key until the envelope TTL ends. Pilot group 9 passed rotation, the Italian key id, the production fail-closed path, and the KMS fail-closed path.

`durableStore.ts` uses a process `Map` unless `SECURITY_STORE=file`, in which case each mutation rewrites one JSON file. The file header states that a second process on the same files will clobber them. Challenges, WebAuthn credentials, and sessions use this store. Private keys are not written there.

`firestoreRest.ts` is a Firestore v1 REST client. `sessionManager.ts` and `accessLogDb.ts` mirror sessions and access logs when `isFirestoreEnabled()` is true. Challenges, credentials, counters, and nonces are not Firestore documents. A failed Firestore call is logged and skipped.

`GET /api/metrics` is unauthenticated and returns clearance event counts and latency aggregates for the current process. `GET /api/health` returns `{ status: "healthy" }`.

The Content-Security-Policy on every response includes `frame-ancestors *`.

Google sign-in (`/api/auth/verify-google`) is a separate front door through `google-auth-library`. It is not an input to the range proof.

### 3.7 Build and CI

`Dockerfile` is a Node 20 multi-stage build that installs `python3` and `openssl` and runs `node dist/server.cjs`. There is no `.github/workflows` directory and no `.gitlab-ci.yml`.

---

## 4. Hosted app, observed 16 November 2026

App `eidas-node-1-2026-10-02-ed220-black-water-1048`, region `fra`, hostname `https://eidas-node-1-2026-10-02-ed220-black-water-1048.fly.dev`.

| Fact | Observation |
| :--- | :--- |
| Release | v10 complete, about 21:02 UTC. That lines up with `c79f6dc` (21:00 UTC) and precedes `1b9982f` (23:16 UTC). The running image does not contain the Firestore commit. |
| Machine | `d8d97690c9d708`, version 10, started 23:41:05Z when this probe woke it. `min_machines_running` is 0. Health check passing. |
| Image | `deployment-01M7K2JFMP4EGA7JTZE3TY0Y3W` |
| Env on the release | `NODE_ENV=production`, `ALLOW_PILOT_DEMO=true`, `SECURITY_STORE=file`, `PORT=3000`, `APP_ORIGIN` set to the Fly hostname |
| Volume | `bilanx_data`, 1 GB, encrypted, attached to that machine, created with the v10 window, mounted at `/app/data` |
| Secret names | `COOKIE_SECURE`, `GEMINI_API_KEY`, `GOOGLE_CLIENT_ID`, `INSTITUTIONAL_KEY_JSON`. No `GOOGLE_CLOUD_PROJECT`, `FIRESTORE_DATABASE_ID`, `USE_FIRESTORE`, or Italian key |
| `GET /api/health` | HTTP 200, `{"status":"healthy","timestamp":"2026-11-16T23:41:09.439Z"}` |
| `GET /api/v1/jwks` | HTTP 200. One active ES256 P-256 key, `kid` `p256-7e7062639a6873a2`, `jurisdiction` `CH` |
| `GET /api/metrics` | HTTP 200. All clearance counters 0. Counters are process-local and this machine had just started |
| `POST /api/v1/envelope/verify` with an empty signature | HTTP 200, `{"valid":false,"reason":"unsigned"}` |
| Response CSP | `frame-ancestors *`, matching `src/server/app.ts` |

The live process is production mode with the laboratory switches on: preset SAML is allowed, software attestation is allowed, the catalog is the compiled pilot catalog, and the signer is the env JWK. The volume gives that one machine a file store across sleep. It does not make a second machine safe, and it does not enable Firestore.

---

## 5. Boundary table

| Claim | Where it is implemented | External system contacted |
| :--- | :--- | :---: |
| Range proof | `src/lib/crypto/zkp/` | No |
| Clearance and envelope | `src/server/clearance.ts`, `src/lib/crypto/clearanceEnvelope.ts` | No |
| SAML 2.0 | `saml_engine/`, spawned by `samlBridge.ts` | No. Fixture certificates only |
| WebAuthn | `webauthnServer.ts`, `ctap2Harness.ts` | No. Software authenticator and an in-process AAGUID table |
| Product scan | `rfidCatalog.ts` | No. Static rows |
| Sessions and access logs | File store, plus Firestore when configured | Not on the current Fly release |
| Institutional signature | WebCrypto import of a JWK | No HSM |
| Google sign-in | `google-auth-library` on `/api/auth/verify-google` | Google, when a client calls it. Separate from clearance |
| CI | Absent | No |
| National eIDAS node, SPID, CIE | Absent | No |

---

## 6. Residual limits inside TRL 4

These are properties of the current design. They are why a green harness is not TRL 5.

1. **Two age signals.** The session boolean comes from the assertion `DateOfBirth`. The proof commits to a client-chosen integer at threshold 18. A caller who holds an adult session, a registered authenticator, and a fresh nonce can attach a proof of any secret in `18..273`. The proof does not show that the secret is the date of birth.
2. **The user key is presented, not enrolled.** The WebAuthn credential is enrolled and counted. The ECDSA key that signs the clearance message is whatever JWK the request carries.
3. **The pilot flag is the production config.** On the live app, preset citizens can mint SAML sessions, and `fmt:none` is accepted. A production boot without `ALLOW_PILOT_DEMO` refuses both. The deployed env sets the flag.
4. **Attestation is not pinned to a manufacturer root.** Packed chains are checked for time and parent signatures. `KNOWN_AAGUIDS` names devices. The harness writes the YubiKey AAGUID itself.
5. **Key custody is the process.** The private key is imported from `INSTITUTIONAL_KEY_JSON` into WebCrypto. Selecting `kms` aborts boot because no adapter is registered. There is no PKCS#11 module.
6. **Durability is one writer.** The file store comment states that a second process clobbers the JSON. Fly runs one shared-cpu machine and scales it to zero. Firestore code on `1b9982f` does not store nonces or credentials, and v10 does not run that code. Live secrets would not enable it anyway.
7. **The catalog is the product.** Eight signed rows and one public key in source stand in for a manufacturer PKI and a reader.
8. **Labels disagree.** Pilot chrome, the PDF generator, and `tests/pilot_sandbox_e2e_test.ts` say TRL 6. `SandboxDossier.tsx` says the project does not claim TRL 6 or 7. The harness result (243/0) is a laboratory result.
9. **`frame-ancestors *`** is on the live CSP. `/api/metrics` and `/api/v1/jwks` are unauthenticated. The JWKS is a public set. The metrics body is counts only.
10. **The 8-bit proof** cannot express an age gap above 255. There is no independent cryptographic review of the sigma protocol in this tree.

---

## 7. Conditions for TRL 5

TRL 5 is the same technology, validated in an environment that resembles the intended use. For this system that means all of the following, together:

1. The operational host runs with `ALLOW_PILOT_DEMO` unset, so preset minting and `fmt:none` stay refused.
2. A session's `isOver18` and the committed secret are the same issuer `DateOfBirth`, checked inside `verifyClearance`.
3. The authenticator is a persistent device whose attestation chain pins to a Metadata Service root the node trusts.
4. SAML metadata and assertions come from a real test IdP (a national pre-production SPID/CIE or an eIDAS connector), not `saml_engine/fixtures.py`.
5. The institutional private key is used through the KMS/HSM adapter that today fails closed, and the process never imports that private key.
6. Product status comes from a manufacturer registry the node does not compile in, or the RFID claim stays out of the readiness score.
7. Nonces, credentials, and revocation survive a second machine without a shared JSON file.

A Fly release of the current sandbox, including v10, does not meet those conditions.

TRL 6 would be a demonstration of that TRL 5 configuration in the relevant environment, with the relying party, the authenticator, and the IdP outside this repository. The current pilot banner is not that demonstration.

---

## 8. October report, corrected by this tree

The October document is not a description of `1b9982f`. The corrections that change a score or a boundary:

| October statement | This tree |
| :--- | :--- |
| Dual-key handshake is TRL 3, an ephemeral signature check | The handshake is the clearance path in §3.1. Scored TRL 4 |
| Age-gate verifies the proof and does not pin the threshold | HTTP pins the threshold byte to 18. `generateProof(5, 0)` is a math success and an HTTP failure |
| A missing cookie skips session policy | A missing cookie is `session_required`. Pilot assertion 10.8 passed |
| WebAuthn is a separate ceremony | Clearance rejects a body with no assertion (`second_factor_unbound`) |
| XXE control is only the regex `_DTD_REGEX` | Python uses expat doctype/entity handlers. The Node route still applies a regex reject before the spawn |
| RFID is only `DEFAULT_UHD_RFID_ASSERTIONS` | Clearance uses `rfidCatalog.ts` and verifies a manufacturer signature. There is still no reader, so the physical claim stays TRL 2 |
| Institutional keys have no publication story | JWKS plus a retired-key window for one envelope TTL. Custody stays a process JWK |
| Sessions, challenges, and credentials are process maps only | They are process maps, or one JSON file per map when `SECURITY_STORE=file`. The live app uses the file. Firestore is in `1b9982f` for sessions and access logs and is not on the live release |
| No deployment beyond `Dockerfile` and `fly.toml` | Release v10 is serving. It is the laboratory with a volume |

The October scores that still hold: overall TRL 4, range proof TRL 4, WebAuthn TRL 4, SAML TRL 4, physical RFID TRL 2, no CI, no live federation, no HSM.

---

## 9. Local remediation after this assessment

These edits are uncommitted on top of `1b9982f`. They were not deployed. Fly release v10 is unchanged, so the live CSP still has `frame-ancestors *` and the live `GET /api/metrics` is still the older build. The platform stays TRL 4.

What this tree now does:

1. `verifyClearance` opens the Pedersen commitment to the integer age stored from the assertion `DateOfBirth`. The opening is a request field. It is not inside the 1,355-byte proof and it is not in the signed message. A mismatch or a bad blinding factor returns `Range proof is not bound to the session age` and the audit reason `age_unbound`. A missing session age returns `Session age is missing`. Session policy still runs first.
2. ACS and `GET /saml/session` return that integer age to the prover. The access log and the clearance body do not.
3. `frame-ancestors` is `'self'` plus `TRUSTED_ORIGINS`.
4. `GET /api/metrics` requires an `OPERATOR` session. No cookie is 401. A demo cookie is 403.
5. `FileDurableMap` takes an exclusive lock, reloads, then writes. `commit` keeps the same object, so a later in-place mutation is the one that reaches disk. Two writers on one file keep each other's keys (stress A5 passed).
6. The mounted sandbox, the position-paper PDF, and the pilot banner say lab sandbox (TRL 4). The PDF no longer claims legal immunity.

Checks after the edits, on this machine: `npx tsc --noEmit` exit 0. `npm test` exit 0 (SAML 32 and 16, B2 14/14, dual-key 9/9 including the unbound cases, WebAuthn, Swiss, adversarial 27/27, pilot 243/0). `npm run test:stress` exit 0 with 52 passes, 0 failures, and 4 pre-existing findings (D9, B3, C8, D14).

Still open for TRL 5: `ALLOW_PILOT_DEMO`, no FIDO Metadata Service, fixture IdP only, the institutional key stays in the process, the catalog is compiled in, nonces are not shared across machines, and the proof is still 8 bits. The opening tells the verifier the age. It does not hide it.
