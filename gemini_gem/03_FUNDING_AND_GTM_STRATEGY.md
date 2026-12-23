# Project Bilanx — Commercialization, Funding & Regulatory Strategy

## 1. Strategic Sequencing (Non-Negotiable Order)

1. **Phase 0 — Non-Dilutive Funding First:**
   - Prioritize non-dilutive capital before any equity dilution:
     - **Smart&Start Italia** (Invitalia)
     - **FESR Toscana** (regional R&D / digital transition)
     - **EU Cascade Funding / F6S** (eIDAS 2.0 / privacy-enhancing tech / cyber calls)
2. **Italy-First Pilot (Zero-PII Constraint):**
   - Anchor on **Hastega** Zero-PII architectural constraint: prove age/entitlement (`isOver18`, `isOver21`, LoA) and excise clearance without retaining PII, DOB, or biometric templates on merchant or central servers.
3. **Outbound Batch B — POS & Payment Integrators:**
   - Primary integration targets for retail age-gated & excise-controlled checkout (tobacco, nicotine, alcohol, gaming):
     - **Logista Strator** (tobacco/retail POS backbone)
     - **Zucchetti TCPOS**
     - **Nexi**
     - **Gataca**
     - **Cassa in Cloud / Tilby**
4. **Swiss 90-Day FADP / Retail Demo Track:**
   - Parallel demonstration track leveraging Swiss **FADP** (Federal Act on Data Protection) compliance, offline QR clearance envelopes, and audit certificate PDFs (`13 KB` verifiable artifact) for Swiss retail/cantonal evaluators.

---

## 2. Nick Nailor Regulatory & Stakeholder Framing Matrix

| Audience | Primary Pain Point | DK-SVS Reframe |
| :--- | :--- | :--- |
| **EU Regulators / eIDAS Working Groups** | **80% distance-check failure rate** & invasive ID-upload honeypots. | DK-SVS eliminates central ID honeypots via 1,355-byte client-side ZKP while preserving institutional cryptographic accountability (Key 1). |
| **Ministries of Finance / Excise Authorities** | Illicit trade, tax gap leakage, unverifiable age/excise at point of sale. | Every clearance emits a signed, non-replayable institutional envelope & allow-listed audit trail without creating GDPR liability. |
| **Tobacco / Nicotine / Age-Restricted Brands (PMI/BAT)** | Aggressive youth-access litigation vs. friction at retail checkout. | Turn compliance from a legal cost center into a mathematically provable shield (`isOver18` / CTAP2 + Zero-PII) that protects adult consumer privacy. |
| **POS Integrators (Strator, TCPOS, Nexi, Tilby)** | Slow hardware upgrades, GDPR exposure, downtime risk. | Pure-JS/REST integration, ~680–850 ms E2E, offline-verifiable QR envelopes, zero PII stored on till. |
| **Libertarian / Privacy Advocates** | State digital IDs = mass surveillance. | Zero-Knowledge proof reveals **1 bit** (`>= 18` or `>= 21`), mathematically hiding exact DOB and identity from the merchant. |
