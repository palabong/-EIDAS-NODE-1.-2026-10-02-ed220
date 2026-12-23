/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { jsPDF } from 'jspdf';

/**
 * PDF of the painted eight-section technical position paper.
 * Figures and the signed-message format match SandboxDossier.
 */
export async function generateDkSvsTechnicalPositionPaperPdf(): Promise<void> {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = 210;
  const pageHeight = 297;
  const margin = 20;
  const contentWidth = pageWidth - margin * 2;
  let currentY = 22;

  const ensure = (height: number) => {
    if (currentY + height > pageHeight - 18) {
      doc.addPage();
      currentY = 22;
    }
  };

  const addText = (text: string, fontSize = 10, style: 'normal' | 'bold' | 'italic' = 'normal') => {
    doc.setFont('Helvetica', style);
    doc.setFontSize(fontSize);
    doc.setTextColor(51, 65, 85);
    const lines = doc.splitTextToSize(text, contentWidth);
    const height = lines.length * (fontSize * 0.35 + 1.2);
    ensure(height);
    doc.text(lines, margin, currentY);
    currentY += height + 3;
  };

  const addHeading = (text: string, level: 1 | 2) => {
    const size = level === 1 ? 13 : 11;
    ensure(size);
    doc.setFont('Helvetica', 'bold');
    doc.setFontSize(size);
    doc.setTextColor(12, 25, 48);
    doc.text(text, margin, currentY);
    currentY += size * 0.45 + 3;
  };

  doc.setFont('Helvetica', 'bold');
  doc.setFontSize(16);
  doc.setTextColor(12, 25, 48);
  const titleLines = doc.splitTextToSize('Technical Position Paper: Project Bilanx DK-SVS', contentWidth);
  doc.text(titleLines, margin, currentY);
  currentY += titleLines.length * 7 + 4;

  addText('Specification v2.5  ·  Classification: Confidential  ·  TRL 4: Lab Validated', 9, 'bold');
  addText('Comprehensive implementation-accurate specification for the Dual-Key Sovereign Validation System (DK-SVS) sandbox. This document serves as the official technical position paper reflecting the current lab-validated state (post Key-1 closure).');

  addHeading('1. Executive Summary', 1);
  addText('The Dual-Key Sovereign Validation System (DK-SVS) is an architectural model for privacy-preserving regulatory enforcement at the retail edge. As of July 2026, the Project Bilanx DK-SVS sandbox has achieved Technology Readiness Level (TRL) 4 (lab validation).');
  addText('The current environment demonstrates a functional, dual-key cryptographic path where both keys undergo explicit server-side verification:');
  addText('Key 1 (Institutional Binding): Validated via ECDSA P-256 over a strict payload structure.');
  addText('Key 2 (Age-Gate NIZKP): Validated via Non-Interactive Zero-Knowledge Proofs (NIZKP) using Pedersen commitments and an 8-bit range proof (B2).');
  addText('Notice: This document serves as an implementation-accurate representation of the current sandbox state. It explicitly supersedes previous versions that framed Key 1 as a local-only handshake and removes unevidenced performance or semantic claims.');

  addHeading('2. Problem Statement', 1);
  addText('Traditional regulatory checks at the retail edge (e.g., age verification for restricted goods) require the exchange of Personally Identifiable Information (PII) or rely on visual inspection. This introduces GDPR liabilities, operational friction, and vulnerability to circumvention.');
  addText('DK-SVS aims to decouple the proof of eligibility from the identity of the citizen, providing a Zero-PII validation path suitable for high-volume transactions, acting as a potential downstream consumer of eIDAS/EUDI identity assertions.');

  addHeading('3. System Overview — Dual-Key Model', 1);
  addText('The core of the system is the Dual-Key orchestrator. Both keys must be validated for a transaction to proceed.');
  addHeading('3.1 Key 1: Institutional Binding', 2);
  addText('Key 1 represents the user\'s registered device or credential binding. Mechanism: ECDSA P-256 signature over a specific challenge.');
  addText('Validation path: one clearance body goes to POST /api/v1/dual-key/verify, which is the same handler as POST /api/v1/age-gate/verify. The server checks the user signature over challengeId:secondFactorHash:proofSha256Hex.');
  addText('Orchestration constraint: the range proof is built before that POST. A rejected signature or proof fails the clearance and the orchestrator discards the proof bytes. A bad signature does not consume the nonce.');
  addHeading('3.2 Key 2: Age-Gate NIZKP', 2);
  addText('Key 2 represents the specific semantic predicate (e.g., "Over 18"). Mechanism: a Non-Interactive Zero-Knowledge Proof using Pedersen commitments on NIST P-256 with a NUMS generator H and a B2 8-bit bit-decomposition range proof.');
  addText('The same clearance body carries the 1,355-byte proof. Server policy accepts threshold 18 only. verifyProof stays a math check and honors the threshold byte inside the proof.');

  addHeading('4. Cryptographic Architecture & Wire Formats', 1);
  addHeading('4.1 Key 1 (ECDSA) & Payload', 2);
  addText('Curve: NIST P-256. Algorithm: ECDSA with SHA-256. Format: raw IEEE P1363 (r||s) signature encoding.');
  addText('DualKeyPayload fields: v = 1; challengeId; secondFactorHash (hex lowercase SHA-256); userPublicKey (EC P-256 public JWK only, no d); userSignature (base64url, no padding, raw P1363); optional clientTs (not signed).');
  addText('Canonical signed message (UTF-8): challengeId:secondFactorHash:proofSha256Hex');
  addHeading('4.2 Key 2 (NIZKP Range Proof)', 2);
  addText('Curve: NIST P-256 (@noble/curves). Commitment scheme: Pedersen commitments. Range proof scheme: B2 bit-decomposition (8-bit). Proof size: exactly 1355 bytes.');

  addHeading('5. Security Properties — Honest Assessment', 1);
  addText('Zero-PII Transmission — Verified. The server receives only public keys, hashes, signatures, and ZK proofs. No personal data is transmitted.');
  addText('Server-Side Authorization — Verified. Both Key 1 and Key 2 require explicit cryptographic verification by the server endpoints.');
  addText('Fail-Closed Design — Verified. The orchestrator terminates if Key 1 fails; invalid Key 1 payloads are caught (lab-validated via tamper test E6).');
  addText('Replay Protection — Partial. challengeId prevents basic replay, but comprehensive nonce management and expiration are scope for higher TRLs.');
  addText('Hardware Security — Not Evidenced. Keys are currently stored in browser software (IndexedDB/CryptoKey). No secure enclave or HSM integration is present.');

  addHeading('6. Performance & Measurement', 1);
  addText('Performance metrics are derived from the latest F4-class measurement campaign (N=30, 0 failures) running in the sandbox environment.');
  addText('dualKey_ms: ~12 ms (client Key 1 exec). server_dual_key_verify_ms: ~6 ms (server Key 1 verify). prove_ms: ~285-300 ms (client Key 2 B2 prove). verify_ms: ~350 / ~344 ms (server Key 2 B2 verify). total_ms: ~650-680 ms (full end-to-end). proofByteLength: 1355 B (fixed size).');

  addHeading('7. Explicit Non-Claims & Limits', 1);
  addText('To maintain transparency and auditability, the project explicitly disclaims the following:');
  addText('We do not claim TRL 6 or 7.');
  addText('We do not claim full-path execution under 150ms.');
  addText('We do not claim implementation of product-legitimacy, fiscal-stamp, or EMCS validation logic.');
  addText('We do not claim production-ready integration with European digital identity infrastructure (eIDAS/EUDI). eIDAS-Node 3.1.0 is a reference architecture only; EUDI is a target only.');
  addText('We do not claim national-scale or POS production deployment readiness.');

  addHeading('8. Compliance Checklist', 1);
  addText('Dual-Key orchestration enforces a fail-closed constraint.');
  addText('Key 1 is server-verified via ECDSA P-256.');
  addText('Key 2 is server-verified via B2 Range Proof (1355 bytes).');
  addText('TRL 4 boundaries strictly observed.');
  addText('Zero-PII transmission confirmed in payloads & no tracking/linkability across sessions.');
  addText('eIDAS Constraint Pack v0.4 & ARF v3.0.0 rules enforced (LoA High, ISO 18013-5 / SD-JWT VC format compatibility, zero server retrieval).');
  addText('Performance baseline documented (N=30, ~650ms E2E).');

  const totalPages = doc.getNumberOfPages();
  for (let i = 1; i <= totalPages; i++) {
    doc.setPage(i);
    doc.setFont('Helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(120, 120, 120);
    doc.text('PROJECT BILANX — DK-SVS TECHNICAL POSITION PAPER v2.5', margin, 12);
    doc.setDrawColor(220, 220, 220);
    doc.line(margin, 14, pageWidth - margin, 14);
    doc.line(margin, pageHeight - 15, pageWidth - margin, pageHeight - 15);
    doc.text('CLASSIFICATION: CONFIDENTIAL', margin, pageHeight - 10);
    doc.text(`Page ${i} of ${totalPages}`, pageWidth - margin - 18, pageHeight - 10);
  }

  doc.save('Project_Bilanx_DK-SVS_Technical_Position_Paper_v2.5.pdf');
}
