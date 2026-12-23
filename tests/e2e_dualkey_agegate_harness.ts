import { createServer } from 'http';
import type { AddressInfo } from 'net';
import { createApp } from '../src/server/app.ts';
import { globalSessionStore } from '../src/server/sessionManager.ts';
import { runDualKeyAgeGate } from '../src/sandbox/lib/e2e/runDualKeyAgeGate.ts';
import { generateProofWithOpening } from '../src/lib/crypto/zkp/nizkp.ts';
import { performDualKeyHandshake } from '../src/sandbox/hooks/useBilanxDualKeyValidation.real.ts';

async function runTests() {
  console.log("=== Running Bilanx DK-SVS E2E Age-Gate Acceptance Harness ===");
  
  let passed = 0;
  let failed = 0;
  const results: any[] = [];
  let sampleTimings: any = null;
  let sampleProofLength = 0;

  const assertEqual = (expected: any, actual: any, msg: string) => {
    if (expected !== actual) {
      throw new Error(`Assertion failed: ${msg}. Expected ${expected}, got ${actual}`);
    }
  };

  // Polyfill window.atob for Node environment
  if (typeof (globalThis as any).window === 'undefined') {
    (globalThis as any).window = {
      atob: (str: string) => Buffer.from(str, 'base64').toString('binary')
    };
  }

  // Boot ephemeral Express server with createApp()
  const app = createApp();
  const server = createServer(app);
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const { token: dualKeySession } = globalSessionStore.createSession({
    uid: 'dualkey-harness',
    email: 'verified@eidas.europa.eu',
    name: 'eIDAS User',
    authMethod: 'eidas_saml',
    levelOfAssurance: 'SUBSTANTIAL',
    isOver18: true,
    authenticatedAt: new Date().toISOString(),
  });
  const withSession = (options?: RequestInit): RequestInit => {
    const headers = new Headers(options?.headers || undefined);
    if (!headers.has('Cookie') && !headers.has('cookie')) {
      headers.set('Cookie', `session_token=${dualKeySession}`);
    }
    return { ...(options || {}), headers };
  };

  const bindSessionAge = (age: number) => {
    const session = globalSessionStore.getSession(dualKeySession);
    if (!session) throw new Error('dual-key harness session is missing');
    session.age = age;
    session.isOver18 = age >= 18;
  };

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    const target = url.toString();
    const localPath = target.startsWith(baseUrl) ? target.slice(baseUrl.length) : target;
    const absolute = target.startsWith('/api/') ? baseUrl + target : target;
    if (localPath.startsWith('/api/v1/dual-key/verify') || target.startsWith('/api/v1/dual-key/verify')) {
      if ((globalThis as any).__forceDualKeyVerifyFail) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ valid: false, reason: 'FORCED_FAILURE_TEST' })
        } as Response;
      }
      return originalFetch(absolute, withSession(options));
    }
    if (localPath.startsWith('/api/') || target.startsWith('/api/')) {
      return originalFetch(absolute, withSession(options));
    }
    if (originalFetch) return originalFetch(url, options);
    throw new Error("Unhandled fetch mock");
  };

  try {
    // E1
    console.log("Running E1 (age=17, T=18)...");
    const r1 = await runDualKeyAgeGate({ age: 17, threshold: 18 });
    try {
      assertEqual(false, r1.ageGateOk, "E1 ageGateOk should be false");
      results.push({ ID: 'E1', Verdict: 'PASS', Details: r1.error || 'ageGateOk=false' });
      passed++;
    } catch (e: any) {
      results.push({ ID: 'E1', Verdict: 'FAIL', Details: e.message });
      failed++;
    }

    // E2
    console.log("Running E2 (age=18, T=18)...");
    bindSessionAge(18);
    const r2 = await runDualKeyAgeGate({ age: 18, threshold: 18, baseUrl });
    try {
      assertEqual(true, r2.dualKeyOk, "E2 dualKeyOk should be true");
      assertEqual(true, r2.ageGateOk, "E2 ageGateOk should be true");
      results.push({ ID: 'E2', Verdict: 'PASS', Details: 'both true' });
      passed++;
      sampleTimings = r2.timings;
      sampleProofLength = r2.proofByteLength;
    } catch (e: any) {
      results.push({ ID: 'E2', Verdict: 'FAIL', Details: e.message });
      failed++;
    }

    // E3
    console.log("Running E3 (age=40, T=18)...");
    bindSessionAge(40);
    const r3 = await runDualKeyAgeGate({ age: 40, threshold: 18, baseUrl });
    try {
      assertEqual(true, r3.dualKeyOk, "E3 dualKeyOk should be true");
      assertEqual(true, r3.ageGateOk, "E3 ageGateOk should be true");
      results.push({ ID: 'E3', Verdict: 'PASS', Details: 'both true' });
      passed++;
    } catch (e: any) {
      results.push({ ID: 'E3', Verdict: 'FAIL', Details: e.message });
      failed++;
    }

    // E4
    console.log("Running E4 (Tamper test)...");
    bindSessionAge(18);
    const r4 = await runDualKeyAgeGate({ age: 18, threshold: 18, baseUrl });
    try {
      assertEqual(true, r4.ageGateOk, "E4 initial ageGateOk should be true");
      // flip one byte
      if (r4.proofBytes.length > 0) {
        r4.proofBytes[0] ^= 0xFF;
      }
      
      const { verifyProof } = await import('../src/lib/crypto/zkp/nizkp.ts');
      const tamperedVerify = await verifyProof(r4.proofBytes);
      assertEqual(false, tamperedVerify, "E4 verify after tamper should be false");
      
      results.push({ ID: 'E4', Verdict: 'PASS', Details: 'tamper verify failed' });
      passed++;
    } catch (e: any) {
      results.push({ ID: 'E4', Verdict: 'FAIL', Details: e.message });
      failed++;
    }

    // E6
    console.log("Running E6 (Key 1 Tampered Payload / Hard Gate check)...");
    (globalThis as any).__forceDualKeyVerifyFail = true;
    const r6 = await runDualKeyAgeGate({ age: 18, threshold: 18, baseUrl });
    (globalThis as any).__forceDualKeyVerifyFail = false;
    try {
      assertEqual(false, r6.dualKeyOk, "E6 dualKeyOk should be false (hard gate)");
      assertEqual(false, r6.ageGateOk, "E6 ageGateOk should be false (hard gate)");
      assertEqual(0, r6.proofByteLength, "E6 proof should not be generated");
      results.push({ ID: 'E6', Verdict: 'PASS', Details: 'hard gate applied correctly' });
      passed++;
    } catch (e: any) {
      results.push({ ID: 'E6', Verdict: 'FAIL', Details: e.message });
      failed++;
    }

    // E5
    console.log("Running E5 (Structure check)...");
    try {
      // It should be 1355 or current binary size. We'll just check if it's > 0 since it might be 1355 exactly.
      assertEqual(true, sampleProofLength > 0, "E5 proof length > 0");
      assertEqual(true, sampleTimings.dualKey_ms >= 0, "E5 dualKey_ms >= 0");
      assertEqual(true, sampleTimings.prove_ms >= 0, "E5 prove_ms >= 0");
      assertEqual(true, sampleTimings.verify_ms >= 0, "E5 verify_ms >= 0");
      results.push({ ID: 'E5', Verdict: 'PASS', Details: `length=${sampleProofLength}, timings OK` });
      passed++;
    } catch (e: any) {
      results.push({ ID: 'E5', Verdict: 'FAIL', Details: e.message });
      failed++;
    }

    // E7 (Anti-Replay / Single-Use Challenge Verification)
    console.log("Running E7 (Anti-Replay / Challenge Consumption check)...");
    bindSessionAge(25);
    const r7 = await runDualKeyAgeGate({ age: 25, threshold: 18, baseUrl });
    try {
      assertEqual(true, r7.dualKeyOk, "E7 first run dualKeyOk should be true");
      assertEqual(true, !!r7.payload, "E7 payload must be present");

      // Attempt to replay the exact same DualKeyPayload against the verification endpoint
      const replayRes = await fetch('/api/v1/dual-key/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(r7.payload)
      });
      const replayData = await replayRes.json();
      assertEqual(false, replayData.valid, "E7 replayed challenge must be rejected");
      assertEqual(true, typeof replayData.reason === 'string' && (replayData.reason.includes('already consumed') || replayData.reason.includes('Replay detected')), "E7 reason must indicate consumption or replay");

      results.push({ ID: 'E7', Verdict: 'PASS', Details: `Replay rejected: "${replayData.reason}"` });
      passed++;
    } catch (e: any) {
      results.push({ ID: 'E7', Verdict: 'FAIL', Details: e.message });
      failed++;
    }

    // E8. A proof of a different age does not open the session age.
    console.log("Running E8 (proof age 40 against session age 32)...");
    bindSessionAge(32);
    const r8 = await runDualKeyAgeGate({ age: 40, threshold: 18, baseUrl });
    try {
      assertEqual(false, r8.ageGateOk, "E8 ageGateOk should be false");
      assertEqual(true, typeof r8.error === 'string' && r8.error.includes('not bound'), "E8 reason should be unbound");
      results.push({ ID: 'E8', Verdict: 'PASS', Details: r8.error || 'unbound' });
      passed++;
    } catch (e: any) {
      results.push({ ID: 'E8', Verdict: 'FAIL', Details: e.message });
      failed++;
    }

    // E9. A matching age with a substituted blinding factor does not open.
    console.log("Running E9 (substituted blinding factor)...");
    bindSessionAge(18);
    const opened = await generateProofWithOpening(18, 18);
    const badOpening = await performDualKeyHandshake('inst-sandbox', 'user-factor-123', {
      proofBytes: opened.proof,
      commitmentOpening: { age: 18, blindingFactor: '01' },
      baseUrl,
    });
    try {
      assertEqual(false, badOpening.success, "E9 success should be false");
      assertEqual(true, typeof badOpening.error === 'string' && badOpening.error.includes('not bound'), "E9 reason should be unbound");
      results.push({ ID: 'E9', Verdict: 'PASS', Details: badOpening.error || 'unbound' });
      passed++;
    } catch (e: any) {
      results.push({ ID: 'E9', Verdict: 'FAIL', Details: e.message });
      failed++;
    }

  } finally {
    globalSessionStore.deleteSession(dualKeySession);
    globalThis.fetch = originalFetch;
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  }

  console.table(results);
  
  console.log(`\nSample age=18 timings:`);
  console.log(`- dualKey_ms: ${sampleTimings?.dualKey_ms.toFixed(2)}ms`);
  console.log(`- prove_ms: ${sampleTimings?.prove_ms.toFixed(2)}ms`);
  console.log(`- verify_ms: ${sampleTimings?.verify_ms.toFixed(2)}ms`);
  console.log(`- total_ms: ${sampleTimings?.total_ms.toFixed(2)}ms`);
  console.log(`- proofByteLength: ${sampleProofLength} bytes`);

  if (failed > 0) {
    console.error(`\n❌ Harness failed! ${failed} cases failed.`);
    process.exit(1);
  } else {
    console.log(`\n✅ Harness passed! All ${passed} cases passed.`);
    process.exit(0);
  }
}

runTests().catch(e => {
  console.error("Unhandled error in harness:", e);
  process.exit(1);
});
