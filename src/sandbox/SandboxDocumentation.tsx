import { FC } from 'react';

interface SandboxDocumentationProps {
  showDocumentation: boolean;
}

export const SandboxDocumentation: FC<SandboxDocumentationProps> = ({ showDocumentation }) => {
  if (!showDocumentation) return null;

  return (
    <section className="mb-8 p-6 bg-slate-50 border border-slate-200 rounded-lg shadow-sm text-sm text-slate-800">
      <div className="flex items-center justify-between mb-4 border-b border-slate-200 pb-3">
        <h2 className="text-lg font-semibold text-slate-900">Project Overview & Architecture Documentation</h2>
        <span className="text-[10px] font-bold tracking-wider px-2 py-0.5 rounded border uppercase text-emerald-700 bg-emerald-50 border-emerald-200">
          Lab sandbox (TRL 4)
        </span>
      </div>
      
      <div className="space-y-5">
        <div>
          <h3 className="font-medium text-slate-900 mb-1">Project BILANX DK-SVS & eIDAS 2.0 Sovereign Architecture</h3>
          <p className="text-slate-600">
            A laboratory sandbox for privacy-preserving Point-of-Sale (POS) authentication, software CTAP2 credentials, and fixture eIDAS SAML. The clearance omits the name and date of birth. The lab exercises Swiss FADP and Italian AgCom Resolution 9/24/CONS presets. It does not certify those instruments.
          </p>
        </div>
        
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <div>
            <h3 className="font-medium text-slate-900 mb-1">Cryptographic and regulatory pipeline (laboratory)</h3>
            <ul className="list-disc pl-5 text-slate-600 space-y-1">
              <li><strong>eIDAS SAML engine:</strong> SAML SP with a Python validation engine supporting RSA-SHA256, ECDSA P-256, anti-replay, and XSW checks on fixtures.</li>
              <li><strong>Dual-key validation:</strong> An ECDSA P-256 user signature and a 1,355-byte NIST P-256 B2 sigma range proof. The lab target for the POS envelope is under 1.5s.</li>
              <li><strong>Software authenticator:</strong> W3C WebAuthn with a CTAP2 harness. Packed attestation checks time and link signatures. There is no FIDO Metadata Service pin.</li>
            </ul>
          </div>

          <div>
            <h3 className="font-medium text-slate-900 mb-1">Architecture & Performance Invariants</h3>
            <ul className="list-disc pl-5 text-slate-600 space-y-1">
              <li>Built with <strong>React 19</strong> concurrent features (<code className="bg-slate-200 px-1 rounded text-slate-700">useTransition</code>, <code className="bg-slate-200 px-1 rounded text-slate-700">useActionState</code>).</li>
              <li>Optimized for <strong>Interaction to Next Paint (INP)</strong>, maintaining high-frame-rate UI during heavy cryptographic operations.</li>
              <li><strong>Minimised clearance:</strong> The signed envelope omits the name and date of birth. The session keeps the issuer age so the commitment can be opened. This is not a GDPR or FADP liability finding.</li>
            </ul>
          </div>
        </div>

        <div>
          <h3 className="font-medium text-slate-900 mb-1">Interoperability & Standards Compliance</h3>
          <p className="text-slate-600">
            The lab follows the shape of the European Union eIDAS SAML profile, Italian AgCom Delibera 9/24/CONS LoA High presets, and Swiss FADP retail age checks. It does not certify those instruments.
          </p>
        </div>
      </div>
    </section>
  );
};
