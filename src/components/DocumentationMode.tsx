/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState } from 'react';
import { Download, Loader2, CheckCircle2, Printer } from 'lucide-react';
import { DK_SVS_POSITION_MARKDOWN, SandboxDossier } from '../sandbox/SandboxDossier';
import { generateDkSvsTechnicalPositionPaperPdf } from '../sandbox/lib/generateDkSvsPdf';

/**
 * Sole banner for the unified Directives page.
 * Badges, title, and role match the painted technical position paper.
 */
export default function DocumentationMode() {
  const [downloadSuccess, setDownloadSuccess] = useState(false);
  const [downloadPDFSuccess, setDownloadPDFSuccess] = useState(false);
  const [isGeneratingPDF, setIsGeneratingPDF] = useState(false);

  const handleDownload = () => {
    try {
      const blob = new Blob([DK_SVS_POSITION_MARKDOWN], { type: 'text/markdown;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', 'Project_Bilanx_DK-SVS_Technical_Position_Paper_v2.5.md');
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
      setDownloadSuccess(true);
      setTimeout(() => setDownloadSuccess(false), 3000);
    } catch (e) {
      console.error('Failed to export dossier', e);
    }
  };

  const handleDownloadPDF = async () => {
    setIsGeneratingPDF(true);
    try {
      await generateDkSvsTechnicalPositionPaperPdf();
      setDownloadPDFSuccess(true);
      setTimeout(() => setDownloadPDFSuccess(false), 3500);
    } catch (err) {
      console.error('Failed to generate PDF:', err);
    } finally {
      setIsGeneratingPDF(false);
    }
  };

  return (
    <div className="space-y-8 max-w-5xl mx-auto font-sans pb-12 animate-fadeIn">
      <div className="bg-[#0c1930] border border-[#1b3461] rounded-xl p-8 relative overflow-hidden shadow-lg">
        <div className="flex flex-wrap items-center gap-2 mb-4 relative z-10">
          <span className="bg-blue-900/80 text-blue-200 px-2.5 py-1 text-[10px] font-mono font-bold uppercase tracking-widest rounded border border-blue-700/50">
            SPECIFICATION v2.5
          </span>
          <span className="bg-slate-900/80 text-slate-400 px-2.5 py-1 text-[10px] font-mono tracking-widest rounded border border-slate-800">
            CLASSIFICATION: CONFIDENTIAL
          </span>
          <span className="bg-emerald-950/80 text-emerald-400 px-2.5 py-1 text-[10px] font-mono font-bold tracking-widest rounded border border-emerald-900/50">
            TRL 4: LAB VALIDATED
          </span>
        </div>
        <h1 className="text-2xl md:text-3xl font-extrabold text-white uppercase tracking-tight font-mono mb-3 relative z-10">
          Technical Position Paper: Project Bilanx DK-SVS
        </h1>
        <p className="text-sm text-slate-300 leading-relaxed max-w-4xl relative z-10">
          Comprehensive implementation-accurate specification for the Dual-Key Sovereign Validation System (DK-SVS) sandbox. This document serves as the official technical position paper reflecting the current lab-validated state (post Key-1 closure).
        </p>
        <div className="mt-6 flex flex-wrap gap-4 relative z-10">
          <button
            onClick={handleDownload}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded font-bold text-xs uppercase tracking-wider transition-all inline-flex items-center gap-2 cursor-pointer shadow-md"
          >
            <Download size={14} />
            {downloadSuccess ? 'Dossier Downloaded!' : 'Download Markdown (.md)'}
          </button>
          <button
            onClick={handleDownloadPDF}
            disabled={isGeneratingPDF}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded font-bold text-xs uppercase tracking-wider transition-all inline-flex items-center gap-2 cursor-pointer shadow-md disabled:opacity-70 disabled:cursor-not-allowed"
          >
            {isGeneratingPDF ? (
              <Loader2 size={14} className="animate-spin" />
            ) : downloadPDFSuccess ? (
              <CheckCircle2 size={14} className="text-emerald-400" />
            ) : (
              <Printer size={14} />
            )}
            {isGeneratingPDF ? 'Generating PDF...' : downloadPDFSuccess ? 'PDF Downloaded!' : 'Print Dossier / Save PDF'}
          </button>
        </div>
      </div>
      <SandboxDossier />
    </div>
  );
}
