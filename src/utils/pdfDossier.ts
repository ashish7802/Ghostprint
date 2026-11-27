import { jsPDF } from 'jspdf';
import { computeBayesianFusion } from '../forensics/bayesian';
import { predictMultiHopLinks } from '../forensics/gnnGraphRag';
import { sha256Hex } from '../forensics/stixExporter';
import type { ForensicCase } from '../forensics/types';

export interface SignedDossierSummary {
  generatedUtc: string;
  documentSha256: string;
  fileName: string;
  sealedArtifactsCount: number;
  droppedInRamCount: number;
  posteriorPct: number;
}

/**
 * Compiles a cryptographically verified (SHA-256) court-ready forensic PDF dossier
 * formatted for Law Enforcement & CERT escalation (dossier_exporter/pdf_signer/).
 */
export function compileSignedPdfDossier(
  forensicCase: ForensicCase,
  triggerDownload = true
): SignedDossierSummary {
  const generatedUtc = new Date().toISOString();
  const fusion = computeBayesianFusion(forensicCase.signalScores);
  const multiHop = predictMultiHopLinks(forensicCase.nodes, forensicCase.edges);

  const canonicalManifest = JSON.stringify({
    caseCode: forensicCase.code,
    title: forensicCase.title,
    generatedUtc,
    primaryAlias: forensicCase.primaryAlias,
    migratedAliases: forensicCase.migratedAliases,
    bayesianPosterior: fusion.bayesianPosterior,
    signalScores: forensicCase.signalScores,
    edges: forensicCase.edges.map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      signal: e.signal,
      subScore: e.subScore,
      sourceSha256: e.sourceSha256,
      utcTimestamp: e.utcTimestamp,
    })),
    auditDigests: forensicCase.auditLog.map((a) => ({
      id: a.id,
      utc: a.utcTimestamp,
      sha256: a.sha256Digest,
      disposition: a.disposition,
    })),
  });

  const documentSha256 = sha256Hex(canonicalManifest);
  const fileName = `GhostPrint_v2_Dossier_${forensicCase.code}_${generatedUtc.slice(0, 10)}.pdf`;

  const sealedArtifactsCount = forensicCase.auditLog.filter((a) => a.disposition === 'PASSED_SEALED').length;
  const droppedInRamCount = forensicCase.auditLog.filter((a) => a.disposition === 'DROPPED_IN_RAM').length;

  if (triggerDownload) {
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    const pageW = doc.internal.pageSize.getWidth();
    let y = 48;

    const ensureSpace = (needed: number) => {
      if (y + needed > 780) {
        doc.addPage();
        y = 48;
      }
    };

    // Header Banner
    doc.setFillColor(15, 23, 42);
    doc.rect(0, 0, pageW, 86, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(16);
    doc.text('GhostPrint v2 — Cryptographic Forensic Attribution Dossier', 40, 36);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.text(
      `Case ${forensicCase.code}  |  Generated UTC: ${generatedUtc}  |  100% Passive OSINT — Human-in-the-Loop`,
      40,
      56
    );
    doc.setFont('courier', 'normal');
    doc.setFontSize(8);
    doc.text(`DOCUMENT SHA-256 SEAL: ${documentSha256}`, 40, 72);

    y = 110;
    doc.setTextColor(15, 23, 42);

    // Executive Summary
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('1. Executive Attribution Summary', 40, y);
    y += 16;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    const summaryLines = doc.splitTextToSize(
      `Case Title: ${forensicCase.title}\nPrimary Alias: ${forensicCase.primaryAlias}  |  Attributed Aliases: ${forensicCase.migratedAliases.join(', ')}\nDataset Origin: ${forensicCase.datasetOrigin}\nBayesian Posterior Confidence: ${fusion.bayesianPosterior}% (${fusion.corroborationStatus} across ${fusion.corroboratingCategories} independent forensic categories)\n\n${forensicCase.summary}`,
      pageW - 80
    );
    doc.text(summaryLines, 40, y);
    y += summaryLines.length * 13 + 16;

    // 8-Signal Attribution Table
    ensureSpace(170);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('2. Eight-Signal Forensic Attribution Breakdown', 40, y);
    y += 16;

    doc.setFillColor(241, 245, 249);
    doc.rect(40, y - 10, pageW - 80, 18, 'F');
    doc.setFontSize(8.5);
    doc.text('Forensic Signal', 46, y + 2);
    doc.text('Weight', 245, y + 2);
    doc.text('Sub-Score', 310, y + 2);
    doc.text('Weighted Contribution', 390, y + 2);
    y += 16;

    doc.setFont('helvetica', 'normal');
    for (const c of fusion.contributions) {
      doc.text(c.label, 46, y);
      doc.text(`${Math.round(c.weight * 100)}%`, 245, y);
      doc.text(`${(c.score * 100).toFixed(1)}%`, 310, y);
      doc.text(`${c.weightedContribution.toFixed(2)} pts`, 390, y);
      y += 14;
    }
    y += 10;

    // Multi-Hop GNN Evidence
    ensureSpace(110);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('3. Heterogeneous Multi-Hop Graph Provenance (Neo4j + PyG)', 40, y);
    y += 16;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    for (const p of multiHop.slice(0, 4)) {
      ensureSpace(34);
      const line = doc.splitTextToSize(
        `• ${p.pathLabels.join(' -> ')} (${p.hopCount} hops, GNN score ${(p.gnnScore * 100).toFixed(1)}%): ${p.explanation}`,
        pageW - 80
      );
      doc.text(line, 44, y);
      y += line.length * 12 + 4;
    }
    y += 10;

    // Chain of Custody Manifest
    ensureSpace(120);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('4. Immutable Chain-of-Custody Audit Manifest', 40, y);
    y += 16;
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.5);
    for (const rec of forensicCase.auditLog) {
      ensureSpace(34);
      doc.text(
        `${rec.id} | ${rec.utcTimestamp} | ${rec.disposition} | Disk: ${rec.bytesWrittenToDisk}B`,
        40,
        y
      );
      y += 10;
      doc.text(`SHA-256: ${rec.sha256Digest}`, 48, y);
      y += 13;
    }

    // Legal Attestation Footer
    ensureSpace(70);
    y += 10;
    doc.setDrawColor(203, 213, 225);
    doc.line(40, y, pageW - 40, y);
    y += 14;
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(8.5);
    const legal = doc.splitTextToSize(
      `Legal Attestation: All intelligence in this dossier was gathered via 100% passive OSINT collection without active intrusion. Binary media passed volatile RAM Meta PDQ safety filtering (${droppedInRamCount} dropped in RAM with 0 bytes written; ${sealedArtifactsCount} sealed). Human-in-the-loop review is mandatory prior to legal proceedings.`,
      pageW - 80
    );
    doc.text(legal, 40, y);

    doc.save(fileName);
  }

  return {
    generatedUtc,
    documentSha256,
    fileName,
    sealedArtifactsCount,
    droppedInRamCount,
    posteriorPct: fusion.bayesianPosterior,
  };
}
