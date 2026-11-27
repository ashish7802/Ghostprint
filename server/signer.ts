import crypto from 'node:crypto';
import { jsPDF } from 'jspdf';
import { computeBayesianFusion } from '../src/forensics/bayesian';
import { predictMultiHopLinks } from '../src/forensics/gnnGraphRag';
import type { ForensicCase } from '../src/forensics/types';

export interface ServerSignedDossierResponse {
  signatureId: string;
  fileName: string;
  generatedUtc: string;
  documentSha256: string;
  ed25519Signature: string;
  publicKeyPem: string;
  publicKeyFingerprint: string;
  canonicalManifest: string;
  sealedArtifactsCount: number;
  droppedInRamCount: number;
  posteriorPct: number;
  auditRecordIds: string[];
  pdfBase64: string;
}

export class ServerEd25519Signer {
  private readonly privateKey: crypto.KeyObject;
  private readonly publicKey: crypto.KeyObject;
  public readonly publicKeyPem: string;
  public readonly publicKeyFingerprint: string;
  public readonly keySource: 'env' | 'ephemeral_ram';

  constructor() {
    const envPemB64 = process.env.GHOSTPRINT_ED25519_PRIVATE_KEY?.trim();
    if (envPemB64) {
      const pemText = envPemB64.includes('BEGIN PRIVATE KEY')
        ? envPemB64
        : Buffer.from(envPemB64, 'base64').toString('utf8');
      this.privateKey = crypto.createPrivateKey(pemText);
      this.publicKey = crypto.createPublicKey(this.privateKey);
      this.keySource = 'env';
    } else {
      const pair = crypto.generateKeyPairSync('ed25519');
      this.privateKey = pair.privateKey;
      this.publicKey = pair.publicKey;
      this.keySource = 'ephemeral_ram';
    }

    this.publicKeyPem = this.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    this.publicKeyFingerprint = crypto
      .createHash('sha256')
      .update(this.publicKeyPem)
      .digest('hex');
  }

  public signManifest(canonicalManifest: string): { sha256: string; signatureHex: string } {
    const sha256 = crypto.createHash('sha256').update(canonicalManifest, 'utf8').digest('hex');
    const signature = crypto.sign(null, Buffer.from(canonicalManifest, 'utf8'), this.privateKey);
    return {
      sha256,
      signatureHex: signature.toString('hex'),
    };
  }

  public verifyManifest(canonicalManifest: string, signatureHex: string): boolean {
    try {
      const sigBuf = Buffer.from(signatureHex, 'hex');
      if (sigBuf.length !== 64) return false;
      return crypto.verify(null, Buffer.from(canonicalManifest, 'utf8'), this.publicKey, sigBuf);
    } catch {
      return false;
    }
  }

  public compileAndSignPdfDossier(forensicCase: ForensicCase): ServerSignedDossierResponse {
    const generatedUtc = new Date().toISOString();
    const fusion = computeBayesianFusion(forensicCase.signalScores);
    const multiHop = predictMultiHopLinks(forensicCase.nodes, forensicCase.edges);
    const auditRecordIds = forensicCase.auditLog.map((a) => a.id);

    const canonicalManifest = JSON.stringify({
      caseCode: forensicCase.code,
      title: forensicCase.title,
      generatedUtc,
      primaryAlias: forensicCase.primaryAlias,
      migratedAliases: forensicCase.migratedAliases,
      bayesianPosterior: fusion.bayesianPosterior,
      corroborationStatus: fusion.corroborationStatus,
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

    const { sha256: documentSha256, signatureHex: ed25519Signature } =
      this.signManifest(canonicalManifest);

    const sealedArtifactsCount = forensicCase.auditLog.filter(
      (a) => a.disposition === 'PASSED_SEALED'
    ).length;
    const droppedInRamCount = forensicCase.auditLog.filter(
      (a) => a.disposition === 'DROPPED_IN_RAM'
    ).length;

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
    doc.rect(0, 0, pageW, 102, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(15);
    doc.text('GhostPrint v2 — Server-Signed Ed25519 Forensic Dossier', 40, 32);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.text(
      `Case ${forensicCase.code}  |  Generated UTC: ${generatedUtc}  |  100% Passive OSINT`,
      40,
      50
    );
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.5);
    doc.text(`MANIFEST SHA-256: ${documentSha256}`, 40, 66);
    doc.text(`ED25519 SIG (HEX): ${ed25519Signature.slice(0, 64)}...`, 40, 79);
    doc.text(`PUBKEY FINGERPRINT: ${this.publicKeyFingerprint}`, 40, 92);

    y = 124;
    doc.setTextColor(15, 23, 42);

    // 1. Executive Summary
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('1. Executive Attribution Summary', 40, y);
    y += 16;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    const summaryLines = doc.splitTextToSize(
      `Case Title: ${forensicCase.title}\nPrimary Alias: ${forensicCase.primaryAlias}  |  Attributed Aliases: ${forensicCase.migratedAliases.join(', ')}\nDataset Origin: ${forensicCase.datasetOrigin}\nServer Bayesian Posterior: ${fusion.bayesianPosterior}% (${fusion.corroborationStatus} across ${fusion.corroboratingCategories} independent forensic categories)\n\n${forensicCase.summary}`,
      pageW - 80
    );
    doc.text(summaryLines, 40, y);
    y += summaryLines.length * 13 + 16;

    // 2. Eight-Signal Table
    ensureSpace(170);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('2. Eight-Signal Forensic Attribution Breakdown (Server Computed)', 40, y);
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

    // 3. Multi-Hop GNN Evidence
    ensureSpace(100);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('3. Heterogeneous Multi-Hop Graph Provenance', 40, y);
    y += 16;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    for (const p of multiHop.slice(0, 4)) {
      ensureSpace(34);
      const line = doc.splitTextToSize(
        `- ${p.pathLabels.join(' -> ')} (${p.hopCount} hops, GNN score ${(p.gnnScore * 100).toFixed(1)}%): ${p.explanation}`,
        pageW - 80
      );
      doc.text(line, 44, y);
      y += line.length * 12 + 4;
    }
    y += 10;

    // 4. Chain of Custody Manifest
    ensureSpace(110);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('4. Append-Only Database Chain-of-Custody Manifest', 40, y);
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

    // 5. Full Ed25519 Signature Block
    ensureSpace(90);
    y += 10;
    doc.setDrawColor(203, 213, 225);
    doc.line(40, y, pageW - 40, y);
    y += 14;
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.5);
    const sigLines = doc.splitTextToSize(
      `ED25519 SIGNATURE (128 HEX CHARS): ${ed25519Signature}`,
      pageW - 80
    );
    doc.text(sigLines, 40, y);
    y += sigLines.length * 11 + 6;
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(8.5);
    const legal = doc.splitTextToSize(
      `Human-in-the-Loop Attestation: All intelligence was collected via passive OSINT without active intrusion. Binary media cleared RAM-only Meta PDQ filtering (${droppedInRamCount} dropped in RAM with 0B disk written; ${sealedArtifactsCount} sealed).`,
      pageW - 80
    );
    doc.text(legal, 40, y);

    const pdfArrayBuffer = doc.output('arraybuffer');
    const pdfBase64 = Buffer.from(pdfArrayBuffer).toString('base64');
    const fileName = `GhostPrint_v2_Ed25519_${forensicCase.code}_${generatedUtc.slice(0, 10)}.pdf`;
    const signatureId = `SIG-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;

    return {
      signatureId,
      fileName,
      generatedUtc,
      documentSha256,
      ed25519Signature,
      publicKeyPem: this.publicKeyPem,
      publicKeyFingerprint: this.publicKeyFingerprint,
      canonicalManifest,
      sealedArtifactsCount,
      droppedInRamCount,
      posteriorPct: fusion.bayesianPosterior,
      auditRecordIds,
      pdfBase64,
    };
  }
}
