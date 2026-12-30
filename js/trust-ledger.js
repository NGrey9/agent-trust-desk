// Cryptographic SHA-256 Trust Ledger with deterministic version counter and rug-pull drift detection.

import { auditAgentBundle } from "./audit-engine.js";
import { getFixtureById } from "./sample-manifests.js";

const STORAGE_KEY = "agent_trust_desk_ledger_v1";
const VALID_DISPOSITIONS = new Set(["approve", "quarantine", "reject"]);

function buildSeededBaseline() {
  const baseline = getFixtureById("tidewhistle-verified");
  const report = auditAgentBundle(baseline.bundle, {
    id: baseline.id,
    title: baseline.title,
    domain: baseline.domain,
  });
  return {
    attestationId: "ATT-BASE-01",
    targetId: baseline.id,
    targetTitle: baseline.title,
    domain: baseline.domain,
    sha256: report.sha256,
    sha256Short: report.sha256Short,
    score: report.score,
    grade: report.grade,
    verdict: report.verdict,
    disposition: "approve",
    reviewerLabel: "NANDA Reference Baseline",
    rationale: "Verified zero-finding Open Agentic Web MVP baseline manifest.",
    status: "active",
    recordedAt: "2026-12-30T00:00:00Z",
    revokedAt: null,
    revocationReason: null,
  };
}

/**
 * Manages pinned SHA-256 manifest attestations and rug-pull drift detection.
 */
export class TrustLedger {
  constructor(storage = null) {
    this.storage = storage;
    this.entries = [];
    this.nextSeq = 2;
    this.load();
  }

  /**
   * Initialize from browser localStorage when available, or seed the verified baseline.
   */
  load() {
    if (this.storage) {
      try {
        const raw = this.storage.getItem(STORAGE_KEY);
        if (raw) {
          const parsed = JSON.parse(raw);
          if (Array.isArray(parsed.entries) && parsed.entries.length > 0) {
            this.entries = parsed.entries;
            this.nextSeq = Number.isInteger(parsed.nextSeq) ? parsed.nextSeq : parsed.entries.length + 1;
            return;
          }
        }
      } catch (_err) {
        // Fall back to clean baseline when storage is unreadable.
      }
    }
    this.entries = [buildSeededBaseline()];
    this.nextSeq = 2;
    this.save();
  }

  /**
   * Persist ledger entries to browser storage if available.
   */
  save() {
    if (!this.storage) {
      return;
    }
    try {
      this.storage.setItem(STORAGE_KEY, JSON.stringify({
        entries: this.entries,
        nextSeq: this.nextSeq,
      }));
    } catch (_err) {
      // Storage quota or privacy mode; keep in-memory state consistent.
    }
  }

  /**
   * Return plain JSON copies of all attestations.
   *
   * :return: Array of attestation objects.
   */
  listEntries() {
    return this.entries.map((entry) => ({ ...entry }));
  }

  /**
   * Find the newest active attestation for a target manifest ID.
   *
   * :param targetId: Fixture or custom manifest ID.
   * :return: Active attestation copy or null.
   */
  findActiveForTarget(targetId) {
    for (let i = this.entries.length - 1; i >= 0; i -= 1) {
      if (this.entries[i].targetId === targetId && this.entries[i].status === "active") {
        return { ...this.entries[i] };
      }
    }
    return null;
  }

  /**
   * Check whether the current manifest digest drifted from an active pinned attestation.
   *
   * :param report: Current audit report from auditAgentBundle().
   * :return: {state: "unpinned"|"intact"|"drifted", pinned, currentSha256}.
   */
  checkDrift(report) {
    const pinned = this.findActiveForTarget(report.id);
    if (!pinned) {
      return {
        state: "unpinned",
        pinned: null,
        currentSha256: report.sha256,
      };
    }
    const drifted = pinned.sha256 !== report.sha256;
    return {
      state: drifted ? "drifted" : "intact",
      pinned,
      currentSha256: report.sha256,
    };
  }

  /**
   * Read-only validation for committing a new SHA-256 trust attestation.
   *
   * :param args: {reviewerLabel, disposition, rationale, expectedVersion}.
   * :param currentReport: Currently loaded audit report.
   * :param currentVersion: Current workbench state version counter.
   * :return: {ok: true, preview} or {ok: false, reason, field}.
   */
  checkCommit(args, currentReport, currentVersion) {
    if (!currentReport) {
      return { ok: false, reason: "Load or audit a manifest before recording an attestation.", field: "manifest" };
    }
    if (!Number.isInteger(args?.expectedVersion) || args.expectedVersion !== currentVersion) {
      return {
        ok: false,
        reason: `Workbench state changed (expected version ${args?.expectedVersion}, current is ${currentVersion}). Read the latest workbench state before pinning.`,
        field: "expectedVersion",
      };
    }
    const reviewer = String(args?.reviewerLabel ?? "").trim();
    if (reviewer.length < 2 || reviewer.length > 80) {
      return { ok: false, reason: "Reviewer label must be between 2 and 80 characters.", field: "reviewerLabel" };
    }
    const disposition = String(args?.disposition ?? "").trim().toLowerCase();
    if (!VALID_DISPOSITIONS.has(disposition)) {
      return { ok: false, reason: 'Disposition must be "approve", "quarantine", or "reject".', field: "disposition" };
    }
    const rationale = String(args?.rationale ?? "").trim();
    if (rationale.length < 3 || rationale.length > 240) {
      return { ok: false, reason: "Rationale must be between 3 and 240 characters.", field: "rationale" };
    }
    const existing = this.findActiveForTarget(currentReport.id);
    if (existing && existing.sha256 === currentReport.sha256 && existing.disposition === disposition) {
      return {
        ok: false,
        reason: `Manifest "${currentReport.id}" with digest ${currentReport.sha256Short} already has active ${disposition} attestation ${existing.attestationId}.`,
        field: "manifest",
      };
    }
    return {
      ok: true,
      preview: {
        targetId: currentReport.id,
        targetTitle: currentReport.title,
        domain: currentReport.domain,
        sha256: currentReport.sha256,
        sha256Short: currentReport.sha256Short,
        score: currentReport.score,
        grade: currentReport.grade,
        verdict: currentReport.verdict,
        disposition,
        reviewerLabel: reviewer,
        rationale,
      },
    };
  }

  /**
   * Commit a validated attestation to the Trust Ledger.
   *
   * :param args: {reviewerLabel, disposition, rationale, expectedVersion}.
   * :param currentReport: Currently loaded audit report.
   * :param currentVersion: Current workbench state version counter.
   * :return: {ok: true, attestation} or {ok: false, reason, field}.
   */
  commit(args, currentReport, currentVersion) {
    const check = this.checkCommit(args, currentReport, currentVersion);
    if (!check.ok) {
      return check;
    }
    // Supersede any prior active attestation for the same target ID so drift tracking uses latest pin.
    for (const entry of this.entries) {
      if (entry.targetId === currentReport.id && entry.status === "active") {
        entry.status = "superseded";
      }
    }
    const id = `ATT-${String(this.nextSeq).padStart(4, "0")}`;
    this.nextSeq += 1;
    const entry = {
      attestationId: id,
      ...check.preview,
      status: "active",
      recordedAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      revokedAt: null,
      revocationReason: null,
    };
    this.entries.push(entry);
    this.save();
    return {
      ok: true,
      attestation: { ...entry },
    };
  }

  /**
   * Read-only validation for revoking an active Trust Ledger attestation.
   *
   * :param args: {attestationId, reason, expectedVersion}.
   * :param currentVersion: Current workbench state version counter.
   * :return: {ok: true, target} or {ok: false, reason, field}.
   */
  checkRevoke(args, currentVersion) {
    if (!Number.isInteger(args?.expectedVersion) || args.expectedVersion !== currentVersion) {
      return {
        ok: false,
        reason: `Workbench state changed (expected version ${args?.expectedVersion}, current is ${currentVersion}). Read the latest workbench state before revoking.`,
        field: "expectedVersion",
      };
    }
    const id = String(args?.attestationId ?? "").trim().toUpperCase();
    if (!id) {
      return { ok: false, reason: "Provide the attestation ID to revoke.", field: "attestationId" };
    }
    const entry = this.entries.find((item) => item.attestationId.toUpperCase() === id);
    if (!entry) {
      return { ok: false, reason: `No attestation found with ID "${id}".`, field: "attestationId" };
    }
    if (entry.status !== "active") {
      return { ok: false, reason: `Attestation ${entry.attestationId} is already ${entry.status}.`, field: "attestationId" };
    }
    const reason = String(args?.reason ?? "").trim();
    if (reason.length < 3 || reason.length > 200) {
      return { ok: false, reason: "Revocation reason must be between 3 and 200 characters.", field: "reason" };
    }
    return {
      ok: true,
      target: { ...entry },
      revocationReason: reason,
    };
  }

  /**
   * Permanently revoke an active Trust Ledger attestation.
   *
   * :param args: {attestationId, reason, expectedVersion}.
   * :param currentVersion: Current workbench state version counter.
   * :return: {ok: true, attestation} or {ok: false, reason, field}.
   */
  revoke(args, currentVersion) {
    const check = this.checkRevoke(args, currentVersion);
    if (!check.ok) {
      return check;
    }
    const entry = this.entries.find((item) => item.attestationId === check.target.attestationId);
    entry.status = "revoked";
    entry.revokedAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    entry.revocationReason = check.revocationReason;
    this.save();
    return {
      ok: true,
      attestation: { ...entry },
    };
  }
}
