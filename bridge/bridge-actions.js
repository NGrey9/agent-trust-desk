// Public read-only actions shared with partner Open Agentic Websites through the action bridge.
// Never exposes visitor-specific ledger state or page mutations; runs in a hidden frame on this origin.
import { auditAgentBundle } from "../js/audit-engine.js";
import { SAMPLE_FIXTURES, getFixtureById, listFixtureSummaries } from "../js/sample-manifests.js";

class BridgeActions {
  // All shared actions below are strictly public read-only catalog/audit queries.
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.getWorkbenchStateAction());
    actions.register(BridgeActions.auditFixtureAction());
    actions.register(BridgeActions.inspectPeerTopologyAction());
  }

  static getWorkbenchStateAction() {
    return {
      name: "get_workbench_state",
      description: "Read the public AgentTrust Desk fixture catalog and 14-rule audit specifications. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => ({
        fixtures: listFixtureSummaries(),
        siteFacts: {
          rulesCount: 14,
          specStandard: "Open Agentic Web MVP Spec (§2-§6)",
          exportFormats: ["SARIF 2.1.0 JSON", "OWASP CWE-1236 Safe CSV"],
        },
      }),
    };
  }

  static auditFixtureAction() {
    return {
      name: "audit_fixture",
      description: "Run the deterministic 14-rule Open Agentic Web security audit on a public catalog fixture. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["fixtureId"],
        properties: {
          fixtureId: {
            type: "string",
            enum: SAMPLE_FIXTURES.map((f) => f.id),
            description: "Public fixture ID from website_get_workbench_state.",
          },
        },
      },
      execute: (args) => {
        const fixture = getFixtureById(args.fixtureId);
        if (!fixture) {
          return { ok: false, reason: `Unknown fixture "${args.fixtureId}".`, field: "fixtureId" };
        }
        const report = auditAgentBundle(fixture.bundle, {
          id: fixture.id,
          title: fixture.title,
          domain: fixture.domain,
        });
        return {
          ok: true,
          fixtureId: fixture.id,
          title: fixture.title,
          score: report.score,
          grade: report.grade,
          verdict: report.verdict,
          sha256Short: report.sha256Short,
          counts: report.counts,
          findings: report.findings,
        };
      },
    };
  }

  static inspectPeerTopologyAction() {
    return {
      name: "inspect_peer_topology",
      description: "Inspect peer-policy reachability, delegation edges, and cycles for a public catalog fixture. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["fixtureId"],
        properties: {
          fixtureId: {
            type: "string",
            enum: SAMPLE_FIXTURES.map((f) => f.id),
            description: "Public fixture ID from website_get_workbench_state.",
          },
        },
      },
      execute: (args) => {
        const fixture = getFixtureById(args.fixtureId);
        if (!fixture) {
          return { ok: false, reason: `Unknown fixture "${args.fixtureId}".`, field: "fixtureId" };
        }
        const report = auditAgentBundle(fixture.bundle, {
          id: fixture.id,
          title: fixture.title,
          domain: fixture.domain,
        });
        return {
          ok: true,
          targetId: report.id,
          policyMode: report.topology.policyMode,
          cycleCount: report.topology.cycles.length,
          summary: report.topology.summary,
          nodes: report.topology.nodes,
          edges: report.topology.edges,
        };
      },
    };
  }
}

export const registerActions = BridgeActions.registerActions;
