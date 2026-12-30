// Registers AgentTrust Desk's operations with the Open Agentic Web browser runtime.
// Only actions listed in agent-manifest.json actions.agentTools become website_* model tools.
import { App } from "./js/app.js";

/**
 * Describes AgentTrust Desk's page operations as grounded site actions.
 */
class SiteActions {
  /**
   * Register every site action with the runtime registry.
   *
   * :param actions: Runtime registry facade with register(definition).
   */
  static registerActions(actions) {
    actions.register(SiteActions.getWorkbenchStateAction());
    actions.register(SiteActions.auditFixtureAction());
    actions.register(SiteActions.inspectPeerTopologyAction());
    actions.register(SiteActions.loadFixtureAction());
    actions.register(SiteActions.commitTrustAttestationAction());
    actions.register(SiteActions.revokeTrustAttestationAction());
  }

  static getWorkbenchStateAction() {
    return {
      name: "get_workbench_state",
      description: "Read the fixture catalog, active manifest audit report, SHA-256 drift status, current version, Trust Ledger entries, and site capabilities. Call it before answering about current workbench state, and again in each turn that needs the latest version.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static auditFixtureAction() {
    return {
      name: "audit_fixture",
      description: "Run the 14-rule deterministic security and spec conformance audit on a catalog fixture without changing the page. Returns score, grade, verdict, SHA-256 digest, and every finding with rule ID, CWE, JSON path, and remediation.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["fixtureId"],
        properties: {
          fixtureId: {
            type: "string",
            enum: App.page.fixtureIds(),
            description: "Catalog fixture ID from website_get_workbench_state.",
          },
        },
      },
      execute: (args) => App.page.auditFixtureReadOnly(args.fixtureId),
    };
  }

  static inspectPeerTopologyAction() {
    return {
      name: "inspect_peer_topology",
      description: "Analyze peer-policy reachability, agent delegation edges, SSRF/HTTP risks, and transitive peer cycles for a catalog fixture without changing the page.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["fixtureId"],
        properties: {
          fixtureId: {
            type: "string",
            enum: App.page.fixtureIds(),
            description: "Catalog fixture ID from website_get_workbench_state.",
          },
        },
      },
      execute: (args) => App.page.inspectTopologyReadOnly(args.fixtureId),
    };
  }

  static loadFixtureAction() {
    return {
      name: "load_fixture_in_workbench",
      description: "Call it only when the visitor asks, with a fixtureId from website_get_workbench_state. Loads that fixture into the visible Auditor and Peer Topology panels and returns the updated version and SHA-256 digest. Does not pin or revoke attestations.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["fixtureId"],
        properties: {
          fixtureId: {
            type: "string",
            enum: App.page.fixtureIds(),
            description: "Catalog fixture ID to load on the page.",
          },
        },
      },
      execute: (args) => App.page.loadFixture(args.fixtureId),
    };
  }

  static commitTrustAttestationAction() {
    return {
      name: "commit_trust_attestation",
      description: "Permanently record a SHA-256 trust attestation for the currently loaded manifest in the Trust Ledger. First ask for reviewerLabel, disposition, and rationale. In the turn you call it, call website_get_workbench_state first to read the current version: results from earlier turns are not kept. The browser asks the visitor to confirm before committing.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["reviewerLabel", "disposition", "rationale", "expectedVersion"],
        properties: {
          reviewerLabel: {
            type: "string",
            minLength: 2,
            maxLength: 80,
            description: "Reviewer or team name provided by the visitor.",
          },
          disposition: {
            type: "string",
            enum: ["approve", "quarantine", "reject"],
            description: "Trust verdict to pin: approve, quarantine, or reject.",
          },
          rationale: {
            type: "string",
            minLength: 3,
            maxLength: 240,
            description: "Short justification for pinning this attestation.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 1,
            description: "Latest version in this turn from website_get_workbench_state or website_load_fixture_in_workbench.",
          },
        },
      },
      execute: (args) => App.page.commitAttestation(args),
    };
  }

  static revokeTrustAttestationAction() {
    return {
      name: "revoke_trust_attestation",
      description: "Permanently revoke an active Trust Ledger attestation by attestationId. First ask for the attestationId and revocation reason. In the turn you call it, call website_get_workbench_state first to verify the attestationId and current version: results from earlier turns are not kept. The browser asks the visitor to confirm before revoking.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["attestationId", "reason", "expectedVersion"],
        properties: {
          attestationId: {
            type: "string",
            minLength: 4,
            maxLength: 40,
            description: "Active attestation ID from website_get_workbench_state, such as ATT-BASE-01.",
          },
          reason: {
            type: "string",
            minLength: 3,
            maxLength: 200,
            description: "Why the attestation is being permanently revoked.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 1,
            description: "Latest version in this turn from website_get_workbench_state.",
          },
        },
      },
      execute: (args) => App.page.revokeAttestation(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
