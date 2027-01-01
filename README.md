# AgentTrust Desk

[![CI](https://github.com/NGrey9/agent-trust-desk/actions/workflows/ci.yml/badge.svg)](https://github.com/NGrey9/agent-trust-desk/actions/workflows/ci.yml)

**Open Agentic Web Security & Conformance Workbench** — a static, browser-native Open Agentic Website that audits `agent-manifest.json`, `.network.json`, and MCP tool definitions against 14 deterministic security & specification rules, visualizes peer-policy trust topologies in pure SVG, and detects silent manifest rug-pulls using a canonical SHA-256 Trust Ledger.

- **Live Workbench (GitHub Pages):** [https://ngrey9.github.io/agent-trust-desk/](https://ngrey9.github.io/agent-trust-desk/)
- **Demo Video (YouTube):** [https://youtu.be/rk-D2rzL72E](https://youtu.be/rk-D2rzL72E)
- **GitHub Repository:** [https://github.com/NGrey9/agent-trust-desk](https://github.com/NGrey9/agent-trust-desk)

Built for the **Open Agentic Web Challenge** (Cognizant AI Lab, Mozilla, MIT Media Lab Project NANDA, UT Austin) following the [Worldwide Agentic Web MVP Specification](https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/worldwide_agentic_web_mvp_spec.md) (§2–§6).

## What It Does

1. **Deterministic 14-Rule Security & Conformance Auditor (`js/audit-engine.js`)**
   - **AT-001 (Critical, CWE-798, Spec §4 / Stage-1 F1):** Hardcoded API keys and private tokens (`otk_`, `sk-proj-`, `sk-ant-`, `sk-or-v1-`, `AIza`, `ghp_`, PEM keys).
   - **AT-002 (Critical, CWE-1007, OWASP LLM01):** Stealth Unicode Tag (`U+E0000..U+E007F`) prompt-smuggling payload decoder, Bidi override controls (`U+202A..U+202E`, `U+2066..U+2069`), and zero-width characters.
   - **AT-003 (Critical, CWE-200, Spec §2.1 & §5 / N11):** Wildcard or boolean `sly_data` private-context leaks (`true` / `"*"`).
   - **AT-004 (Critical, CWE-862, Spec §3.3 / M5):** Open peer policy (`peer_policy.mode !== "closed"`) or wildcard `"*"` in `allowed_peers`.
   - **AT-005 (High, CWE-918, Spec §3.2 / N9):** Non-HTTPS external peer/MCP URLs and loopback/RFC-1918/cloud-metadata SSRF targets (`127.0.0.1`, `localhost`, `169.254.169.254`, `10.x`, `192.168.x`).
   - **AT-006 (High, CWE-209, Spec §2.2 / N4):** Unresolved `${...}` substitutions and leaked local filesystem paths (`/Users/`, `/home/`, `C:\`, `file://`).
   - **AT-007 (High, CWE-352, Spec §3.1 / P4):** High-impact mutating actions (`pay`, `wire`, `delete`, `place`, `revoke`, etc.) missing `effect: "irreversible"`.
   - **AT-008 (High, CWE-522, Spec §4):** Publisher-funded router collision (`publisher_funded: true` where `byok_router === base_url`).
   - **AT-009 (Medium, CWE-561, Spec §2.1 / N5–N6):** Missing `front_man` or unreachable orphaned specialist agents.
   - **AT-010 (Medium, CWE-476, Spec §2.1 & §3.1 / N8):** Unresolved `website_*` or sub-agent tool references.
   - **AT-011 (Medium, CWE-1188, Spec §6 / N10):** Synthetic `demo_mode` or un-grounded networks lacking real capabilities.
   - **AT-012 (Medium, CWE-74, Spec §5):** Front agent missing explicit data-vs-instruction prompt-injection boundary guidance.
   - **AT-013 (Low, CWE-1059, Spec §3.2–§3.3):** Missing `./bridge/action-bridge.html` or `linking.protocol`.
   - **AT-014 (Low, CWE-835, Spec §3.2):** Transitive peer delegation cycles detected via DFS.
   - Exports **OASIS SARIF 2.1.0 JSON** and **OWASP CWE-1236 formula-safe CSV**.

2. **Interactive Pure-SVG Peer Trust Topology (`js/peer-graph.js`)**
   - Visualizes Site Manifest -> Front Agent / Specialist -> Grounded `website_*` actions (distinguishing `read`, `write`, and `irreversible` confirmation gates) -> External Peers & MCP servers, highlighting SSRF, plaintext HTTP, open-policy, and cyclic return routes.

3. **Canonical SHA-256 Trust Ledger & Rug-Pull Drift Detector (`js/sha256.js`, `js/trust-ledger.js`)**
   - Uses canonical key-sorted JSON serialization and synchronous FIPS 180-4 SHA-256 hashing (verified against `node:crypto`).
   - Visitors can pin or revoke manifest attestations in browser `localStorage` and click **Simulate Rug-Pull Mutation** to inject an invisible Unicode Tag payload and observe immediate SHA-256 drift detection.

4. **Two-Agent Open Agentic Web Network with Separate Permissions (`agent_trust_desk.hocon`)**
   - **Front agent (`trust_desk_assistant`):** Handles reads (`get_workbench_state`, `audit_fixture`, `inspect_peer_topology`), user-requested fixture loading (`load_fixture_in_workbench`), and delegates ledger mutations to `trust_ledger_steward`.
   - **Specialist steward (`trust_ledger_steward`):** Exclusively owns the irreversible actions (`commit_trust_attestation`, `revoke_trust_attestation`), each protected by a read-only pre-check, state version counter (`expectedVersion`), and custom visitor confirmation dialog (`site.js` / `<dialog class="assistant-review">`).
   - **Action Bridge (`bridge/bridge-actions.js`):** Shares only the three public read-only catalog/audit actions with other Open Agentic Websites (`callerOrigins: ["*"]`); visitor-specific ledger state and mutations are never exposed across origins.

## Data Flow & Privacy Disclosure

- The **Manifest Auditor**, **Peer Trust Topology**, **SHA-256 Trust Ledger**, and **SARIF/CSV exports** run 100% locally in your browser with zero external CDNs and zero server telemetry.
- When you use the **Open Agentic Assistant** (`#assistant`), your chat messages and the page data its tools read are sent directly from your browser to the LLM provider you configure in **AI model settings** (default router: `https://api.otari.ai/api/v1`, model `alibaba/qwen3.8-flash`, or OpenRouter / OpenAI / Anthropic / Google / Ollama).
- Irreversible actions (`commit_trust_attestation`, `revoke_trust_attestation`) always ask for your explicit browser confirmation before executing.
- If you test with your own API key on `localhost` / `127.0.0.1`, use a key with a low spending limit. Afterwards, open **AI model settings -> Advanced settings (optional) -> Delete setup** and close the browser tab.

## Published Network URL & Interoperability

- **Network URL:** `https://ngrey9.github.io/agent-trust-desk/agent_trust_desk` (`<site-origin-and-path>/agent_trust_desk`)
- **Manifest:** `./agent-manifest.json`
- **Peer Policy:** `closed` (`allowed_peers: []`, local agents and page-local actions only)
- **What calling agent sites receive:** Public read-only access to `get_workbench_state`, `audit_fixture`, and `inspect_peer_topology` through `./bridge/action-bridge.html`; interactive workbench mutations and Trust Ledger attestations remain exclusively on this site's own page.

## Repository Layout

```text
agent-trust-desk/
  index.html                     Main workbench + Open Agentic Assistant mount
  styles.css                     WCAG 2.1 AAA stylesheet (zero external CDNs)
  favicon.svg                    Inline geometric shield SVG icon
  site.js                        AssistantMount bootstrap + custom confirmation dialogs
  site-actions.js                Local-only site action definitions (6 website_* tools)
  agent_trust_desk.hocon         Source of truth for the 2-agent network
  agent_trust_desk.network.json  Generated compiled network JSON (do not edit by hand)
  agent-manifest.json            Published Open Agentic Web manifest
  agent-mcp.json                 Generated discovery metadata
  links.json                     Network link bindings
  _headers                       Static host CORS & sandbox-worker CSP rules
  .well-known/                   Generated nsdeploy discovery files
  bridge/
    action-bridge.html           Generated cross-origin action bridge frame
    agent-manifest.json          Generated bridge manifest
    bridge-actions.js            Public read-only actions shared with partner sites
  js/
    app.js                       Shared App.page controller for manual UI & site actions
    audit-engine.js              14-rule deterministic security engine + SARIF/CSV export
    peer-graph.js                Pure-SVG interactive peer trust topology renderer
    sample-manifests.js          6 curated Open Agentic Web / MCP security test fixtures
    sha256.js                    Canonical JSON serializer & FIPS 180-4 SHA-256
    trust-ledger.js              SHA-256 Trust Ledger store & rug-pull drift monitor
  runtime/                       Unmodified reference browser runtime (Apache-2.0)
  tests/                         Node integration, security, and WCAG AAA test suite
```

## Run & Verify Locally

Requires **Node.js 22+**.

1. **Run the automated Node test suite (17 tests):**
   ```shell
   node --test "tests/*.test.mjs"
   ```

2. **Serve locally with CORS headers** (using `serve_site.mjs` from `cognizant-ai-labs/agentic-web`):
   ```shell
   node <agentic-web>/skills/agentify-website/scripts/serve_site.mjs . --port 8080
   ```
   Open `http://127.0.0.1:8080/` in your browser.

3. **Rebuild / verify generated network & discovery files:**
   ```shell
   node <agentic-web>/skills/agentify-website/scripts/build_network.mjs agent_trust_desk.hocon --manifest agent-manifest.json --check
   ```

4. **Run the official Open Agentic Web Stage-1 conformance check:**
   ```shell
   node <agentic-web>/conformance/check_site.mjs http://127.0.0.1:8080/ --local-site --scripted-only
   node <agentic-web>/skills/agentify-website/scripts/check_partner.mjs http://127.0.0.1:8080/agent_trust_desk
   ```

## Static Hosting Headers

Deploy on any static HTTPS host (GitHub Pages sends `Access-Control-Allow-Origin: *` automatically; Netlify/Cloudflare Pages read `_headers`). Ensure `Access-Control-Allow-Origin: *` is served on `agent-manifest.json`, `agent_trust_desk.network.json`, `links.json`, `agent-mcp.json`, `.well-known/nsdeploy.json`, and `.well-known/nsdeploy-agent.json`, and do not set `X-Frame-Options` or `frame-ancestors` blocking `bridge/action-bridge.html`.

## Known Limits

- Static browser application: cannot fetch arbitrary cross-origin URLs lacking CORS headers or act as an X.509 Certificate Authority.
- Uses the patched reference browser runtime copied unmodified from `cognizant-ai-labs/agentic-web/skills/agentify-website/runtime/` (`write` actions execute immediately without a confirmation dialog; only `irreversible` actions prompt the visitor, which is why Trust Ledger commits and revocations are marked `irreversible` and isolated in `trust_ledger_steward`).
- The LLM provider configured by the visitor must support browser CORS requests.

## License

- **AgentTrust Desk source code:** MIT License (see [`LICENSE`](./LICENSE)).
- **Reference Browser Runtime (`./runtime/`):** Apache License 2.0, redistributed unmodified from [`cognizant-ai-labs/agentic-web`](https://github.com/cognizant-ai-labs/agentic-web) (derived from `cognizant-ai-lab/nsdeploy`). See [`runtime/LICENSE.txt`](./runtime/LICENSE.txt).
