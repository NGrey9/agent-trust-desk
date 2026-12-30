// Pure-SVG interactive Peer-Policy & Agent Delegation Topology renderer (zero CDNs).

const SVG_NS = "http://www.w3.org/2000/svg";

const KIND_STYLE = {
  site: { fill: "#123d73", stroke: "#0b274b", text: "#ffffff", tag: "SITE" },
  front_agent: { fill: "#1e40af", stroke: "#1e3a8a", text: "#ffffff", tag: "FRONT AGENT" },
  specialist: { fill: "#0f5132", stroke: "#0a3622", text: "#ffffff", tag: "SPECIALIST" },
  tool_read: { fill: "#eff6ff", stroke: "#123d73", text: "#111827", tag: "READ TOOL" },
  tool_write: { fill: "#fff7ed", stroke: "#7c2d12", text: "#111827", tag: "WRITE TOOL" },
  tool_irreversible: { fill: "#fff1f2", stroke: "#881337", text: "#111827", tag: "CONFIRM GATE" },
  peer: { fill: "#f8fafc", stroke: "#334155", text: "#111827", tag: "PEER SITE" },
  mcp: { fill: "#f5f3ff", stroke: "#4c1d95", text: "#111827", tag: "MCP SERVER" },
};

const EDGE_COLOR = {
  safe: "#123d73",
  guarded: "#881337",
  high: "#7c2d12",
  critical: "#881337",
};

function createSvgEl(doc, tag, attrs = {}) {
  const el = doc.createElementNS
    ? doc.createElementNS(SVG_NS, tag)
    : doc.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function truncateLabel(text, maxLen = 24) {
  const s = String(text || "");
  return s.length > maxLen ? `${s.slice(0, maxLen - 1)}...` : s;
}

/**
 * Lay out topology nodes into 4 deterministic horizontal columns:
 * Col 0: Site origin | Col 1: Agents | Col 2: Grounded site actions | Col 3: External Peers / MCP.
 *
 * :param topology: Topology object from auditAgentBundle().
 * :return: {width, height, positionedNodes, edges}.
 */
export function computeGraphLayout(topology) {
  const cols = [[], [], [], []];
  for (const node of topology.nodes || []) {
    if (node.kind === "site") {
      cols[0].push(node);
    } else if (node.kind === "front_agent" || node.kind === "specialist") {
      cols[1].push(node);
    } else if (node.kind.startsWith("tool_")) {
      cols[2].push(node);
    } else {
      cols[3].push(node);
    }
  }

  const colX = [24, 304, 594, 884];
  const nodeW = 196;
  const nodeH = 58;
  const rowGap = 36;
  const maxRows = Math.max(1, ...cols.map((c) => c.length));
  const hasBackEdge = (topology.edges || []).some((e) => e.label === "CYCLE RETURN");
  const bottomGutter = hasBackEdge ? 72 : 34;
  const height = Math.max(300, 52 + maxRows * (nodeH + rowGap) + bottomGutter);
  const width = cols[3].length > 0 ? 1106 : 816;

  const byId = new Map();
  const positionedNodes = [];

  for (let c = 0; c < cols.length; c += 1) {
    const list = cols[c];
    const totalH = list.length * nodeH + Math.max(0, list.length - 1) * rowGap;
    const availH = height - bottomGutter - 36;
    const startY = Math.max(46, Math.round(36 + (availH - totalH) / 2));
    for (let r = 0; r < list.length; r += 1) {
      const node = list[r];
      const item = {
        ...node,
        x: colX[c],
        y: startY + r * (nodeH + rowGap),
        w: nodeW,
        h: nodeH,
      };
      byId.set(node.id, item);
      positionedNodes.push(item);
    }
  }

  const positionedEdges = (topology.edges || [])
    .filter((edge) => byId.has(edge.from) && byId.has(edge.to))
    .map((edge) => ({
      ...edge,
      source: byId.get(edge.from),
      target: byId.get(edge.to),
    }));

  return { width, height, positionedNodes, positionedEdges };
}

/**
 * Render the interactive SVG topology inside containerElement.
 *
 * :param container: DOM element to populate.
 * :param topology: Topology object from auditAgentBundle().
 * :param onSelectNode: Callback(node) when a visitor clicks a node.
 * :param selectedNodeId: Optional currently highlighted node id.
 */
export function renderTopologySvg(container, topology, onSelectNode, selectedNodeId = null) {
  if (!container) {
    return;
  }
  const doc = container.ownerDocument || document;
  const layout = computeGraphLayout(topology);

  container.textContent = "";
  const svg = createSvgEl(doc, "svg", {
    viewBox: `0 0 ${layout.width} ${layout.height}`,
    class: "topology-svg",
    role: "img",
    "aria-label": `Peer trust topology graph: ${topology.summary}`,
  });

  // Column headers
  const headers = [
    { x: 24, text: "SITE MANIFEST" },
    { x: 304, text: "AGENT NETWORK" },
    { x: 594, text: "GROUNDED ACTIONS" },
  ];
  if (layout.width > 900) {
    headers.push({ x: 884, text: "PEERS & MCP" });
  }
  for (const h of headers) {
    const label = createSvgEl(doc, "text", {
      x: h.x,
      y: 24,
      class: "svg-col-header",
      fill: "#334155",
      "font-size": "11",
      "font-weight": "700",
    });
    label.textContent = h.text;
    svg.append(label);
  }

  // Edges (clean orthogonal/cubic routing with pill-backed non-overlapping labels)
  const labelOverlays = [];
  for (const edge of layout.positionedEdges) {
    const sameCol = edge.target.x === edge.source.x;
    const backEdge = edge.target.x < edge.source.x;
    const color = EDGE_COLOR[edge.risk] || "#123d73";
    let d;
    let mx;
    let my;

    if (sameCol) {
      const topNode = edge.source.y <= edge.target.y ? edge.source : edge.target;
      const botNode = edge.source.y <= edge.target.y ? edge.target : edge.source;
      const cx = Math.round(topNode.x + topNode.w / 2);
      const y1 = topNode.y + topNode.h;
      const y2 = botNode.y;
      d = `M ${cx} ${y1} L ${cx} ${y2}`;
      mx = cx;
      my = Math.round((y1 + y2) / 2);
    } else if (backEdge) {
      const x1 = Math.round(edge.source.x + edge.source.w / 2);
      const y1 = edge.source.y + edge.source.h;
      const x2 = Math.round(edge.target.x + edge.target.w / 2);
      const y2 = edge.target.y + edge.target.h;
      const laneY = layout.height - 26;
      d = `M ${x1} ${y1} C ${x1} ${laneY}, ${x2} ${laneY}, ${x2} ${y2}`;
      mx = Math.round((x1 + x2) / 2);
      my = laneY - 6;
    } else {
      const x1 = edge.source.x + edge.source.w;
      const y1 = Math.round(edge.source.y + edge.source.h / 2);
      const x2 = edge.target.x;
      const y2 = Math.round(edge.target.y + edge.target.h / 2);
      const ctrl = Math.min(48, Math.round((x2 - x1) / 2));
      d = `M ${x1} ${y1} C ${x1 + ctrl} ${y1}, ${x2 - ctrl} ${y2}, ${x2} ${y2}`;
      mx = Math.round((x1 + x2) / 2);
      my = Math.round((y1 + y2) / 2);
    }

    const path = createSvgEl(doc, "path", {
      d,
      fill: "none",
      stroke: color,
      "stroke-width": edge.risk === "critical" || edge.risk === "high" ? "2.3" : "1.8",
      "stroke-dasharray": edge.risk === "critical" || edge.label === "CYCLE RETURN" ? "6 4" : "none",
    });
    svg.append(path);
    labelOverlays.push({ mx, my, text: edge.label, color });
  }

  for (const ov of labelOverlays) {
    const pillW = Math.max(52, ov.text.length * 6.2 + 12);
    const pillH = 16;
    const bg = createSvgEl(doc, "rect", {
      x: Math.round(ov.mx - pillW / 2),
      y: Math.round(ov.my - pillH / 2),
      width: Math.round(pillW),
      height: pillH,
      rx: 4,
      fill: "#ffffff",
      stroke: ov.color,
      "stroke-width": "0.9",
    });
    const badge = createSvgEl(doc, "text", {
      x: ov.mx,
      y: ov.my + 3.2,
      "text-anchor": "middle",
      fill: ov.color,
      "font-size": "9",
      "font-weight": "700",
    });
    badge.textContent = ov.text;
    svg.append(bg, badge);
  }

  // Nodes
  for (const node of layout.positionedNodes) {
    const palette = KIND_STYLE[node.kind] || KIND_STYLE.peer;
    const isDanger = node.risk === "critical" || node.risk === "high";
    const isSelected = selectedNodeId === node.id;

    const group = createSvgEl(doc, "g", {
      class: "topology-node",
      tabindex: "0",
      role: "button",
      "aria-label": `${node.label}: ${node.detail}`,
    });

    const rect = createSvgEl(doc, "rect", {
      x: node.x,
      y: node.y,
      width: node.w,
      height: node.h,
      rx: 10,
      fill: isDanger && !node.kind.startsWith("site") && !node.kind.startsWith("front") ? "#fff1f2" : palette.fill,
      stroke: isSelected ? "#123d73" : (isDanger ? "#881337" : palette.stroke),
      "stroke-width": isSelected ? "3" : "1.8",
    });
    group.append(rect);

    const tag = createSvgEl(doc, "text", {
      x: node.x + 12,
      y: node.y + 19,
      fill: isDanger && palette.text === "#111827" ? "#881337" : palette.text,
      "font-size": "9.5",
      "font-weight": "700",
      opacity: palette.text === "#ffffff" ? "0.9" : "1",
    });
    tag.textContent = isDanger && node.kind !== "tool_irreversible" ? `${palette.tag} · RISK` : palette.tag;
    group.append(tag);

    const title = createSvgEl(doc, "text", {
      x: node.x + 12,
      y: node.y + 40,
      fill: palette.text,
      "font-size": "12.5",
      "font-weight": "600",
    });
    title.textContent = truncateLabel(node.label, 24);
    group.append(title);

    if (typeof onSelectNode === "function") {
      group.addEventListener("click", () => onSelectNode(node));
      group.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          onSelectNode(node);
        }
      });
    }

    svg.append(group);
  }

  container.append(svg);
}
