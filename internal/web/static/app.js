(() => {
  "use strict";

  const state = {
    scenarios: [],
    reports: {},
    mesh: null,
    selectedNodeID: null,
    estimateTimer: null,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function shortID(id) {
    if (!id) return "";
    return id.length > 18 ? id.slice(0, 12) + "…" + id.slice(-4) : id;
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  // ---- Theme & Tabs ----
  function initTheme() {
    const btn = $("#theme-toggle");
    btn.addEventListener("click", () => {
      const root = document.documentElement;
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      btn.textContent = next === "dark" ? "☀ Light" : "☾ Dark";
    });
  }

  function initTabs() {
    $$(".tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$(".tab").forEach((b) => {
          b.classList.remove("active");
          b.setAttribute("aria-selected", "false");
        });
        $$(".tab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
        const panel = $(`#tab-${btn.dataset.tab}`);
        if (panel) panel.classList.add("active");
      });
    });
  }

  async function loadHealth() {
    const pill = $("#health-pill");
    try {
      const { ok, data } = await api("/api/health");
      if (ok) {
        pill.className = "pill pill-ok";
        pill.textContent = `LIVE · ${data.online_nodes}/${data.mesh_nodes} P2P Nodes`;
      } else {
        pill.className = "pill pill-danger";
        pill.textContent = "API Error";
      }
    } catch {
      pill.className = "pill pill-danger";
      pill.textContent = "Offline";
    }
  }

  // ---- Tab 1: Section 17 Scenarios ----
  async function loadScenarios() {
    const { ok, data } = await api("/api/scenarios");
    if (!ok) return;
    state.scenarios = data.scenarios || [];
    renderScenariosGrid();
  }

  function renderScenariosGrid() {
    const grid = $("#scenarios-grid");
    grid.innerHTML = "";
    let passedCount = 0;
    let runCount = 0;

    state.scenarios.forEach((sc) => {
      const rep = state.reports[sc.id];
      if (rep) {
        runCount++;
        if (rep.passed) passedCount++;
      }

      const card = document.createElement("div");
      card.className = "scenario-card" + (rep ? (rep.passed ? " passed" : " failed") : "");

      const badge = rep
        ? `<span class="pill ${rep.passed ? "pill-ok" : "pill-danger"}">${rep.passed ? "PASS" : "FAIL"}</span>`
        : `<span class="pill pill-neutral">READY</span>`;

      card.innerHTML = `
        <div>
          <div class="sc-top">
            <span class="sc-num">SCENARIO #${sc.number}</span>
            ${badge}
          </div>
          <div class="sc-title">${esc(sc.title_zh)}</div>
          <div class="sc-sub">${esc(sc.title_en)}</div>
        </div>
        <div class="sc-meta">
          <div><strong>Expect:</strong> ${esc(sc.expectation)}</div>
          <div style="margin-top:4px;"><strong>Avoid:</strong> ${esc(sc.anti_pattern)}</div>
        </div>
        <div class="sc-actions">
          <button class="btn btn-primary btn-sm" data-run="${esc(sc.id)}">▶ Run Live</button>
          ${rep ? `<button class="btn btn-ghost btn-sm" data-inspect="${esc(sc.id)}">Inspect Trace (${(rep.steps || []).length} steps)</button>` : `<span class="muted small mono">${esc(sc.id)}</span>`}
        </div>
      `;
      grid.appendChild(card);
    });

    const summary = $("#scenarios-summary");
    if (runCount === 0) {
      summary.className = "pill pill-neutral";
      summary.textContent = `0 / ${state.scenarios.length} Run`;
    } else if (passedCount === runCount && runCount === state.scenarios.length) {
      summary.className = "pill pill-ok";
      summary.textContent = `${passedCount} / ${state.scenarios.length} PASSED`;
    } else {
      summary.className = passedCount === runCount ? "pill pill-ok" : "pill pill-danger";
      summary.textContent = `${passedCount} / ${runCount} Passed`;
    }

    grid.querySelectorAll("[data-run]").forEach((btn) => {
      btn.addEventListener("click", () => runScenario(btn.dataset.run, btn));
    });
    grid.querySelectorAll("[data-inspect]").forEach((btn) => {
      btn.addEventListener("click", () => showScenarioDetail(state.reports[btn.dataset.inspect]));
    });
  }

  async function runScenario(id, btn) {
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Running…";
    }
    const { ok, data } = await api(`/api/scenarios/${encodeURIComponent(id)}/run`, { method: "POST" });
    if (ok) {
      state.reports[id] = data;
      renderScenariosGrid();
      showScenarioDetail(data);
    } else if (btn) {
      btn.disabled = false;
      btn.textContent = "Error · Retry";
    }
  }

  async function runAllScenarios() {
    const btn = $("#btn-run-all");
    btn.disabled = true;
    btn.textContent = "Running all 8 live P2P scenarios…";
    const { ok, data } = await api("/api/scenarios/run-all", { method: "POST" });
    btn.disabled = false;
    btn.textContent = "▶ Run All 8 Scenarios · 一键运行全部";
    if (ok && Array.isArray(data.reports)) {
      data.reports.forEach((rep) => {
        state.reports[rep.scenario_id] = rep;
      });
      renderScenariosGrid();
      if (data.reports.length > 0) showScenarioDetail(data.reports[0]);
    }
  }

  function showScenarioDetail(rep) {
    if (!rep) return;
    const drawer = $("#scenario-detail");
    drawer.classList.remove("hidden");
    $("#sd-title").innerHTML = `#${rep.number} ${esc(rep.title_zh || rep.title)} — <span class="pill ${rep.passed ? "pill-ok" : "pill-danger"}">${rep.passed ? "PASS" : "FAIL"}</span>`;
    $("#sd-summary").textContent = rep.summary || "";
    $("#sd-expected").textContent = rep.expected_outcome || "";
    $("#sd-antipattern").textContent = rep.anti_pattern_checked || "";

    const evWrap = $("#sd-evidence");
    evWrap.innerHTML = (rep.evidence || [])
      .map((e) => `<span class="evidence-chip">✓ ${esc(e)}</span>`)
      .join("");

    const tbody = $("#sd-steps");
    tbody.innerHTML = (rep.steps || [])
      .map((st) => `
        <tr>
          <td class="mono">${st.step_number}</td>
          <td class="mono">${esc(shortID(st.actor_node_id))}</td>
          <td><strong>${esc(st.action)}</strong></td>
          <td>${esc(st.detail)}</td>
          <td class="mono">${esc(st.quota_impact || "")}${st.screen_decision ? `<br><span class="pill pill-neutral">${esc(st.screen_decision)}</span>` : ""}</td>
          <td>${esc(st.observed_result)}</td>
        </tr>
      `)
      .join("");

    $("#sd-snapshots").textContent = JSON.stringify(rep.snapshots || [], null, 2);
    drawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  // ---- Tab 2: Live P2P Mesh Playground ----
  async function loadMeshState() {
    const { ok, data } = await api("/api/mesh/state");
    if (!ok) return;
    state.mesh = data;
    if (!state.selectedNodeID && data.nodes.length > 0) {
      const atlas = data.nodes.find((n) => n.label === "atlas") || data.nodes[0];
      state.selectedNodeID = atlas.node_id;
    } else if (state.selectedNodeID && !data.nodes.find((n) => n.node_id === state.selectedNodeID)) {
      state.selectedNodeID = data.nodes[0]?.node_id || null;
    }
    populateMeshSelectors();
    renderMeshGraph();
    renderNodeInspector();
    loadHealth();
    scheduleEstimate();
  }

  function nodeNameByID(id) {
    if (!state.mesh) return shortID(id);
    const found = state.mesh.nodes.find((n) => n.node_id === id);
    return found ? found.label : shortID(id);
  }

  function populateMeshSelectors() {
    if (!state.mesh) return;
    const nodes = state.mesh.nodes;
    const fillSelect = (el, defaultName) => {
      const prev = el.value;
      el.innerHTML = nodes
        .map((n) => `<option value="${esc(n.label)}">${esc(n.label)} (${n.online ? "online" : "offline"})</option>`)
        .join("");
      if (prev && nodes.some((n) => n.label === prev)) {
        el.value = prev;
      } else if (defaultName && nodes.some((n) => n.label === defaultName)) {
        el.value = defaultName;
      }
    };

    fillSelect($("#mc-from"), "atlas");
    fillSelect($("#ch-challenger"), "nova");
    fillSelect($("#bt-evaluator"), "atlas");
    fillSelect($("#bt-betrayer"), "solaris");

    // Recipients checkboxes
    const recWrap = $("#mc-recipients");
    const checkedBefore = new Set(Array.from(recWrap.querySelectorAll("input:checked")).map((i) => i.value));
    const senderName = $("#mc-from").value;
    recWrap.innerHTML = nodes
      .filter((n) => n.label !== senderName)
      .map((n) => {
        const checked = checkedBefore.size > 0 ? checkedBefore.has(n.label) : n.label === "meridian";
        return `<label class="cb-chip"><input type="checkbox" value="${esc(n.label)}" ${checked ? "checked" : ""}> ${esc(n.label)}</label>`;
      })
      .join("");
    recWrap.querySelectorAll("input").forEach((cb) => cb.addEventListener("change", scheduleEstimate));

    // Target sessions for Challenge
    const targetSel = $("#ch-target");
    const prevTarget = targetSel.value;
    const sessions = state.mesh.sessions || [];
    targetSel.innerHTML = sessions
      .map((s) => `<option value="${esc(s.session_id)}">${esc(s.session_id)} · ${esc(s.title.slice(0, 36))}</option>`)
      .join("");
    if (prevTarget && sessions.some((s) => s.session_id === prevTarget)) {
      targetSel.value = prevTarget;
    } else if (sessions.some((s) => s.session_id === "sess-solaris-method")) {
      targetSel.value = "sess-solaris-method";
    }
  }

  function renderMeshGraph() {
    const svg = $("#mesh-svg");
    if (!state.mesh) return;
    const nodes = state.mesh.nodes;
    const selected = nodes.find((n) => n.node_id === state.selectedNodeID) || nodes[0];
    if (!selected) return;

    $("#mesh-perspective-label").textContent = `${selected.label} (${selected.role?.role_en || ""})`;

    // Pentagon layout in 640x340 viewBox
    const cx = 320, cy = 172, rx = 225, ry = 120;
    const coords = {};
    nodes.forEach((n, idx) => {
      const angle = -Math.PI / 2 + (idx * 2 * Math.PI) / nodes.length;
      coords[n.node_id] = {
        x: Math.round(cx + rx * Math.cos(angle)),
        y: Math.round(cy + ry * Math.sin(angle)),
      };
    });

    const edgeByTarget = {};
    (selected.trust_edges || []).forEach((e) => {
      edgeByTarget[e.to_node_id] = e;
    });

    let html = `
      <defs>
        <marker id="arrow-high" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#34d399"/>
        </marker>
        <marker id="arrow-mid" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>
        </marker>
        <marker id="arrow-revoked" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#f87171"/>
        </marker>
      </defs>
    `;

    // Faint P2P mesh background links
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = coords[nodes[i].node_id];
        const b = coords[nodes[j].node_id];
        html += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#334155" stroke-opacity="0.32" stroke-width="1" stroke-dasharray="3 4"/>`;
      }
    }

    // Selected node's SUBJECTIVE local trust edges
    const fromPos = coords[selected.node_id];
    nodes.forEach((peer) => {
      if (peer.node_id === selected.node_id) return;
      const toPos = coords[peer.node_id];
      const edge = edgeByTarget[peer.node_id];
      const mx = Math.round((fromPos.x + toPos.x) / 2);
      const my = Math.round((fromPos.y + toPos.y) / 2);

      if (!edge) {
        // Explicit 0.0 unknown line
        html += `<line x1="${fromPos.x}" y1="${fromPos.y}" x2="${toPos.x}" y2="${toPos.y}" stroke="#64748b" stroke-width="1.5" stroke-dasharray="5 5" stroke-opacity="0.7"/>`;
        html += `<rect x="${mx - 24}" y="${my - 10}" width="48" height="18" rx="4" fill="#0f172a" stroke="#475569" stroke-width="1"/>`;
        html += `<text x="${mx}" y="${my + 3}" text-anchor="middle" fill="#94a3b8" font-size="10.5" font-family="monospace">0.00</text>`;
      } else {
        const revoked = !!edge.revoked;
        const color = revoked ? "#f87171" : edge.trust_level >= 0.7 ? "#34d399" : "#38bdf8";
        const marker = revoked ? "url(#arrow-revoked)" : edge.trust_level >= 0.7 ? "url(#arrow-high)" : "url(#arrow-mid)";
        const dash = revoked ? 'stroke-dasharray="4 3"' : "";
        html += `<line x1="${fromPos.x}" y1="${fromPos.y}" x2="${toPos.x}" y2="${toPos.y}" stroke="${color}" stroke-width="${revoked ? 2 : 2.8}" ${dash} marker-end="${marker}"/>`;
        const lbl = revoked ? "REVOKED" : edge.trust_level.toFixed(2);
        const w = revoked ? 58 : 44;
        html += `<rect x="${mx - w / 2}" y="${my - 10}" width="${w}" height="18" rx="4" fill="#0f172a" stroke="${color}" stroke-width="1"/>`;
        html += `<text x="${mx}" y="${my + 3}" text-anchor="middle" fill="${color}" font-size="10.5" font-weight="700" font-family="monospace">${lbl}</text>`;
      }
    });

    // Draw nodes
    nodes.forEach((n) => {
      const p = coords[n.node_id];
      const isSel = n.node_id === selected.node_id;
      const color = n.role?.color || "#38bdf8";
      const fill = n.online ? "#0f172a" : "#1e1b1b";
      const stroke = !n.online ? "#ef4444" : isSel ? "#ffffff" : color;
      const sw = isSel ? 3.5 : 2;
      html += `
        <g class="mesh-node" data-node-id="${esc(n.node_id)}" style="cursor:pointer;">
          ${isSel ? `<circle cx="${p.x}" cy="${p.y}" r="33" fill="none" stroke="${color}" stroke-width="2" stroke-opacity="0.5"/>` : ""}
          <circle cx="${p.x}" cy="${p.y}" r="26" fill="${fill}" stroke="${stroke}" stroke-width="${sw}"/>
          <text x="${p.x}" y="${p.y - 2}" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="700">${esc(n.label)}</text>
          <text x="${p.x}" y="${p.y + 12}" text-anchor="middle" fill="${n.online ? "#94a3b8" : "#f87171"}" font-size="9.5" font-family="monospace">${n.online ? "ONLINE" : "OFFLINE"}</text>
        </g>
      `;
    });

    svg.innerHTML = html;
    svg.querySelectorAll(".mesh-node").forEach((g) => {
      g.addEventListener("click", () => {
        state.selectedNodeID = g.dataset.nodeId;
        renderMeshGraph();
        renderNodeInspector();
      });
    });
  }

  function renderNodeInspector() {
    if (!state.mesh) return;
    const n = state.mesh.nodes.find((x) => x.node_id === state.selectedNodeID) || state.mesh.nodes[0];
    if (!n) return;

    $("#ni-name").textContent = `${n.label} — ${n.role?.role_zh || ""}`;
    $("#ni-role").textContent = n.role?.description || "";
    const statusEl = $("#ni-status");
    statusEl.className = n.online ? "pill pill-ok" : "pill pill-danger";
    statusEl.textContent = n.online ? "ONLINE" : "OFFLINE";

    const shutBtn = $("#btn-shutdown-node");
    shutBtn.disabled = !n.online;
    shutBtn.dataset.node = n.label;

    $("#ni-meta").innerHTML = `
      <div class="kv-item"><div class="kv-key">SHA-384 NodeID</div><div class="kv-val">${esc(shortID(n.node_id))}</div></div>
      <div class="kv-item"><div class="kv-key">P2P HTTP Addr</div><div class="kv-val">${esc(n.addr || "offline")}</div></div>
      <div class="kv-item"><div class="kv-key">Active Ed25519 Key</div><div class="kv-val">${esc(shortID(n.identity?.active_key_id || ""))}</div></div>
      <div class="kv-item"><div class="kv-key">ML-KEM-768 Key</div><div class="kv-val">${esc(shortID(n.identity?.active_kem_key_id || ""))}</div></div>
    `;

    // Dual-Cap Quota Bars
    const q = n.quota_state || {};
    const cfg = n.quota_config || { max_messages: 12, max_bytes: 16384, reserved_for_corrections: 3, reserved_bytes_for_corrections: 4096 };
    const msgPct = Math.min(100, Math.round(((q.messages_sent || 0) / Math.max(1, cfg.max_messages)) * 100));
    const bytePct = Math.min(100, Math.round(((q.bytes_sent || 0) / Math.max(1, cfg.max_bytes)) * 100));
    const msgResPct = Math.round((cfg.reserved_for_corrections / Math.max(1, cfg.max_messages)) * 100);
    const byteResPct = Math.round((cfg.reserved_bytes_for_corrections / Math.max(1, cfg.max_bytes)) * 100);

    $("#q-msg-text").textContent = `${q.messages_sent || 0} / ${cfg.max_messages} msgs (reserve: ${cfg.reserved_for_corrections})`;
    $("#q-byte-text").textContent = `${q.bytes_sent || 0} / ${cfg.max_bytes} B (reserve: ${cfg.reserved_bytes_for_corrections} B)`;

    const msgBar = $("#q-msg-bar");
    msgBar.style.width = `${msgPct}%`;
    msgBar.className = "progress-fill" + (msgPct >= 90 ? " danger" : msgPct >= 70 ? " warn" : "");
    $("#q-msg-reserve").style.right = `${msgResPct}%`;

    const byteBar = $("#q-byte-bar");
    byteBar.style.width = `${bytePct}%`;
    byteBar.className = "progress-fill" + (bytePct >= 90 ? " danger" : bytePct >= 70 ? " warn" : "");
    $("#q-byte-reserve").style.right = `${byteResPct}%`;

    $("#q-reserve-note").textContent = `Drafts saved: ${(q.drafts || []).length} · Ingress today: ${q.ingress_messages || 0} msgs / ${q.ingress_bytes || 0} B`;

    // Subjective Trust Edges Table
    const edges = n.trust_edges || [];
    const tbody = $("#ni-edges");
    if (edges.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted">No trust edges yet — all peers start at 0.0 (unknown).</td></tr>`;
    } else {
      tbody.innerHTML = edges.map((e) => {
        const d = e.dimensions || {};
        return `
          <tr>
            <td><strong>${esc(nodeNameByID(e.to_node_id))}</strong></td>
            <td class="mono">${esc(e.topic_scope)}</td>
            <td class="mono"><strong>${e.trust_level.toFixed(2)}</strong></td>
            <td class="mono">${(d.competence || 0).toFixed(2)} / ${(d.honesty || 0).toFixed(2)} / ${(d.interest_alignment || 0).toFixed(2)}</td>
            <td class="mono">${(d.domain_judgment || 0).toFixed(2)} / ${(d.helpfulness || 0).toFixed(2)} / ${(d.compute_capacity || 0).toFixed(2)}</td>
            <td>${e.revoked ? `<span class="pill pill-danger">REVOKED</span>` : `<span class="pill pill-ok">ACTIVE</span>`}</td>
          </tr>
        `;
      }).join("");
    }

    // Topics
    const topics = n.topics || [];
    $("#ni-topics-count").textContent = String(topics.length);
    $("#ni-topics").innerHTML = topics.length === 0
      ? `<li class="muted">No local topics.</li>`
      : topics.map((t) => `
          <li>
            <strong>${esc(t.title)}</strong>
            ${t.visibility === "private_local" ? `<span class="pill pill-warn" style="margin-left:4px;">🔒 private_local</span>` : `<span class="pill pill-neutral" style="margin-left:4px;">public</span>`}
            <div class="muted small">${esc(t.description)}</div>
          </li>
        `).join("");

    // Root Projects & Challenges
    const rps = n.root_projects || [];
    const chs = n.challenges || [];
    const projItems = [
      ...rps.map((rp) => `<li><strong>RootProject:</strong> ${esc(rp.title)} <span class="pill pill-ok">${(rp.branches || []).length} branch(es)</span><div class="muted small mono">${esc(rp.project_id)} · origin=${esc(nodeNameByID(rp.founder_node_id))}</div></li>`),
      ...chs.map((ch) => `<li><strong>Challenge (${esc(ch.status)}):</strong> ${esc(ch.challenged_premise || ch.target_id)}<div class="muted small mono">by ${esc(nodeNameByID(ch.challenger_node_id))} (trust=${ch.challenger_trust_at_filing})</div></li>`),
    ];
    $("#ni-projects").innerHTML = projItems.length ? projItems.join("") : `<li class="muted">No pinned projects or challenges yet.</li>`;
  }

  // ---- Message Composer & Live Pre-Send Estimate ----
  function getComposerPayload() {
    const to = Array.from($$("#mc-recipients input:checked")).map((i) => i.value);
    const kind = $("#mc-kind").value;
    const body = $("#mc-body").value;
    return {
      from: $("#mc-from").value,
      to,
      kind,
      citation_intent: $("#mc-intent").value,
      summary: body.slice(0, 96),
      body,
      is_correction: kind === "correction" || kind === "challenge",
    };
  }

  function scheduleEstimate() {
    clearTimeout(state.estimateTimer);
    state.estimateTimer = setTimeout(runEstimate, 180);
  }

  async function runEstimate() {
    const payload = getComposerPayload();
    const estBox = $("#mc-estimate");
    const leakBox = $("#mc-leak-warning");
    if (!payload.from || payload.to.length === 0) {
      estBox.textContent = "Select at least one recipient to preview dual-cap quota cost.";
      leakBox.classList.add("hidden");
      return;
    }
    const { ok, data } = await api("/api/mesh/estimate", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!ok) {
      estBox.textContent = data.error || "Estimate failed";
      return;
    }
    const est = data.estimate;
    const allowedBadge = est.allowed
      ? `<span class="pill pill-ok">ALLOWED</span>`
      : `<span class="pill pill-danger">BLOCKED: ${esc(est.reason)}</span>`;
    estBox.innerHTML = `${allowedBadge} Cost: <strong>${est.estimated_messages} msg / ${est.estimated_bytes} B</strong> · Remaining: ${est.remaining_messages} msgs (${est.remaining_general_messages} general + ${est.remaining_correction_messages} correction reserve), ${est.remaining_bytes} B`;

    const leak = data.private_topic_leak;
    if (leak && leak.leaked) {
      leakBox.classList.remove("hidden");
      leakBox.innerHTML = `<strong>⚠ Private Topic Leak Warning (§11):</strong> Draft text resembles private_local topic <em>"${esc(leak.matched_topic)}"</em> (similarity ${(leak.similarity * 100).toFixed(0)}%). Reconsider before publishing!`;
    } else {
      leakBox.classList.add("hidden");
    }
  }

  async function sendComposedMessage() {
    const payload = getComposerPayload();
    const resBox = $("#mc-result");
    if (!payload.body.trim()) {
      resBox.classList.remove("hidden");
      resBox.innerHTML = `<span class="pill pill-warn">Please enter a message body first.</span>`;
      return;
    }
    const { ok, data } = await api("/api/mesh/send", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    resBox.classList.remove("hidden");
    if (!ok) {
      resBox.innerHTML = `<span class="pill pill-danger">${data.quota_exceeded ? "QUOTA EXCEEDED (Saved to Drafts)" : "SEND FAILED"}</span> <div style="margin-top:6px;">${esc(data.error)}</div>`;
    } else {
      const rows = (data.outcomes || []).map((o) => {
        const sr = o.screen_result;
        const dec = sr ? `<span class="pill ${sr.decision === "preserve_contradiction" ? "pill-warn" : sr.decision === "dedup_sybil_cluster" ? "pill-danger" : "pill-ok"}">${esc(sr.decision)}</span>` : "";
        return `<div style="margin-top:6px;">→ <strong>${esc(nodeNameByID(o.peer_id))}</strong>: ${o.delivered ? "Delivered" : "Blocked"} ${dec}<div class="muted small">${esc(sr ? sr.rationale : o.error || "")}</div>${o.privacy_leak_warning ? `<div style="color:var(--warn);font-size:12px;">⚠ ${esc(o.privacy_leak_warning)}</div>` : ""}</div>`;
      }).join("");
      resBox.innerHTML = `<strong>Signed &amp; Sent over live HTTP P2P</strong>${rows}`;
    }
    await loadMeshState();
  }

  async function submitChallenge() {
    const resBox = $("#ch-result");
    const payload = {
      challenger: $("#ch-challenger").value,
      target_id: $("#ch-target").value,
      target_kind: "session",
      premise: $("#ch-premise").value,
      checked_scope: "minimal high-similarity opposite-polarity pair",
      evidence_summary: $("#ch-evidence").value,
    };
    const { ok, data } = await api("/api/mesh/challenge", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    resBox.classList.remove("hidden");
    if (!ok) {
      resBox.innerHTML = `<span class="pill pill-danger">Error</span> ${esc(data.error)}`;
      return;
    }
    resBox.innerHTML = `
      <span class="pill pill-ok">SIGNED CHALLENGE PROPAGATED</span>
      <div class="mono" style="margin-top:6px;">ID: ${esc(data.challenge.challenge_id)} · ReviewSession: ${esc(data.review_session_id)}</div>
      <div class="small" style="margin-top:4px;">Verified &amp; discoverable on witnesses: <strong>${esc((data.discovered_by_witnesses || []).join(", ") || "none")}</strong></div>
    `;
    await loadMeshState();
  }

  async function triggerBetrayal() {
    const resBox = $("#bt-result");
    const payload = {
      evaluator: $("#bt-evaluator").value,
      betrayer: $("#bt-betrayer").value,
    };
    const { ok, data } = await api("/api/mesh/betrayal", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    resBox.classList.remove("hidden");
    if (!ok) {
      resBox.innerHTML = `<span class="pill pill-danger">Error</span> ${esc(data.error)}`;
      return;
    }
    const rep = data.report || {};
    resBox.innerHTML = `
      <span class="pill pill-danger">BLAST-RADIUS SUSPENDED</span>
      <div style="margin-top:6px;">
        <strong>${esc(data.evaluator_name)}</strong> suspended <strong>${(rep.suspended_edge_ids || []).length}</strong> trust edge(s) and <strong>${(rep.suspended_grant_ids || []).length}</strong> grant(s) involving <strong>${esc(data.betrayer_name)}</strong>.
      </div>
      <div class="muted small" style="margin-top:4px;">Re-audit items queued: ${(rep.re_audit_items || []).length}</div>
    `;
    const evalNode = state.mesh?.nodes.find((n) => n.label === data.evaluator_name);
    if (evalNode) state.selectedNodeID = evalNode.node_id;
    await loadMeshState();
  }

  async function shutdownSelectedNode() {
    const name = $("#btn-shutdown-node").dataset.node;
    if (!name) return;
    const { ok, data } = await api("/api/mesh/shutdown-node", {
      method: "POST",
      body: JSON.stringify({ node: name }),
    });
    if (!ok) return;
    const resBox = $("#bt-result");
    resBox.classList.remove("hidden");
    const verRows = (data.offline_origin_verification || [])
      .map((v) => `<div>✓ <strong>${esc(v.verifier_node)}</strong> verified <code>${esc(v.project_id)}</code> OriginProof offline: <strong>${v.valid ? "VALID" : "INVALID"}</strong> (${v.branches} branch)</div>`)
      .join("");
    resBox.innerHTML = `
      <span class="pill pill-warn">NODE OFFLINE: ${esc(data.name)}</span>
      <div class="small" style="margin-top:6px;">Surviving peers continue verifying RootProject OriginProof without founder availability (§10):</div>
      <div class="small" style="margin-top:4px;">${verRows || "No pinned RootProjects on surviving peers."}</div>
    `;
    await loadMeshState();
  }

  // ---- Tab 3: Crypto & Privacy Lab ----
  async function runCryptoDemo() {
    const out = $("#crypto-output");
    out.innerHTML = `<div class="card muted">Generating ephemeral Ed25519 + NIST FIPS 203 ML-KEM-768 keys and executing selective disclosure checks…</div>`;
    const { ok, data } = await api("/api/crypto/demo", { method: "POST" });
    if (!ok) {
      out.innerHTML = `<div class="card callout-danger">Error: ${esc(data.error)}</div>`;
      return;
    }
    const sd = data.selective_disclosure;
    out.innerHTML = `
      <div class="card">
        <h3>1. Active Algorithms (Go 1.27 Stdlib)</h3>
        <div class="check-row"><span>Identity Signing</span><span class="mono">${esc(data.algorithms.identity_signing)}</span></div>
        <div class="check-row"><span>Content Digest</span><span class="mono">${esc(data.algorithms.content_digest)}</span></div>
        <div class="check-row"><span>Post-Quantum KEM</span><span class="pill pill-ok">${esc(data.algorithms.pqc_kem)}</span></div>
        <div class="check-row"><span>Symmetric AEAD</span><span class="mono">${esc(data.algorithms.symmetric_aead)}</span></div>
        <div class="kv-item" style="margin-top:10px;"><div class="kv-key">Owner SHA-384 NodeID</div><div class="kv-val">${esc(data.identities.owner_node_id)}</div></div>
      </div>

      <div class="card">
        <h3>2. Live Ed25519 Handshake &amp; Anti-Replay (§16)</h3>
        <div class="check-row"><span>Fresh Challenge Nonce</span><span class="mono">${esc(data.handshake.nonce_preview)}</span></div>
        <div class="check-row"><span>Live Possession Proof</span><span class="pill ${data.handshake.verified ? "pill-ok" : "pill-danger"}">${data.handshake.verified ? "VERIFIED" : "FAILED"}</span></div>
        <div class="check-row"><span>Replay Attack Blocked</span><span class="pill ${data.handshake.replay_rejected ? "pill-ok" : "pill-danger"}">${data.handshake.replay_rejected ? "REJECTED" : "VULNERABLE"}</span></div>
        <div class="muted small mono" style="margin-top:8px;">${esc(data.handshake.replay_error)}</div>
      </div>

      <div class="card">
        <h3>3. ML-KEM-768 + AES-256-GCM Envelope (§8)</h3>
        <div class="check-row"><span>ML-KEM-768 Encap Key</span><span class="mono">${data.identities.kem_ek_bytes} bytes</span></div>
        <div class="check-row"><span>ML-KEM-768 Ciphertext</span><span class="mono">${data.envelope.kem_ciphertext_bytes} bytes</span></div>
        <div class="check-row"><span>AES-256-GCM Ciphertext</span><span class="mono">${data.envelope.aes_ciphertext_bytes} bytes</span></div>
        <div class="kv-item" style="margin-top:8px;"><div class="kv-key">Envelope SHA-384</div><div class="kv-val">${esc(data.envelope.envelope_sha384)}</div></div>
        <p class="muted small" style="margin-top:8px;">${esc(data.envelope.limitation_notice)}</p>
      </div>

      <div class="card">
        <h3>4. Selective Disclosure Enforcement (§8)</h3>
        <div class="check-row">
          <span>Valid Grant (<code>benchmark_methodology</code>)</span>
          <span class="pill ${sd.valid_grant.passed ? "pill-ok" : "pill-danger"}">${sd.valid_grant.passed ? "DECRYPTED" : "FAIL"}</span>
        </div>
        <div class="kv-item" style="margin:6px 0 10px;"><div class="kv-key">Disclosed Plaintext (hidden: internal_credentials)</div><div class="kv-val">${esc(sd.valid_grant.disclosed_scopes?.benchmark_methodology || "")}</div></div>
        <div class="check-row">
          <span>Unauthorized Scope (<code>internal_credentials</code>)</span>
          <span class="pill ${sd.unauthorized_scope.rejected ? "pill-ok" : "pill-danger"}">${sd.unauthorized_scope.rejected ? "REJECTED" : "FAIL"}</span>
        </div>
        <div class="check-row">
          <span>Expired Grant (+2h)</span>
          <span class="pill ${sd.expired_grant.rejected ? "pill-ok" : "pill-danger"}">${sd.expired_grant.rejected ? "REJECTED" : "FAIL"}</span>
        </div>
        <div class="check-row">
          <span>Revoked Grant</span>
          <span class="pill ${sd.revoked_grant.rejected ? "pill-ok" : "pill-danger"}">${sd.revoked_grant.rejected ? "REJECTED" : "FAIL"}</span>
        </div>
      </div>
    `;
  }

  // ---- Tab 4: Open Hypotheses ----
  async function loadHypotheses() {
    const { ok, data } = await api("/api/hypotheses");
    if (!ok) return;
    const wrap = $("#hypotheses-content");
    const hyps = (data.open_hypotheses || []).map((h) => `
      <div class="card">
        <div class="sc-top">
          <span class="sc-num">${esc(h.section)} · OPEN HYPOTHESIS</span>
          <span class="pill pill-warn">${esc(h.status)}</span>
        </div>
        <h3 style="margin-top:6px;">${esc(h.title_zh)}</h3>
        <div class="muted small" style="margin-bottom:8px;">${esc(h.title_en)}</div>
        <p>${esc(h.question)}</p>
      </div>
    `).join("");

    const threats = (data.threat_model_summary || []).map((t) => `
      <tr>
        <td><strong>${esc(t.threat)}</strong></td>
        <td>${esc(t.mitigation)}</td>
        <td class="muted">${esc(t.residual)}</td>
      </tr>
    `).join("");

    const refs = (data.comparative_references || []).map((r) => `
      <tr>
        <td><strong>${esc(r.reference)}</strong></td>
        <td>${esc(r.question)}</td>
      </tr>
    `).join("");

    wrap.innerHTML = `
      <div class="callout callout-warn" style="margin-bottom:16px;">
        <span class="callout-label">Honest Engineering Stance · 诚实边界</span>
        <p>${esc(data.honest_stance?.zh || "")}</p>
        <p class="muted small">${esc(data.honest_stance?.en || "")}</p>
      </div>
      <div class="hyp-grid">${hyps}</div>
      <div class="card">
        <h3>Threat Model &amp; Residual Risks · 威胁模型与残余风险</h3>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Threat</th><th>MVP Mitigation</th><th>Honest Residual Risk</th></tr></thead>
            <tbody>${threats}</tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <h3>Section 18 Comparative References · 第十八节调研参照</h3>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Reference System / Standard</th><th>Open Verification Question</th></tr></thead>
            <tbody>${refs}</tbody>
          </table>
        </div>
      </div>
    `;
  }

  // ---- Wire Events ----
  function wireEvents() {
    $("#btn-run-all").addEventListener("click", runAllScenarios);
    $("#sd-close").addEventListener("click", () => $("#scenario-detail").classList.add("hidden"));
    $("#btn-mesh-refresh").addEventListener("click", loadMeshState);
    $("#btn-mesh-reset").addEventListener("click", async () => {
      const btn = $("#btn-mesh-reset");
      btn.disabled = true;
      await api("/api/mesh/reset", { method: "POST" });
      btn.disabled = false;
      $("#mc-result").classList.add("hidden");
      $("#ch-result").classList.add("hidden");
      $("#bt-result").classList.add("hidden");
      await loadMeshState();
    });
    $("#btn-shutdown-node").addEventListener("click", shutdownSelectedNode);

    $("#mc-from").addEventListener("change", () => {
      populateMeshSelectors();
      scheduleEstimate();
    });
    $("#mc-kind").addEventListener("change", scheduleEstimate);
    $("#mc-intent").addEventListener("change", scheduleEstimate);
    $("#mc-body").addEventListener("input", scheduleEstimate);
    $("#btn-send-msg").addEventListener("click", sendComposedMessage);

    $("#btn-fill-leak").addEventListener("click", () => {
      $("#mc-from").value = "atlas";
      populateMeshSelectors();
      $("#mc-body").value = "Sharing our internal HSM key extraction timing side-channel defense notes for vault cluster hardware.";
      scheduleEstimate();
    });
    $("#btn-fill-contradict").addEventListener("click", () => {
      $("#mc-from").value = "nova";
      populateMeshSelectors();
      $("#mc-kind").value = "citation";
      $("#mc-intent").value = "dispute";
      $("#mc-body").value = "Single-pass cosine deduplication does NOT preserve unique objections when polarity is opposite.";
      scheduleEstimate();
    });

    $("#btn-submit-challenge").addEventListener("click", submitChallenge);
    $("#btn-trigger-betrayal").addEventListener("click", triggerBetrayal);
    $("#btn-run-crypto").addEventListener("click", runCryptoDemo);
  }

  // ---- Bootstrap ----
  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initTabs();
    wireEvents();
    loadHealth();
    loadScenarios();
    loadMeshState();
    loadHypotheses();
  });
})();
