/* ============================================================================
   attn-trust Workbench — Core State, Chrome, i18n, Command Palette & API
   Zero external dependencies · 100% offline
   ============================================================================ */

(() => {
  "use strict";

  const I18N = {
    en: {
      brandSub: "Sovereign Node Workbench",
      sovereignNodes: "Sovereign Nodes",
      spawnNode: "Spawn Node",
      grpLocal: "Local Reality",
      grpEpistemic: "Evidence & Governance",
      grpLab: "Verification Lab",
      navOverview: "Overview & Mesh",
      navInbox: "Inbox & Screener",
      navPropagation: "Propagation & Drafts",
      navSessions: "Sessions & Privacy",
      navAudits: "Audits & Challenges",
      navGovernance: "Governance & Projects",
      navScenarios: "Section 17 Lab",
      navCrypto: "Crypto & Hypotheses",
      msgsShort: "Msgs",
      bytesShort: "Bytes",
      quickCmd: "Command",
      resetMesh: "Reset Mesh",
      online: "Online",
      offline: "Offline",
      noData: "No records yet",
      copied: "Copied SHA-384 NodeID to clipboard",
      meshResetOk: "Playground mesh reset to clean 5-node state",
    },
    zh: {
      brandSub: "主权节点工作台",
      sovereignNodes: "主权节点",
      spawnNode: "新建节点",
      grpLocal: "本地主观视角",
      grpEpistemic: "证据与治理",
      grpLab: "协议验证台",
      navOverview: "总览与主观图谱",
      navInbox: "收件箱与向量预筛",
      navPropagation: "传播调度与草稿箱",
      navSessions: "会话归属与隐私披露",
      navAudits: "主张审查与异议台",
      navGovernance: "算力治理与根项目",
      navScenarios: "17 节 8 场景验证台",
      navCrypto: "密码学实验室与待验证",
      msgsShort: "条数",
      bytesShort: "字节",
      quickCmd: "快捷命令",
      resetMesh: "重置网格",
      online: "在线",
      offline: "离线",
      noData: "暂无记录",
      copied: "已复制 SHA-384 NodeID",
      meshResetOk: "已重置为初始 5 节点主权 P2P 网格",
    },
  };

  const state = {
    lang: localStorage.getItem("at-lang") || "zh",
    theme: localStorage.getItem("at-theme") || "dark",
    view: "overview",
    mesh: null,
    activeNodeID: null,
    scenarios: [],
    scenarioReports: {},
    activeScenarioDetail: null,
    cryptoResult: null,
    hypotheses: null,
    auditReport: null,
    auditTargetID: "",
    inboxFilter: "all",
    cmdSelectedIdx: 0,
    estimateTimer: null,
    lastEstimate: null,
    lastSendOutcomes: null,
    lastBetrayal: null,
    lastShutdown: null,
    lastBundleExport: null,
    lastBundleImport: null,
    lastDecryptResult: null,
  };

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function t(key, fallback) {
    const dict = I18N[state.lang] || I18N.en;
    return dict[key] || I18N.en[key] || fallback || key;
  }

  function bi(en, zh) {
    return state.lang === "zh" ? zh : en;
  }

  function esc(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function shortID(id, head = 10, tail = 4) {
    if (!id) return "—";
    if (id.length <= head + tail + 2) return id;
    return `${id.slice(0, head)}…${id.slice(-tail)}`;
  }

  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch {
      return String(iso);
    }
  }

  function toast(msg, kind = "ok") {
    const host = $("#toast-container");
    if (!host) return;
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    const icon = kind === "ok" ? "✓" : kind === "warn" ? "⚠" : "✕";
    el.innerHTML = `<span class="mono" style="font-weight:700">${icon}</span><span>${esc(msg)}</span>`;
    host.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(6px)";
      el.style.transition = "opacity 0.2s, transform 0.2s";
      setTimeout(() => el.remove(), 220);
    }, 3600);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  // ---- Node Accessors (defensive against field naming variants) ----
  function getNodes() {
    return (state.mesh && Array.isArray(state.mesh.nodes)) ? state.mesh.nodes : [];
  }

  function getActiveNode() {
    const nodes = getNodes();
    if (!nodes.length) return null;
    const found = nodes.find((n) => n.node_id === state.activeNodeID);
    if (found) return found;
    const atlas = nodes.find((n) => nodeDisplayName(n) === "atlas");
    const chosen = atlas || nodes[0];
    state.activeNodeID = chosen.node_id;
    return chosen;
  }

  function nodeDisplayName(n) {
    if (!n) return "unknown";
    return (n.role && n.role.name) || n.label || (n.identity && n.identity.pseudonym) || shortID(n.node_id);
  }

  function nodeColor(n) {
    if (n && n.role && n.role.color) return n.role.color;
    const palette = ["#E5A93C", "#5B8DEF", "#2FB980", "#A78BFA", "#F472B6", "#38BDF8"];
    const name = nodeDisplayName(n);
    let h = 0;
    for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) % palette.length;
    return palette[Math.abs(h)];
  }

  function nodeNameByID(id) {
    if (!id) return "—";
    const found = getNodes().find((n) => n.node_id === id);
    return found ? nodeDisplayName(found) : shortID(id);
  }

  function getNodeDrafts(n) {
    if (!n) return [];
    if (Array.isArray(n.drafts) && n.drafts.length) return n.drafts;
    if (n.quota_state && Array.isArray(n.quota_state.drafts)) return n.quota_state.drafts;
    return [];
  }

  function getNodeGrants(n) {
    if (!n) return [];
    if (Array.isArray(n.attention_grants)) return n.attention_grants;
    if (Array.isArray(n.grants)) return n.grants;
    return [];
  }

  function getNodeTopics(n) {
    return (n && Array.isArray(n.topics)) ? n.topics : [];
  }

  function getNodeClusters(n) {
    return (n && Array.isArray(n.screen_clusters)) ? n.screen_clusters : [];
  }

  function getNodeEdges(n) {
    return (n && Array.isArray(n.trust_edges)) ? n.trust_edges : [];
  }

  function getAllSessions() {
    return (state.mesh && Array.isArray(state.mesh.sessions)) ? state.mesh.sessions : [];
  }

  function getAllChallenges() {
    return (state.mesh && Array.isArray(state.mesh.challenges)) ? state.mesh.challenges : [];
  }

  function getAllRootProjects() {
    return (state.mesh && Array.isArray(state.mesh.root_projects)) ? state.mesh.root_projects : [];
  }

  // ---- Theme & Language ----
  function applyTheme() {
    document.documentElement.setAttribute("data-theme", state.theme);
    const btn = $("#btn-theme-toggle");
    if (btn) {
      btn.textContent = state.theme === "dark" ? "☀ Ivory" : "☾ Obsidian";
    }
    localStorage.setItem("at-theme", state.theme);
  }

  function applyLang() {
    document.documentElement.lang = state.lang === "zh" ? "zh-CN" : "en";
    const btn = $("#btn-lang-toggle");
    if (btn) {
      btn.textContent = state.lang === "zh" ? "EN" : "中文";
    }
    $$("[data-i18n]").forEach((el) => {
      el.textContent = t(el.dataset.i18n, el.textContent);
    });
    localStorage.setItem("at-lang", state.lang);
  }

  // ---- Navigation & View Switching ----
  function switchView(viewName) {
    state.view = viewName;
    $$(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    $$(".view-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `view-${viewName}`);
    });
    renderActiveView();
  }

  function selectActiveNode(nodeID) {
    state.activeNodeID = nodeID;
    state.lastEstimate = null;
    renderChrome();
    renderActiveView();
  }

  function renderActiveView() {
    if (window.WBViews && typeof window.WBViews.render === "function") {
      window.WBViews.render(state.view);
    }
  }

  // ---- Chrome Rendering (Rail Switcher, Topbar Pill, Mini-Gauges, Nav Counts) ----
  function renderChrome() {
    const nodes = getNodes();
    const active = getActiveNode();
    const onlineCount = nodes.filter((n) => n.online).length;

    const countEl = $("#rail-node-count");
    if (countEl) countEl.textContent = `${onlineCount}/${nodes.length}`;

    const healthDot = $("#rail-health-dot");
    if (healthDot) {
      healthDot.classList.toggle("offline", onlineCount === 0);
      healthDot.title = `${onlineCount}/${nodes.length} online`;
    }

    // Node switcher list
    const listEl = $("#rail-node-list");
    if (listEl) {
      listEl.innerHTML = "";
      nodes.forEach((n) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "node-switch-item" + (active && n.node_id === active.node_id ? " active" : "");
        btn.title = `${nodeDisplayName(n)} (${n.online ? t("online") : t("offline")})`;
        const edgeCnt = getNodeEdges(n).filter((e) => !e.revoked).length;
        btn.innerHTML = `
          <span class="node-dot ${n.online ? "" : "offline"}" style="background:${nodeColor(n)}"></span>
          <span class="node-switch-name">${esc(nodeDisplayName(n))}</span>
          <span class="node-switch-badge">${n.online ? `${edgeCnt}e` : "off"}</span>
        `;
        btn.addEventListener("click", () => selectActiveNode(n.node_id));
        listEl.appendChild(btn);
      });
    }

    // Topbar active node pill + dual-cap quota mini-gauges
    if (active) {
      $("#top-node-dot").classList.toggle("offline", !active.online);
      $("#top-node-name").textContent = nodeDisplayName(active);
      $("#top-node-id").textContent = shortID(active.node_id, 10, 4);

      const qs = active.quota_state || {};
      const qc = active.quota_config || (active.role && active.role.quota_config) || { max_messages: 12, max_bytes: 16384, reserved_for_corrections: 3 };
      const maxM = Math.max(1, qc.max_messages || 12);
      const maxB = Math.max(1, qc.max_bytes || 16384);
      const sentM = qs.messages_sent || 0;
      const sentB = qs.bytes_sent || 0;
      const pctM = Math.min(100, (sentM / maxM) * 100);
      const pctB = Math.min(100, (sentB / maxB) * 100);

      const fillM = $("#top-q-msg-fill");
      const fillB = $("#top-q-byte-fill");
      fillM.style.width = `${pctM}%`;
      fillM.classList.toggle("warn", pctM >= 75);
      fillB.style.width = `${pctB}%`;
      fillB.classList.toggle("warn", pctB >= 75);

      $("#top-q-msg-val").textContent = `${sentM}/${maxM}`;
      $("#top-q-byte-val").textContent = `${(sentB / 1024).toFixed(1)}/${(maxB / 1024).toFixed(0)}KB`;

      const resM = qc.reserved_for_corrections || 0;
      const corrUsed = qs.correction_messages_sent || 0;
      $("#top-q-reserve").textContent = bi(`Corr Res: ${Math.max(0, resM - corrUsed)}/${resM}`, `纠错预留: ${Math.max(0, resM - corrUsed)}/${resM}`);

      // Nav counts scoped to active node / mesh
      $("#nc-inbox").textContent = String(getNodeClusters(active).length);
      $("#nc-drafts").textContent = String(getNodeDrafts(active).filter((d) => d.status !== "sent" && d.status !== "abandoned").length);
      $("#nc-sessions").textContent = String(getAllSessions().length);
      $("#nc-challenges").textContent = String(getAllChallenges().length);
      $("#nc-projects").textContent = String(getAllRootProjects().length);
    }
  }

  // ---- Data Loading ----
  async function refreshMesh(silent = false) {
    const { ok, data } = await api("/api/mesh/state");
    if (!ok) {
      if (!silent) toast(data.error || "Failed to fetch mesh state", "err");
      return false;
    }
    state.mesh = data;
    getActiveNode();
    renderChrome();
    renderActiveView();
    return true;
  }

  async function loadScenarios() {
    const { ok, data } = await api("/api/scenarios");
    if (ok && Array.isArray(data.scenarios)) {
      state.scenarios = data.scenarios;
      $("#nc-scenarios").textContent = String(state.scenarios.length);
      if (state.view === "scenarios") renderActiveView();
    }
  }

  async function loadHypotheses() {
    const { ok, data } = await api("/api/hypotheses");
    if (ok) {
      state.hypotheses = data;
      if (state.view === "crypto") renderActiveView();
    }
  }

  // ---- Reusable Modal Engine ----
  function openModal(html, onMount) {
    const backdrop = $("#modal-backdrop");
    const card = $("#modal-card");
    card.innerHTML = html;
    backdrop.classList.remove("hidden");
    if (typeof onMount === "function") onMount(card);
  }

  function closeModal() {
    $("#modal-backdrop").classList.add("hidden");
    $("#modal-card").innerHTML = "";
  }

  function openSpawnNodeModal() {
    openModal(`
      <div class="card-header">
        <div>
          <h3 class="card-title">${bi("Spawn Sovereign P2P Node", "新建主权 P2P 节点")}</h3>
          <p class="card-sub">${bi("Boots a live HTTP P2P node with fresh Ed25519 + ML-KEM-768 keys and handshakes with online peers.", "实时启动独立 HTTP P2P 节点，生成全新 Ed25519 + ML-KEM-768 密钥并与在线对端完成握手。")}</p>
        </div>
        <button class="btn btn-xs btn-ghost" data-close-modal type="button">✕</button>
      </div>
      <form id="form-spawn-node">
        <div class="form-grid">
          <div class="field">
            <label>${bi("Node Name", "节点名称")}</label>
            <input type="text" name="name" placeholder="e.g. orion" required>
          </div>
          <div class="field">
            <label>${bi("Principal Display Name", "主体名称")}</label>
            <input type="text" name="principal_name" placeholder="e.g. Orion Research">
          </div>
        </div>
        <div class="form-grid-3">
          <div class="field">
            <label>${bi("Principal Kind", "主体类型")}</label>
            <select name="principal_kind">
              <option value="human">human</option>
              <option value="agent">agent</option>
              <option value="org">org</option>
            </select>
          </div>
          <div class="field">
            <label>${bi("Max Msgs / Day", "每日条数上限")}</label>
            <input type="number" name="max_messages" value="12" min="1" max="500">
          </div>
          <div class="field">
            <label>${bi("Reserve Corrections", "纠错预留条数")}</label>
            <input type="number" name="reserve_corrections" value="3" min="0" max="100">
          </div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label>${bi("Max Bytes / Day", "每日字节上限")}</label>
            <input type="number" name="max_bytes" value="16384" min="512" step="1024">
          </div>
          <div class="field">
            <label>${bi("Style Bias Guard", "反文风偏见保护 (§11)")}</label>
            <label class="check-pill" style="margin-top:3px">
              <input type="checkbox" name="style_bias_guard" checked>
              <span>${bi("Protect rough valid ideas", "保护表达粗糙但有价值的反例")}</span>
            </label>
          </div>
        </div>
        <div class="field">
          <label>${bi("Public Topics (comma-separated)", "公开主题（逗号分隔）")}</label>
          <input type="text" name="public_topics" placeholder="formal-verification, agent-safety">
        </div>
        <div class="field">
          <label>${bi("Private Local Topics (comma-separated, never broadcast)", "本地私密主题（仅本地防泄漏检测）")}</label>
          <input type="text" name="private_topics" placeholder="internal-key-ceremony">
        </div>
        <div class="form-actions" style="justify-content:flex-end">
          <button type="button" class="btn btn-ghost" data-close-modal>${bi("Cancel", "取消")}</button>
          <button type="submit" class="btn btn-primary" id="btn-spawn-submit">${bi("Spawn & Handshake", "启动并握手")}</button>
        </div>
      </form>
    `, (card) => {
      card.querySelectorAll("[data-close-modal]").forEach((b) => b.addEventListener("click", closeModal));
      const form = $("#form-spawn-node", card);
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        const splitCSV = (v) => String(v || "").split(",").map((s) => s.trim()).filter(Boolean);
        const payload = {
          name: String(fd.get("name") || "").trim(),
          principal_name: String(fd.get("principal_name") || "").trim() || String(fd.get("name") || "").trim(),
          principal_kind: String(fd.get("principal_kind") || "human"),
          max_messages: Number(fd.get("max_messages") || 12),
          max_bytes: Number(fd.get("max_bytes") || 16384),
          reserve_corrections: Number(fd.get("reserve_corrections") || 3),
          public_topics: splitCSV(fd.get("public_topics")),
          private_topics: splitCSV(fd.get("private_topics")),
          style_bias_guard: form.querySelector("[name=style_bias_guard]").checked,
        };
        const btn = $("#btn-spawn-submit", card);
        btn.disabled = true;
        btn.textContent = bi("Spawning…", "启动中…");
        const { ok, data } = await api("/api/mesh/nodes", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        btn.disabled = false;
        if (!ok) {
          toast(data.error || "Failed to spawn node", "err");
          btn.textContent = bi("Spawn & Handshake", "启动并握手");
          return;
        }
        closeModal();
        await refreshMesh(true);
        if (data.node && data.node.node_id) {
          selectActiveNode(data.node.node_id);
        }
        toast(bi(`Spawned "${payload.name}" (${data.handshakes || 0} Ed25519 handshakes)`, `已启动节点「${payload.name}」（完成 ${data.handshakes || 0} 次 Ed25519 握手）`), "ok");
      });
    });
  }

  function openAddTopicModal() {
    const active = getActiveNode();
    if (!active) return;
    openModal(`
      <div class="card-header">
        <div>
          <h3 class="card-title">${bi("Add Topic to", "添加主题至")} ${esc(nodeDisplayName(active))}</h3>
          <p class="card-sub">${bi("Private local topics stay on this node and arm the local leak detector (§11).", "private_local 主题仅保存在本地并自动激活防间接泄漏检测（§11）。")}</p>
        </div>
        <button class="btn btn-xs btn-ghost" data-close-modal type="button">✕</button>
      </div>
      <form id="form-add-topic">
        <div class="field">
          <label>${bi("Topic Title", "主题标题")}</label>
          <input type="text" name="title" required placeholder="e.g. Zero-Knowledge Proof Audit">
        </div>
        <div class="form-grid">
          <div class="field">
            <label>${bi("Kind", "类型")}</label>
            <select name="kind">
              <option value="method">method</option>
              <option value="question">question</option>
              <option value="claim">claim</option>
              <option value="observation">observation</option>
              <option value="result">result</option>
              <option value="rebuttal">rebuttal</option>
            </select>
          </div>
          <div class="field">
            <label>${bi("Visibility", "可见性")}</label>
            <select name="visibility">
              <option value="public">public (${bi("Broadcastable", "可公开")})</option>
              <option value="private_local">private_local (${bi("Local Leak Guard", "仅本地防泄漏")})</option>
            </select>
          </div>
        </div>
        <div class="field">
          <label>${bi("Description", "描述与关键词")}</label>
          <textarea name="description" rows="3" placeholder="Keywords and scope for local screening & discovery…"></textarea>
        </div>
        <div class="form-actions" style="justify-content:flex-end">
          <button type="button" class="btn btn-ghost" data-close-modal>${bi("Cancel", "取消")}</button>
          <button type="submit" class="btn btn-primary">${bi("Save Topic", "保存主题")}</button>
        </div>
      </form>
    `, (card) => {
      card.querySelectorAll("[data-close-modal]").forEach((b) => b.addEventListener("click", closeModal));
      $("#form-add-topic", card).addEventListener("submit", async (e) => {
        e.preventDefault();
        const fd = new FormData(e.target);
        const { ok, data } = await api("/api/mesh/topics", {
          method: "POST",
          body: JSON.stringify({
            node: nodeDisplayName(active),
            title: String(fd.get("title") || "").trim(),
            kind: String(fd.get("kind") || "method"),
            visibility: String(fd.get("visibility") || "public"),
            description: String(fd.get("description") || "").trim(),
          }),
        });
        if (!ok) {
          toast(data.error || "Failed to add topic", "err");
          return;
        }
        closeModal();
        await refreshMesh(true);
        toast(bi("Topic added and synced to local screener", "已添加主题并同步至本地向量预筛器"), "ok");
      });
    });
  }

  // ---- Command Palette (⌘K / Ctrl+K) ----
  function getCommandItems() {
    const items = [
      { label: bi("Go to Overview & Mesh", "跳转：总览与主观图谱"), cat: "View", run: () => switchView("overview") },
      { label: bi("Go to Inbox & Screener", "跳转：收件箱与向量预筛"), cat: "View", run: () => switchView("inbox") },
      { label: bi("Go to Propagation & Drafts", "跳转：传播调度与草稿箱"), cat: "View", run: () => switchView("propagation") },
      { label: bi("Go to Sessions & Privacy", "跳转：会话归属与隐私披露"), cat: "View", run: () => switchView("sessions") },
      { label: bi("Go to Audits & Challenges", "跳转：主张审查与异议台"), cat: "View", run: () => switchView("audits") },
      { label: bi("Go to Governance & Projects", "跳转：算力治理与根项目"), cat: "View", run: () => switchView("governance") },
      { label: bi("Go to Section 17 Lab", "跳转：17 节 8 场景验证台"), cat: "View", run: () => switchView("scenarios") },
      { label: bi("Go to Crypto & Hypotheses", "跳转：密码学实验室与待验证"), cat: "View", run: () => switchView("crypto") },
      { label: bi("Spawn New Sovereign Node…", "新建主权 P2P 节点…"), cat: "Action", run: () => openSpawnNodeModal() },
      { label: bi("Run All 8 Section 17 Scenarios", "一键运行全部 8 个 17 节场景"), cat: "Action", run: () => { switchView("scenarios"); window.WBViews && window.WBViews.runAllScenarios(); } },
      { label: bi("Run Live Crypto & ML-KEM-768 Demo", "运行实时 Ed25519 + ML-KEM-768 演示"), cat: "Action", run: () => { switchView("crypto"); window.WBViews && window.WBViews.runCryptoDemo(); } },
      { label: bi("Toggle Obsidian / Ivory Theme", "切换深色 / 象牙浅色主题"), cat: "UI", run: () => { state.theme = state.theme === "dark" ? "light" : "dark"; applyTheme(); } },
      { label: bi("Switch Language (中文 / EN)", "切换语言（中文 / EN）"), cat: "UI", run: () => { state.lang = state.lang === "zh" ? "en" : "zh"; applyLang(); renderChrome(); renderActiveView(); } },
      { label: bi("Reset 5-Node Playground Mesh", "重置 5 节点演示网格"), cat: "Danger", run: () => resetMesh() },
    ];
    getNodes().forEach((n) => {
      items.push({
        label: bi(`Switch active node → ${nodeDisplayName(n)}`, `切换主权节点 → ${nodeDisplayName(n)}`),
        cat: n.online ? "Node" : "Offline",
        run: () => selectActiveNode(n.node_id),
      });
    });
    return items;
  }

  function openCmdPalette() {
    const backdrop = $("#cmd-backdrop");
    const input = $("#cmd-input");
    state.cmdSelectedIdx = 0;
    input.value = "";
    backdrop.classList.remove("hidden");
    renderCmdList("");
    setTimeout(() => input.focus(), 20);
  }

  function closeCmdPalette() {
    $("#cmd-backdrop").classList.add("hidden");
  }

  function renderCmdList(query) {
    const q = (query || "").trim().toLowerCase();
    const all = getCommandItems();
    const filtered = q ? all.filter((it) => it.label.toLowerCase().includes(q) || it.cat.toLowerCase().includes(q)) : all;
    state.cmdFiltered = filtered;
    if (state.cmdSelectedIdx >= filtered.length) state.cmdSelectedIdx = 0;

    const list = $("#cmd-list");
    list.innerHTML = "";
    if (!filtered.length) {
      list.innerHTML = `<div class="empty-state" style="border:none;padding:16px">${bi("No matching commands", "未找到匹配命令")}</div>`;
      return;
    }
    filtered.forEach((it, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cmd-item" + (idx === state.cmdSelectedIdx ? " selected" : "");
      btn.innerHTML = `<span>${esc(it.label)}</span><span class="cmd-cat mono">${esc(it.cat)}</span>`;
      btn.addEventListener("click", () => {
        closeCmdPalette();
        it.run();
      });
      list.appendChild(btn);
    });
  }

  // ---- Interactive SVG Subjective Trust Graph ----
  function renderSVGTrustGraph(svgEl) {
    if (!svgEl) return;
    const nodes = getNodes();
    const active = getActiveNode();
    if (!nodes.length || !active) {
      svgEl.innerHTML = "";
      return;
    }

    const W = 680;
    const H = 320;
    const cx = W / 2;
    const cy = H / 2;
    const R = Math.min(118, Math.max(92, 130 - nodes.length * 4));

    const pos = {};
    // Put active node near center-left or evenly around circle; circular layout keeps labels super crisp
    nodes.forEach((n, idx) => {
      const angle = -Math.PI / 2 + (2 * Math.PI * idx) / nodes.length;
      pos[n.node_id] = {
        x: cx + R * Math.cos(angle) * 1.45,
        y: cy + R * Math.sin(angle) * 0.96,
      };
    });

    const edges = getNodeEdges(active);
    const edgeByTarget = {};
    edges.forEach((e) => {
      if (!edgeByTarget[e.to_node_id] || e.trust_level > edgeByTarget[e.to_node_id].trust_level) {
        edgeByTarget[e.to_node_id] = e;
      }
    });

    const pFrom = pos[active.node_id];
    let svg = `<defs>
      <marker id="arr-jade" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#2FB980"/>
      </marker>
      <marker id="arr-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#E5A93C"/>
      </marker>
      <marker id="arr-coral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#E85D5D"/>
      </marker>
      <marker id="arr-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#636D80"/>
      </marker>
    </defs>`;

    // Draw edges from active node to every other node (showing 0.0 unknown as dashed)
    nodes.forEach((peer) => {
      if (peer.node_id === active.node_id) return;
      const pTo = pos[peer.node_id];
      const e = edgeByTarget[peer.node_id];

      const dx = pTo.x - pFrom.x;
      const dy = pTo.y - pFrom.y;
      const dist = Math.hypot(dx, dy) || 1;
      const padStart = 32;
      const padEnd = 34;
      const x1 = pFrom.x + (dx / dist) * padStart;
      const y1 = pFrom.y + (dy / dist) * padStart;
      const x2 = pTo.x - (dx / dist) * padEnd;
      const y2 = pTo.y - (dy / dist) * padEnd;

      let stroke = "#636D80";
      let marker = "url(#arr-muted)";
      let dash = "4 4";
      let width = 1.4;
      let label = "0.00";

      if (e) {
        if (e.revoked) {
          stroke = "#E85D5D";
          marker = "url(#arr-coral)";
          dash = "3 3";
          width = 1.8;
          label = "REVOKED";
        } else if (e.trust_level >= 0.7) {
          stroke = "#2FB980";
          marker = "url(#arr-jade)";
          dash = "";
          width = 2.4;
          label = e.trust_level.toFixed(2);
        } else if (e.trust_level > 0) {
          stroke = "#E5A93C";
          marker = "url(#arr-amber)";
          dash = "";
          width = 2.0;
          label = e.trust_level.toFixed(2);
        }
      }

      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2;
      svg += `<line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${stroke}" stroke-width="${width}" ${dash ? `stroke-dasharray="${dash}"` : ""} marker-end="${marker}" opacity="0.88"/>`;
      svg += `<rect x="${(mx - 22).toFixed(1)}" y="${(my - 9).toFixed(1)}" width="44" height="18" rx="4" fill="var(--card)" stroke="${stroke}" stroke-width="0.9"/>`;
      svg += `<text x="${mx.toFixed(1)}" y="${(my + 3.5).toFixed(1)}" text-anchor="middle" fill="${stroke}" font-size="10" font-family="ui-monospace, monospace" font-weight="600">${label}</text>`;
    });

    // Draw nodes
    nodes.forEach((n) => {
      const p = pos[n.node_id];
      const isSelf = n.node_id === active.node_id;
      const col = nodeColor(n);
      const opacity = n.online ? "1" : "0.45";
      svg += `<g class="svg-node" data-node-id="${esc(n.node_id)}" style="cursor:pointer" opacity="${opacity}">`;
      if (isSelf) {
        svg += `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="31" fill="none" stroke="var(--amber)" stroke-width="1.5" stroke-dasharray="3 3" opacity="0.85"/>`;
      }
      svg += `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="25" fill="var(--card)" stroke="${isSelf ? "var(--amber)" : col}" stroke-width="${isSelf ? 2.5 : 1.8}"/>`;
      svg += `<circle cx="${(p.x + 17).toFixed(1)}" cy="${(p.y - 17).toFixed(1)}" r="4.5" fill="${n.online ? "#2FB980" : "#E85D5D"}" stroke="var(--card)" stroke-width="1.5"/>`;
      svg += `<text x="${p.x.toFixed(1)}" y="${(p.y + 4).toFixed(1)}" text-anchor="middle" fill="var(--ink)" font-size="11.5" font-weight="650">${esc(nodeDisplayName(n))}</text>`;
      if (isSelf) {
        svg += `<text x="${p.x.toFixed(1)}" y="${(p.y + 42).toFixed(1)}" text-anchor="middle" fill="var(--amber)" font-size="10" font-weight="600">${bi("ACTIVE PERSPECTIVE", "当前主观视角")}</text>`;
      } else if (!n.online) {
        svg += `<text x="${p.x.toFixed(1)}" y="${(p.y + 39).toFixed(1)}" text-anchor="middle" fill="var(--coral)" font-size="10">${bi("OFFLINE", "已离线")}</text>`;
      }
      svg += `</g>`;
    });

    svgEl.innerHTML = svg;
    svgEl.querySelectorAll(".svg-node").forEach((g) => {
      g.addEventListener("click", () => selectActiveNode(g.dataset.nodeId));
    });
  }

  async function resetMesh() {
    const btn = $("#btn-reset-mesh");
    if (btn) btn.disabled = true;
    const { ok, data } = await api("/api/mesh/reset", { method: "POST" });
    if (btn) btn.disabled = false;
    if (!ok) {
      toast(data.error || "Reset failed", "err");
      return;
    }
    state.mesh = data;
    state.activeNodeID = null;
    state.lastEstimate = null;
    state.lastSendOutcomes = null;
    state.lastBetrayal = null;
    state.lastShutdown = null;
    state.auditReport = null;
    state.lastDecryptResult = null;
    getActiveNode();
    renderChrome();
    renderActiveView();
    toast(t("meshResetOk"), "ok");
  }

  // ---- Wire Global Chrome Listeners ----
  function initChrome() {
    applyTheme();
    applyLang();

    $("#btn-rail-toggle").addEventListener("click", () => {
      $("#workbench-shell").classList.toggle("rail-collapsed");
    });

    $("#btn-theme-toggle").addEventListener("click", () => {
      state.theme = state.theme === "dark" ? "light" : "dark";
      applyTheme();
      if (state.view === "overview") renderActiveView();
    });

    $("#btn-lang-toggle").addEventListener("click", () => {
      state.lang = state.lang === "zh" ? "en" : "zh";
      applyLang();
      renderChrome();
      renderActiveView();
    });

    $("#btn-reset-mesh").addEventListener("click", resetMesh);
    $("#btn-open-spawn").addEventListener("click", openSpawnNodeModal);
    $("#btn-open-cmd").addEventListener("click", openCmdPalette);

    $("#btn-copy-node-id").addEventListener("click", () => {
      const active = getActiveNode();
      if (!active) return;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(active.node_id).then(() => toast(t("copied"), "ok"));
      } else {
        toast(active.node_id, "ok");
      }
    });

    $$(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    // Modal backdrop close
    $("#modal-backdrop").addEventListener("click", (e) => {
      if (e.target.id === "modal-backdrop") closeModal();
    });

    // Command palette events
    const cmdBackdrop = $("#cmd-backdrop");
    const cmdInput = $("#cmd-input");
    cmdBackdrop.addEventListener("click", (e) => {
      if (e.target.id === "cmd-backdrop") closeCmdPalette();
    });
    cmdInput.addEventListener("input", () => {
      state.cmdSelectedIdx = 0;
      renderCmdList(cmdInput.value);
    });
    cmdInput.addEventListener("keydown", (e) => {
      const list = state.cmdFiltered || [];
      if (e.key === "Escape") {
        closeCmdPalette();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        state.cmdSelectedIdx = (state.cmdSelectedIdx + 1) % Math.max(1, list.length);
        renderCmdList(cmdInput.value);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        state.cmdSelectedIdx = (state.cmdSelectedIdx - 1 + Math.max(1, list.length)) % Math.max(1, list.length);
        renderCmdList(cmdInput.value);
      } else if (e.key === "Enter" && list[state.cmdSelectedIdx]) {
        e.preventDefault();
        const chosen = list[state.cmdSelectedIdx];
        closeCmdPalette();
        chosen.run();
      }
    });

    // Global ⌘K / Ctrl+K & Escape
    document.addEventListener("keydown", (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (cmdBackdrop.classList.contains("hidden")) openCmdPalette();
        else closeCmdPalette();
      } else if (e.key === "Escape") {
        if (!cmdBackdrop.classList.contains("hidden")) closeCmdPalette();
        else if (!$("#modal-backdrop").classList.contains("hidden")) closeModal();
      }
    });
  }

  // Export clean shared namespace for views.js
  window.WB = {
    state,
    $,
    $$,
    t,
    bi,
    esc,
    shortID,
    fmtBytes,
    fmtTime,
    toast,
    api,
    getNodes,
    getActiveNode,
    nodeDisplayName,
    nodeColor,
    nodeNameByID,
    getNodeDrafts,
    getNodeGrants,
    getNodeTopics,
    getNodeClusters,
    getNodeEdges,
    getAllSessions,
    getAllChallenges,
    getAllRootProjects,
    switchView,
    selectActiveNode,
    refreshMesh,
    renderChrome,
    renderActiveView,
    renderSVGTrustGraph,
    openModal,
    closeModal,
    openSpawnNodeModal,
    openAddTopicModal,
  };

  document.addEventListener("DOMContentLoaded", async () => {
    initChrome();
    await Promise.all([refreshMesh(true), loadScenarios(), loadHypotheses()]);
  });
})();
