/* ============================================================================
   attn-trust Workbench — Core State, Chrome, i18n, Command Palette & API
   User-centric 5-workspace architecture · Zero external dependencies
   ============================================================================ */

(() => {
  "use strict";

  const I18N = {
    en: {
      brandSub: "Personal Trust & Security Workbench",
      myNodesLabel: "My Nodes & Network",
      spawnNode: "Launch New Node",
      grpWorkspace: "Workbench",
      grpSecurity: "Security & Defense",
      navToday: "Today",
      navTopics: "Topics & Budgets",
      navNodes: "Nodes & Trust",
      navSessions: "Sessions & Disputes",
      navSecurity: "Security Center",
      offlineReady: "Local-First · Zero CDN",
      mineTag: "Mine",
      msgsShort: "Daily Uses",
      bytesShort: "Traffic",
      quickCmd: "Command",
      resetMesh: "Reset Demo",
      online: "Online",
      offline: "Offline",
      noData: "No records yet",
      copied: "Copied node SHA-384 fingerprint",
      meshResetOk: "Demo network reset to initial state",
      custodyBtn: "Root & Delegation",
    },
    zh: {
      brandSub: "个人信任与安全工作台",
      myNodesLabel: "我的节点与网络",
      spawnNode: "发起新节点",
      grpWorkspace: "工作台",
      grpSecurity: "安全与防护",
      navToday: "今日总览",
      navTopics: "主题与预算",
      navNodes: "节点与信任",
      navSessions: "会话与异议",
      navSecurity: "安全中心",
      offlineReady: "纯本地运行 · 零外链",
      mineTag: "我发起",
      msgsShort: "今日次数",
      bytesShort: "今日流量",
      quickCmd: "快捷命令",
      resetMesh: "重置环境",
      online: "在线",
      offline: "离线",
      noData: "暂无记录",
      copied: "已复制节点 SHA-384 身份指纹",
      meshResetOk: "已重置为初始演示节点网络",
      custodyBtn: "根授权与热密钥",
    },
  };

  const state = {
    lang: localStorage.getItem("at-lang") || "zh",
    theme: localStorage.getItem("at-theme") || "dark",
    view: "today",
    mesh: null,
    activeNodeID: null,
    securityOverview: null,
    scenarioReports: {},
    activeDrillDetail: null,
    cryptoResult: null,
    hypotheses: null,
    auditReport: null,
    auditTargetID: "",
    inboxFilter: "all",
    cmdSelectedIdx: 0,
    estimateTimer: null,
    lastBetrayal: null,
    lastShutdown: null,
    lastBundleExport: null,
    lastBundleImport: null,
    lastDecryptResult: null,
    custodyTree: null,
    custodyVerifyResults: {},
    ceremonyMnemonicDraft: "",
    lastDelegateResult: null,
    lastRevokeResult: null,
    genesis: null,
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

  // ---- Node Accessors ----
  function getNodes() {
    return (state.mesh && Array.isArray(state.mesh.nodes)) ? state.mesh.nodes : [];
  }

  function isOwnedNode(n) {
    return Boolean(n && n.owned_by_me);
  }

  function getActiveNode() {
    const nodes = getNodes();
    if (!nodes.length) return null;
    const found = nodes.find((n) => n.node_id === state.activeNodeID);
    if (found) return found;
    const atlas = nodes.find((n) => nodeDisplayName(n) === "atlas");
    const owned = nodes.find((n) => isOwnedNode(n));
    const chosen = atlas || owned || nodes[0];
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

  function getNodeTopicBudgets(n) {
    return (n && Array.isArray(n.topic_budgets)) ? n.topic_budgets : [];
  }

  function getNodeDigest(n) {
    return (n && n.today_digest) ? n.today_digest : null;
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
      btn.textContent = state.theme === "dark" ? bi("☀ Ivory", "☀ 浅色") : bi("☾ Obsidian", "☾ 深色");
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
    applyTheme();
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
    if (viewName === "security") {
      loadSecurityOverview();
      loadCustodyTree();
    }
    renderActiveView();
  }

  function selectActiveNode(nodeID) {
    state.activeNodeID = nodeID;
    renderChrome();
    if (state.view === "security") {
      loadSecurityOverview();
      loadCustodyTree();
    }
    renderActiveView();
  }

  function renderActiveView() {
    if (window.WBViews && typeof window.WBViews.render === "function") {
      window.WBViews.render(state.view);
    }
  }

  // ---- Chrome Rendering ----
  function renderChrome() {
    const nodes = getNodes();
    const active = getActiveNode();
    const onlineCount = nodes.filter((n) => n.online).length;
    const ownedCount = nodes.filter((n) => isOwnedNode(n)).length;

    const countEl = $("#rail-node-count");
    if (countEl) countEl.textContent = `${ownedCount}/${nodes.length}`;

    const healthDot = $("#rail-health-dot");
    if (healthDot) {
      healthDot.classList.toggle("offline", onlineCount === 0);
      healthDot.title = bi(`${onlineCount}/${nodes.length} nodes online`, `${onlineCount}/${nodes.length} 个节点在线`);
    }

    // Node switcher list (my nodes first)
    const listEl = $("#rail-node-list");
    if (listEl) {
      listEl.innerHTML = "";
      const sorted = [...nodes].sort((a, b) => Number(isOwnedNode(b)) - Number(isOwnedNode(a)));
      sorted.forEach((n) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "node-switch-item" + (active && n.node_id === active.node_id ? " active" : "");
        btn.title = `${nodeDisplayName(n)} (${n.online ? t("online") : t("offline")})`;
        const mineBadge = isOwnedNode(n) ? bi("me", "我") : (n.online ? `${getNodeEdges(n).filter((e) => !e.revoked).length}e` : "off");
        btn.innerHTML = `
          <span class="node-dot ${n.online ? "" : "offline"}" style="background:${nodeColor(n)}"></span>
          <span class="node-switch-name">${esc(nodeDisplayName(n))}</span>
          <span class="node-switch-badge" style="${isOwnedNode(n) ? "color:var(--amber)" : ""}">${esc(mineBadge)}</span>
        `;
        btn.addEventListener("click", () => selectActiveNode(n.node_id));
        listEl.appendChild(btn);
      });
    }

    // Topbar active node pill + dual-cap quota mini-gauges
    if (active) {
      $("#top-node-dot").classList.toggle("offline", !active.online);
      $("#top-node-name").textContent = nodeDisplayName(active);
      $("#top-node-owner").classList.toggle("hidden", !isOwnedNode(active));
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
      $("#top-q-reserve").textContent = bi(`Corr Reserve: ${Math.max(0, resM - corrUsed)}/${resM}`, `纠错预留: ${Math.max(0, resM - corrUsed)}/${resM}`);

      // Nav badge counts
      $("#nc-topics").textContent = String(getNodeTopics(active).length);
      $("#nc-nodes").textContent = String(nodes.length);
      $("#nc-sessions").textContent = String(getAllSessions().length);
      if (state.securityOverview && Array.isArray(state.securityOverview.security_drills)) {
        $("#nc-security").textContent = String(state.securityOverview.security_drills.length);
      }
    }
  }

  // ---- Data Loading ----
  async function refreshMesh(silent = false) {
    const { ok, data } = await api("/api/mesh/state");
    if (!ok) {
      if (!silent) toast(data.error || "Failed to fetch network state", "err");
      return false;
    }
    state.mesh = data;
    getActiveNode();
    renderChrome();
    if (state.view === "security") {
      await Promise.all([loadSecurityOverview(true), loadCustodyTree(true)]);
    }
    await loadGenesis(true);
    renderActiveView();
    return true;
  }

  async function loadGenesis(skipRender = false) {
    const { ok, data } = await api("/api/genesis");
    if (ok && data) {
      state.genesis = data;
      if (!skipRender && state.view === "today") renderActiveView();
    }
  }

  async function loadCustodyTree(skipRender = false) {
    const { ok, data } = await api("/api/custody/tree");
    if (ok) {
      state.custodyTree = data;
    }
    if (!skipRender && state.view === "security") renderActiveView();
  }

  async function loadSecurityOverview(skipRender = false) {
    const active = getActiveNode();
    const name = active ? nodeDisplayName(active) : "atlas";
    const { ok, data } = await api(`/api/security/overview?node=${encodeURIComponent(name)}`);
    if (ok) {
      state.securityOverview = data;
      if (Array.isArray(data.security_drills)) {
        $("#nc-security").textContent = String(data.security_drills.length);
      }
      if (!skipRender && state.view === "security") renderActiveView();
    }
  }

  async function loadHypotheses() {
    const { ok, data } = await api("/api/hypotheses");
    if (ok) {
      state.hypotheses = data;
      if (state.view === "security") renderActiveView();
    }
  }

  // ---- Reusable Modals ----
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
          <h3 class="card-title">${bi("Launch New Node", "发起新节点")}</h3>
          <p class="card-sub">${bi("Creates a new local node owned by you with fresh Ed25519 + ML-KEM-768 keys and verifies handshakes with online peers.", "为你创建一个全新独立节点，自动生成 Ed25519 + ML-KEM-768 密钥并与在线节点完成身份握手。")}</p>
        </div>
        <button class="btn btn-xs btn-ghost" data-close-modal type="button">✕</button>
      </div>
      <form id="form-spawn-node">
        <div class="form-grid">
          <div class="field">
            <label>${bi("Node Name", "节点名称")}</label>
            <input type="text" name="name" placeholder="例如：orion" required>
          </div>
          <div class="field">
            <label>${bi("Owner / Display Name", "显示名称")}</label>
            <input type="text" name="principal_name" placeholder="例如：Orion 研究节点">
          </div>
        </div>
        <div class="form-grid-3">
          <div class="field">
            <label>${bi("Node Role Type", "主体类型")}</label>
            <select name="principal_kind">
              <option value="human">${bi("Personal (human)", "个人 (human)")}</option>
              <option value="agent">${bi("Assistant (agent)", "智能体 (agent)")}</option>
              <option value="org">${bi("Organization (org)", "团队/机构 (org)")}</option>
            </select>
          </div>
          <div class="field">
            <label>${bi("Daily Send Budget", "每日外发次数上限")}</label>
            <input type="number" name="max_messages" value="12" min="1" max="500">
          </div>
          <div class="field">
            <label>${bi("Correction Reserve", "纠错预留次数")}</label>
            <input type="number" name="reserve_corrections" value="3" min="0" max="100">
          </div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label>${bi("Daily Traffic Limit (Bytes)", "每日流量上限 (字节)")}</label>
            <input type="number" name="max_bytes" value="16384" min="512" step="1024">
          </div>
          <div class="field">
            <label>${bi("Anti-Style-Bias Protection", "反文风偏见保护")}</label>
            <label class="check-pill" style="margin-top:3px">
              <input type="checkbox" name="style_bias_guard" checked>
              <span>${bi("Protect rough but valid counterexamples", "防止表达粗糙但有价值的反例被忽略")}</span>
            </label>
          </div>
        </div>
        <div class="field">
          <label>${bi("Public Topics (comma-separated)", "公开主题（逗号分隔）")}</label>
          <input type="text" name="public_topics" placeholder="形式化验证, 模型安全评测">
        </div>
        <div class="field">
          <label>${bi("Private Local Topics (never shared, enables leak warning)", "本地私密主题（仅本地保存，开启外发防泄漏提醒）")}</label>
          <input type="text" name="private_topics" placeholder="内部密钥运维流程">
        </div>
        <div class="form-actions" style="justify-content:flex-end">
          <button type="button" class="btn btn-ghost" data-close-modal>${bi("Cancel", "取消")}</button>
          <button type="submit" class="btn btn-primary" id="btn-spawn-submit">${bi("Launch & Connect", "发起并连接")}</button>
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
        btn.textContent = bi("Launching…", "正在启动…");
        const { ok, data } = await api("/api/mesh/nodes", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        btn.disabled = false;
        if (!ok) {
          toast(data.error || "Failed to launch node", "err");
          btn.textContent = bi("Launch & Connect", "发起并连接");
          return;
        }
        closeModal();
        await refreshMesh(true);
        if (data.node && data.node.node_id) {
          selectActiveNode(data.node.node_id);
        }
        toast(
          bi(
            `New hot node "${payload.name}" launched (zero root secret on device). Open Security Center to sign a Delegation Session with your offline root mnemonic.`,
            `新热节点「${payload.name}」已创建（零根密钥驻留），可前往安全中心用离线根助记词为其签发根授权会话`
          ),
          "ok"
        );
      });
    });
  }

  function openRootOnceModal(rootData) {
    const phrase = String((rootData && rootData.mnemonic_once) || "").trim();
    const words = phrase.split(/\s+/).filter(Boolean);
    const rootID = (rootData && rootData.root_node_id) || "";
    const label = (rootData && rootData.label) || bi("Offline Root Identity", "离线根身份");
    const encBackup = rootData && rootData.encrypted_backup;

    openModal(`
      <div id="modal-root-once">
        <div class="card-header">
          <div>
            <h3 class="card-title">🛡️ ${bi("One-Time Offline Root Mnemonic", "一次性离线根助记词")} — ${esc(label)}</h3>
            <p class="card-sub">${bi("Generated in an ephemeral ceremony and wiped immediately from server memory.", "已在一次性离线仪式中生成并从服务端内存立即清零。")}</p>
          </div>
          <button class="btn btn-xs btn-ghost" data-close-modal type="button">✕</button>
        </div>
        <div class="callout callout-coral" style="margin-bottom:10px">
          <div class="callout-title">⚠ ${bi("Server Retains ZERO Secrets", "服务器不保存助记词，关闭后永不可再查")}</div>
          <div style="font-size:12px">${bi("The server holds only your public root anchor. Write these 12 words down offline or download the encrypted backup before closing.", "服务端仅保留公开根锚点（RootNodeID 与公钥）。关闭本弹窗后，这 12 个词永远无法再次找回。")}</div>
        </div>
        ${rootID ? `<div class="mono" style="font-size:11.5px;color:var(--muted);margin-bottom:8px">RootNodeID: ${esc(rootID)}</div>` : ""}
        <div class="mnemonic-grid">
          ${words.map((w, idx) => `<div class="mnemonic-tile"><span class="mnemonic-idx">${idx + 1}.</span><span class="mnemonic-word">${esc(w)}</span></div>`).join("")}
        </div>
        <div class="form-actions" style="justify-content:flex-end;margin-top:12px;flex-wrap:wrap">
          <button class="btn btn-sm btn-ghost" id="btn-copy-root-once" type="button">${bi("Copy 12 Words", "复制 12 词助记词")}</button>
          ${encBackup ? `<button class="btn btn-sm btn-jade" id="btn-dl-root-backup" type="button">${bi("Download Encrypted Backup (.attn-root-keystore.json)", "下载离线加密备份 (.attn-root-keystore.json)")}</button>` : ""}
          <button class="btn btn-sm btn-cobalt" id="btn-fill-ceremony" type="button">${bi("Fill Ceremony Desk to Test", "填入离线签发台测试")}</button>
          <button class="btn btn-sm btn-primary" data-close-modal type="button">${bi("I Saved It Offline — Close", "我已离线保存，关闭弹窗")}</button>
        </div>
      </div>
    `, (card) => {
      card.querySelectorAll("[data-close-modal]").forEach((b) => b.addEventListener("click", closeModal));
      const copyBtn = $("#btn-copy-root-once", card);
      if (copyBtn) {
        copyBtn.addEventListener("click", () => {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(phrase).then(() => toast(bi("12-word offline root mnemonic copied", "已复制 12 词离线根助记词"), "ok"));
          } else {
            toast(phrase, "ok");
          }
        });
      }
      const dlBtn = $("#btn-dl-root-backup", card);
      if (dlBtn && encBackup) {
        dlBtn.addEventListener("click", () => {
          const jsonStr = JSON.stringify(encBackup, null, 2);
          const blob = new Blob([jsonStr], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = `${label.replace(/[^a-zA-Z0-9_-]+/g, "-") || "root"}.attn-root-keystore.json`;
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          toast(bi("Downloaded encrypted offline root keystore", "已下载 AES-256-GCM 离线加密根密钥库"), "ok");
        });
      }
      const fillBtn = $("#btn-fill-ceremony", card);
      if (fillBtn) {
        fillBtn.addEventListener("click", () => {
          state.ceremonyMnemonicDraft = phrase;
          closeModal();
          switchView("security");
          setTimeout(() => {
            const desk = $("#custody-ceremony-desk");
            if (desk) desk.scrollIntoView({ behavior: "smooth", block: "start" });
          }, 50);
          toast(bi("Filled offline ceremony desk (client-side memory only)", "已临时填入下方离线签发台（仅前端内存，刷新即清空）"), "ok");
        });
      }
    });
  }

  function openAddTopicModal() {
    const active = getActiveNode();
    if (!active) return;
    openModal(`
      <div class="card-header">
        <div>
          <h3 class="card-title">${bi("New Topic for", "新建主题 —")} ${esc(nodeDisplayName(active))}</h3>
          <p class="card-sub">${bi("Set a daily count budget for this topic. Private local topics stay on-device and arm outbound leak warnings.", "为该主题分配每日次数预算。设为「本地私密」的主题仅保存在本机并自动开启防外发泄漏守护。")}</p>
        </div>
        <button class="btn btn-xs btn-ghost" data-close-modal type="button">✕</button>
      </div>
      <form id="form-add-topic">
        <div class="field">
          <label>${bi("Topic Title", "主题名称")}</label>
          <input type="text" name="title" required placeholder="例如：模型幻觉复现与验证">
        </div>
        <div class="form-grid-3">
          <div class="field">
            <label>${bi("Category", "分类")}</label>
            <select name="kind">
              <option value="method">${bi("Method", "方法")}</option>
              <option value="question">${bi("Question", "问题")}</option>
              <option value="claim">${bi("Claim", "主张")}</option>
              <option value="observation">${bi("Observation", "观察")}</option>
              <option value="result">${bi("Result", "结论")}</option>
              <option value="rebuttal">${bi("Rebuttal", "反驳")}</option>
            </select>
          </div>
          <div class="field">
            <label>${bi("Visibility", "可见范围")}</label>
            <select name="visibility">
              <option value="public">${bi("Public (Discoverable)", "公开（可交流）")}</option>
              <option value="private_local">${bi("Private Local (Leak Guard)", "本地私密（防泄漏守护）")}</option>
            </select>
          </div>
          <div class="field">
            <label>${bi("Daily Budget (uses)", "每日预算（次）")}</label>
            <input type="number" name="budget_count" value="10" min="1" max="500">
          </div>
        </div>
        <div class="field">
          <label>${bi("Description & Keywords", "说明与关键词")}</label>
          <textarea name="description" rows="3" placeholder="描述关注的边界、关键词或防泄漏敏感词…"></textarea>
        </div>
        <div class="form-actions" style="justify-content:flex-end">
          <button type="button" class="btn btn-ghost" data-close-modal>${bi("Cancel", "取消")}</button>
          <button type="submit" class="btn btn-primary">${bi("Create Topic", "创建主题")}</button>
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
            budget_count: Number(fd.get("budget_count") || 10),
          }),
        });
        if (!ok) {
          toast(data.error || "Failed to add topic", "err");
          return;
        }
        closeModal();
        await refreshMesh(true);
        toast(bi("Topic created with daily budget", "已新建主题并配置每日预算"), "ok");
      });
    });
  }

  // ---- Command Palette (⌘K / Ctrl+K) ----
  function getCommandItems() {
    const items = [
      { label: bi("Go to Today Overview", "前往：今日总览（节点、主题预算、信任与今日结论）"), cat: "View", run: () => switchView("today") },
      { label: bi("Go to Topics & Budgets", "前往：主题与预算（预算调整、预筛与消息发送）"), cat: "View", run: () => switchView("topics") },
      { label: bi("Go to Nodes & Trust", "前往：节点与信任（算力授权、根项目与信誉包）"), cat: "View", run: () => switchView("nodes") },
      { label: bi("Go to Sessions & Disputes", "前往：会话与异议（人机归属、核查与质询）"), cat: "View", run: () => switchView("sessions") },
      { label: bi("Go to Security Center", "前往：安全中心（后量子加密、隐私披露、熔断与8项安全演练）"), cat: "View", run: () => switchView("security") },
      { label: bi("Open Cold-Root Custody & Delegation", "打开：冷热分离 · 根授权谱系与离线签发台"), cat: "Security", run: () => { switchView("security"); setTimeout(() => { const el = $("#custody-section"); if (el) el.scrollIntoView({ behavior: "smooth", block: "start" }); }, 40); } },
      { label: bi("Launch New Node…", "发起新节点…"), cat: "Action", run: () => openSpawnNodeModal() },
      { label: bi("New Topic with Budget…", "新建主题并设置预算…"), cat: "Action", run: () => openAddTopicModal() },
      { label: bi("Run All 8 Security & Resilience Drills", "一键运行全部 8 项安全与对抗演练"), cat: "Security", run: () => { switchView("security"); window.WBViews && window.WBViews.runAllDrills && window.WBViews.runAllDrills(); } },
      { label: bi("Run Live Ed25519 + ML-KEM-768 Crypto Test", "运行实时身份握手与后量子加密测试"), cat: "Security", run: () => { switchView("security"); window.WBViews && window.WBViews.runCryptoDemo && window.WBViews.runCryptoDemo(); } },
      { label: bi("Toggle Obsidian / Ivory Theme", "切换深色 / 象牙浅色主题"), cat: "UI", run: () => { state.theme = state.theme === "dark" ? "light" : "dark"; applyTheme(); renderActiveView(); } },
      { label: bi("Switch Language (中文 / EN)", "切换中英文（中文 / EN）"), cat: "UI", run: () => { state.lang = state.lang === "zh" ? "en" : "zh"; applyLang(); renderChrome(); renderActiveView(); } },
      { label: bi("Reset Demo Network", "重置演示网络环境"), cat: "Danger", run: () => resetMesh() },
    ];
    getNodes().forEach((n) => {
      items.push({
        label: bi(`Switch active node → ${nodeDisplayName(n)}`, `切换当前视角节点 → ${nodeDisplayName(n)}`),
        cat: isOwnedNode(n) ? bi("My Node", "我发起") : (n.online ? bi("Peer", "对端") : bi("Offline", "离线")),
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
    const H = 310;
    const cx = W / 2;
    const cy = H / 2;
    const R = Math.min(115, Math.max(88, 128 - nodes.length * 4));

    const pos = {};
    nodes.forEach((n, idx) => {
      const angle = -Math.PI / 2 + (2 * Math.PI * idx) / nodes.length;
      pos[n.node_id] = {
        x: cx + R * Math.cos(angle) * 1.45,
        y: cy + R * Math.sin(angle) * 0.94,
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

    nodes.forEach((peer) => {
      if (peer.node_id === active.node_id) return;
      const pTo = pos[peer.node_id];
      const e = edgeByTarget[peer.node_id];

      const dx = pTo.x - pFrom.x;
      const dy = pTo.y - pFrom.y;
      const dist = Math.hypot(dx, dy) || 1;
      const x1 = pFrom.x + (dx / dist) * 32;
      const y1 = pFrom.y + (dy / dist) * 32;
      const x2 = pTo.x - (dx / dist) * 34;
      const y2 = pTo.y - (dy / dist) * 34;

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
          label = bi("REVOKED", "已熔断");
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
      svg += `<rect x="${(mx - 24).toFixed(1)}" y="${(my - 9).toFixed(1)}" width="48" height="18" rx="4" fill="var(--card)" stroke="${stroke}" stroke-width="0.9"/>`;
      svg += `<text x="${mx.toFixed(1)}" y="${(my + 3.5).toFixed(1)}" text-anchor="middle" fill="${stroke}" font-size="10" font-family="ui-monospace, monospace" font-weight="600">${label}</text>`;
    });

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
        svg += `<text x="${p.x.toFixed(1)}" y="${(p.y + 41).toFixed(1)}" text-anchor="middle" fill="var(--amber)" font-size="10" font-weight="600">${bi("ACTIVE VIEW", "当前视角")}</text>`;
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
    state.lastBetrayal = null;
    state.lastShutdown = null;
    state.auditReport = null;
    state.lastDecryptResult = null;
    state.custodyTree = null;
    state.custodyVerifyResults = {};
    state.ceremonyMnemonicDraft = "";
    state.lastDelegateResult = null;
    state.lastRevokeResult = null;
    getActiveNode();
    renderChrome();
    await Promise.all([loadSecurityOverview(true), loadCustodyTree(true), loadGenesis(true)]);
    renderActiveView();
    toast(t("meshResetOk"), "ok");
  }

  // ---- Wire Global Chrome ----
  function initChrome() {
    applyLang();

    $("#btn-rail-toggle").addEventListener("click", () => {
      $("#workbench-shell").classList.toggle("rail-collapsed");
    });

    $("#btn-theme-toggle").addEventListener("click", () => {
      state.theme = state.theme === "dark" ? "light" : "dark";
      applyTheme();
      renderActiveView();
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
    const openVaultBtn = $("#btn-open-vault");
    if (openVaultBtn) {
      openVaultBtn.addEventListener("click", () => {
        switchView("security");
        setTimeout(() => {
          const el = $("#custody-section");
          if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 40);
      });
    }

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

    $("#modal-backdrop").addEventListener("click", (e) => {
      if (e.target.id === "modal-backdrop") closeModal();
    });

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

  window.WB = {
    state, $, $$, t, bi, esc, shortID, fmtBytes, fmtTime, toast, api,
    getNodes, isOwnedNode, getActiveNode, nodeDisplayName, nodeColor, nodeNameByID,
    getNodeDrafts, getNodeGrants, getNodeTopics, getNodeTopicBudgets, getNodeDigest,
    getNodeClusters, getNodeEdges, getAllSessions, getAllChallenges, getAllRootProjects,
    switchView, selectActiveNode, refreshMesh, loadSecurityOverview, loadCustodyTree, loadGenesis,
    renderChrome, renderActiveView, renderSVGTrustGraph,
    openModal, closeModal, openSpawnNodeModal, openAddTopicModal, openRootOnceModal,
  };

  document.addEventListener("DOMContentLoaded", async () => {
    initChrome();
    await refreshMesh(true);
    await Promise.all([loadSecurityOverview(true), loadCustodyTree(true), loadGenesis(true), loadHypotheses()]);
    renderChrome();
    renderActiveView();
  });
})();
