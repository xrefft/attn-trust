/* ============================================================================
   attn-trust Workbench — Core Views (Today, Topics & Budgets, Nodes & Trust)
   User-centric 5-workspace architecture · Zero external dependencies
   ============================================================================ */

(() => {
  "use strict";

  const WBViews = (window.WBViews = window.WBViews || {});

  function W() {
    return window.WB;
  }

  function statusPill(status, bi) {
    if (status === "exhausted") return `<span class="pill pill-coral">${bi("Exhausted", "已耗尽")}</span>`;
    if (status === "warning") return `<span class="pill pill-amber">${bi("Near Limit", "接近上限")}</span>`;
    return `<span class="pill pill-jade">${bi("Healthy", "充裕")}</span>`;
  }

  function renderTopicBudgetRow(tb, nodeName, bi, esc, fmtBytes) {
    const pct = Math.min(100, Math.round(((tb.used_count || 0) / Math.max(1, tb.budget_count || 1)) * 100));
    const isPriv = tb.visibility === "private_local";
    const fillCol = tb.status === "exhausted" ? "var(--coral)" : tb.status === "warning" ? "var(--amber)" : "var(--jade)";
    return `
      <div class="topic-budget-row">
        <div class="topic-budget-top">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <strong>${esc(tb.topic_title || tb.topic_id)}</strong>
            <span class="pill ${isPriv ? "pill-coral" : "pill-cobalt"}">${isPriv ? bi("Private Local", "本地私密") : bi("Public", "公开")}</span>
            ${statusPill(tb.status, bi)}
          </div>
          <form class="inline-budget-form" data-budget-form data-node="${esc(nodeName)}" data-topic-id="${esc(tb.topic_id)}">
            <span class="mono" style="font-size:11.5px;color:var(--muted)">${tb.used_count || 0}/${tb.budget_count || 0} ${bi("uses", "次")} · ${fmtBytes(tb.used_bytes)}/${fmtBytes(tb.budget_bytes)}</span>
            <input class="inline-budget-input mono" type="number" name="budget_count" min="1" max="500" value="${tb.budget_count || 10}" aria-label="Daily budget">
            <button class="btn btn-xs btn-ghost" type="submit">${bi("Update", "调整")}</button>
          </form>
        </div>
        <div class="progress-track" style="margin-top:6px">
          <div class="progress-fill" style="width:${pct}%;background:${fillCol}"></div>
        </div>
      </div>
    `;
  }

  function bindBudgetForms(root) {
    const { api, refreshMesh, toast, bi } = W();
    root.querySelectorAll("[data-budget-form]").forEach((form) => {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const node = form.dataset.node;
        const topic_id = form.dataset.topicId;
        const budget_count = Number(form.querySelector("[name=budget_count]").value || 10);
        const { ok, data } = await api("/api/mesh/topics/budget", {
          method: "POST",
          body: JSON.stringify({ node, topic_id, budget_count }),
        });
        if (!ok) {
          toast(data.error || bi("Failed to update budget", "预算更新失败"), "err");
          return;
        }
        await refreshMesh(true);
        toast(bi(`Topic budget updated to ${budget_count}/day`, `已将主题每日预算调整为 ${budget_count} 次`), "ok");
      });
    });
  }

  /* ==========================================================================
     VIEW 1: TODAY OVERVIEW (今日总览)
     ========================================================================== */
  function renderToday() {
    const wb = W();
    const {
      state, bi, esc, shortID, fmtBytes, getNodes, isOwnedNode, getActiveNode, nodeDisplayName,
      nodeNameByID, getNodeTopicBudgets, getNodeDigest, getNodeEdges,
      renderSVGTrustGraph, openSpawnNodeModal, openAddTopicModal, switchView, selectActiveNode,
    } = wb;

    const host = document.getElementById("view-today");
    const active = getActiveNode();
    if (!host || !active) return;

    const nodes = getNodes();
    const ownedNodes = nodes.filter(isOwnedNode);
    const onlineOwned = ownedNodes.filter((n) => n.online).length;
    const budgets = getNodeTopicBudgets(active);
    const usedTotal = budgets.reduce((s, b) => s + (b.used_count || 0), 0);
    const limitTotal = budgets.reduce((s, b) => s + (b.budget_count || 0), 0);
    const edges = getNodeEdges(active);
    const trustedEdges = edges.filter((e) => !e.revoked && e.trust_level > 0);
    const revokedCount = edges.filter((e) => e.revoked).length;
    const digest = getNodeDigest(active) || {
      headline_zh: "暂无今日汇总。",
      headline_en: "No digest available yet.",
      verified_conclusions: [],
      contradictions: [],
      pending_risks: [],
      noise_filtered: 0,
      attention_saved_pct: 0,
    };
    const conclusions = digest.verified_conclusions || [];
    const contradictions = digest.contradictions || [];
    const risks = digest.pending_risks || [];

    host.innerHTML = `
      <div class="view-header">
        <div>
          <h1 class="view-title">${bi("Today Overview", "今日总览")} · ${esc(nodeDisplayName(active))}</h1>
          <p class="view-desc">${bi("At-a-glance status of your sovereign nodes, per-topic daily budgets, trusted peers, and today's verified conclusions.", "一屏掌握我发起的节点、我的主题与每日预算、我信任的节点，以及今天的核验结论与风险提醒。")}</p>
        </div>
        <div class="view-actions">
          <button class="btn btn-sm btn-primary" id="today-btn-spawn" type="button">＋ ${bi("Launch Node", "发起新节点")}</button>
          <button class="btn btn-sm btn-ghost" id="today-btn-topic" type="button">＋ ${bi("New Topic", "新建主题")}</button>
          <button class="btn btn-sm btn-cobalt" id="today-btn-sec" type="button">${bi("Security Center", "安全中心")}</button>
        </div>
      </div>

      <div class="kpi-strip">
        <div class="kpi-card">
          <div class="kpi-label">${bi("Nodes I Initiated", "我发起的节点")}</div>
          <div class="kpi-value tabular">${ownedNodes.length} <span style="font-size:13px;color:var(--muted)">/ ${nodes.length}</span></div>
          <div class="kpi-meta">${bi(`${onlineOwned} online · ${nodes.length - ownedNodes.length} peers`, `${onlineOwned} 个在线 · ${nodes.length - ownedNodes.length} 个对端节点`)}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">${bi("My Topics & Daily Budget", "我的主题与总预算")}</div>
          <div class="kpi-value tabular">${budgets.length} <span style="font-size:13px;color:var(--muted)">(${usedTotal}/${limitTotal})</span></div>
          <div class="kpi-meta">${bi("Count-based daily cap per topic", "按主题分配每日外发次数预算")}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">${bi("Nodes I Trust", "我信任的节点")}</div>
          <div class="kpi-value tabular" style="color:var(--jade)">${trustedEdges.length}</div>
          <div class="kpi-meta">${revokedCount > 0 ? bi(`${revokedCount} revoked edge(s)`, `已熔断 ${revokedCount} 条信任边`) : bi("Subjective zero-trust default", "默认零信任 · 主观按需授权")}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">${bi("Conclusions & Risk Notices", "今日结论与风控")}</div>
          <div class="kpi-value tabular">${conclusions.length} <span style="font-size:13px;color:var(--amber)">/ ${risks.length} ${bi("risks", "风险")}</span></div>
          <div class="kpi-meta">${bi(`${contradictions.length} contradictions preserved · ${digest.noise_filtered || 0} spam blocked`, `保留 ${contradictions.length} 处反例 · 拦截 ${digest.noise_filtered || 0} 条刷屏`)}</div>
        </div>
      </div>

      <div class="card digest-hero">
        <div class="card-header">
          <div>
            <h2 class="card-title">${bi("What Are Today's Conclusions?", "今天的结论是什么")}</h2>
            <p class="digest-headline">${esc(bi(digest.headline_en, digest.headline_zh))}</p>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
            <span class="pill pill-jade">${bi(`Attention Saved ~${digest.attention_saved_pct || 0}%`, `节省约 ${digest.attention_saved_pct || 0}% 注意力`)}</span>
            <span class="pill pill-cobalt">${bi(`Filtered ${digest.noise_filtered || 0} dupes`, `过滤 ${digest.noise_filtered || 0} 条重复`)}</span>
          </div>
        </div>
        <div class="digest-cols">
          <div class="digest-col">
            <div class="digest-col-head">
              <span>${bi("Verified Conclusions", "已核实结论")}</span>
              <span class="pill pill-jade">${conclusions.length}</span>
            </div>
            ${conclusions.length ? conclusions.slice(0, 4).map((c) => `
              <div class="digest-item">
                <div style="display:flex;justify-content:space-between;gap:6px;align-items:center">
                  <strong>${esc(c.title)}</strong>
                  <span class="pill pill-jade">${esc(c.verdict || bi("Signed", "已签署"))}</span>
                </div>
                <div style="font-size:12px;color:var(--ink-secondary);margin-top:3px">${esc(c.summary || "")}</div>
                <div class="mono" style="font-size:11px;color:var(--muted);margin-top:4px">${bi("Source", "来源")}: ${esc(c.source_node)} · ${esc(c.topic || "general")}</div>
              </div>
            `).join("") : `<div class="empty-state">${bi("No signed conclusions yet.", "今日尚无已签署结论。")}</div>`}
          </div>

          <div class="digest-col">
            <div class="digest-col-head">
              <span>${bi("Preserved Contradictions", "保留的反例分歧")}</span>
              <span class="pill pill-amber">${contradictions.length}</span>
            </div>
            ${contradictions.length ? contradictions.slice(0, 3).map((ct) => `
              <div class="digest-item">
                <div style="font-size:12px;font-weight:600;color:var(--amber)">${esc(ct.topic || bi("Disputed Topic", "分歧议题"))}</div>
                <div style="font-size:12px;margin-top:3px"><strong>A:</strong> ${esc(ct.statement_a)}</div>
                <div style="font-size:12px;margin-top:3px;color:var(--ink-secondary)"><strong>B:</strong> ${esc(ct.statement_b)}</div>
                <div style="font-size:11px;color:var(--muted);margin-top:4px">${esc(ct.reason || "")}</div>
              </div>
            `).join("") : `<div class="empty-state">${bi("No opposite-polarity contradictions detected.", "当前未检测到相反结论分歧。")}</div>`}
          </div>

          <div class="digest-col">
            <div class="digest-col-head">
              <span>${bi("Pending Risks & Challenges", "待关注风险与异议")}</span>
              <span class="pill pill-coral">${risks.length}</span>
            </div>
            ${risks.length ? risks.slice(0, 4).map((r) => {
              const sevCls = r.severity === "high" ? "pill-coral" : r.severity === "medium" ? "pill-amber" : "pill-cobalt";
              return `
                <div class="digest-item">
                  <div style="display:flex;justify-content:space-between;gap:6px;align-items:center">
                    <span class="pill ${sevCls}">${esc(r.severity || "info")}</span>
                    <span class="mono" style="font-size:11px;color:var(--muted)">${esc(r.node_name || "")}</span>
                  </div>
                  <div style="font-size:12.5px;margin-top:4px">${esc(r.title)}</div>
                </div>
              `;
            }).join("") : `<div class="empty-state">${bi("All clear — no open risk notices.", "当前无待处理风险。")}</div>`}
          </div>
        </div>
      </div>

      ${state.genesis ? (() => {
        const g = state.genesis;
        const qs = Array.isArray(g.open_questions) ? g.open_questions : [];
        const branches = Array.isArray(g.branches) ? g.branches : [];
        return `
          <div id="genesis-showcase" class="card genesis-card">
            <div class="card-header">
              <div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                  <h2 class="card-title">✦ ${bi("Genesis RootProject #0 · Offline-Verified Origin", "创世根项目 #0 · 离线验签通过")}</h2>
                  <span class="pill ${g.verified ? "pill-jade" : "pill-coral"}">${g.verified ? bi("✓ Ed25519 OriginProof Verified", "✓ 离线验签通过") : bi("Unverified", "未验签")}</span>
                  <span class="pill pill-amber">${bi("0.0 Initial Trust · No Kill-Switch", "陌生人初始信任 0.0 · 无关停开关")}</span>
                </div>
                <p class="card-sub" style="margin-top:4px">${esc(g.inscription || "")}</p>
              </div>
              <div style="display:flex;gap:6px;flex-wrap:wrap">
                <button class="btn btn-xs btn-cobalt" id="genesis-btn-fork" type="button">${bi("Fork Genesis Research", "基于创世分叉研究")}</button>
                <button class="btn btn-xs btn-danger" id="genesis-btn-challenge" type="button">${bi("Challenge Genesis", "向创世提异议")}</button>
              </div>
            </div>
            <div class="genesis-meta mono">
              <span><strong>${bi("Founder", "发起人")}:</strong> ${esc(g.founder_attribution || "Nan Xiao")}</span>
              <span><strong>NodeID:</strong> ${esc(shortID(g.founder_node_id, 13, 4))}</span>
              <span><strong>ContentHash:</strong> ${esc(shortID(g.content_hash, 23, 6))}</span>
              <span><strong>${bi("Forks", "分叉数")}:</strong> ${branches.length}</span>
            </div>
            <details>
              <summary style="cursor:pointer;font-size:12.5px;font-weight:600;color:var(--amber)">
                ${bi(`Inspect All ${qs.length} Inscribed Genesis Questions (3 Security · 2 Physics · 2 Philosophy)`, `展开查看铭刻的 ${qs.length} 个创世开放问题（3 安全 · 2 物理 · 2 哲学：世界存在吗？/ AI 有爱吗？）`)}
              </summary>
              <div class="genesis-q-list">
                ${qs.map((q) => {
                  const isSec = q.startsWith("[Security");
                  const isPhy = q.startsWith("[Physics");
                  const cls = isSec ? "pill-cobalt" : isPhy ? "pill-jade" : "pill-amber";
                  const tag = isSec ? bi("Security", "安全") : isPhy ? bi("Physics", "物理") : bi("Philosophy", "哲学");
                  return `
                    <div class="genesis-q-item">
                      <span class="pill ${cls}" style="margin-bottom:4px;display:inline-block">${tag}</span>
                      <div>${esc(q)}</div>
                    </div>
                  `;
                }).join("")}
              </div>
            </details>
          </div>
        `;
      })() : ""}

      <div class="grid-main-side">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${bi("My Topics & Daily Budgets", "我的主题与预算一览")}</h2>
              <p class="card-sub">${bi("Adjust per-topic daily send caps directly. Private local topics never leave your device.", "可直接微调每个主题的每日次数预算；本地私密主题仅保存在本机。")}</p>
            </div>
            <button class="btn btn-xs btn-ghost" id="today-go-topics" type="button">${bi("Manage All →", "管理全部 →")}</button>
          </div>
          <div class="stack">
            ${budgets.length ? budgets.map((tb) => renderTopicBudgetRow(tb, nodeDisplayName(active), bi, esc, fmtBytes)).join("") : `<div class="empty-state">${bi("No topics configured yet.", "暂未配置主题。")}</div>`}
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${bi("Nodes I Trust", "我信任哪些节点")}</h2>
              <p class="card-sub">${bi("Click any node in the graph to switch perspective.", "点击图谱中任意节点可切换当前视角。")}</p>
            </div>
            <button class="btn btn-xs btn-ghost" id="today-go-nodes" type="button">${bi("Trust Matrix →", "信任详情 →")}</button>
          </div>
          <div class="graph-stage">
            <svg id="today-trust-svg" viewBox="0 0 680 310" style="width:100%;height:auto;display:block"></svg>
            <div class="graph-legend">
              <span><span class="legend-dot" style="background:var(--jade)"></span>${bi("High ≥0.7", "高信任 ≥0.7")}</span>
              <span><span class="legend-dot" style="background:var(--amber)"></span>${bi("Partial", "部分信任")}</span>
              <span><span class="legend-dot" style="background:var(--coral)"></span>${bi("Revoked", "已熔断")}</span>
              <span><span class="legend-dot" style="background:var(--muted-dim)"></span>${bi("Zero-Trust", "默认零信任")}</span>
            </div>
          </div>
          <div class="table-wrap" style="margin-top:10px">
            <table class="data-table">
              <thead>
                <tr>
                  <th>${bi("Peer", "对端节点")}</th>
                  <th>${bi("Trust", "信任分")}</th>
                  <th>${bi("Status / Notes", "状态与备注")}</th>
                </tr>
              </thead>
              <tbody>
                ${edges.length ? edges.map((e) => `
                  <tr data-switch-node="${esc(e.to_node_id)}" style="cursor:pointer">
                    <td><strong>${esc(nodeNameByID(e.to_node_id))}</strong></td>
                    <td class="mono">${e.revoked ? `<span class="pill pill-coral">${bi("Revoked", "已熔断")}</span>` : Number(e.trust_level || 0).toFixed(2)}</td>
                    <td style="font-size:12px;color:var(--muted)">
                      ${e.conflict_of_interest_note ? `<span class="pill pill-amber">COI</span> ${esc(e.conflict_of_interest_note)}` : esc(e.scope || bi("General collaboration", "常规协作"))}
                    </td>
                  </tr>
                `).join("") : `<tr><td colspan="3" style="color:var(--muted)">${bi("No explicit trust edges yet (zero-trust default).", "尚未建立显式信任边（默认零信任）。")}</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    renderSVGTrustGraph(document.getElementById("today-trust-svg"));
    bindBudgetForms(host);
    host.querySelector("#today-btn-spawn").addEventListener("click", openSpawnNodeModal);
    host.querySelector("#today-btn-topic").addEventListener("click", openAddTopicModal);
    host.querySelector("#today-btn-sec").addEventListener("click", () => switchView("security"));
    host.querySelector("#today-go-topics").addEventListener("click", () => switchView("topics"));
    host.querySelector("#today-go-nodes").addEventListener("click", () => switchView("nodes"));
    const genForkBtn = host.querySelector("#genesis-btn-fork");
    if (genForkBtn) {
      genForkBtn.addEventListener("click", () => {
        switchView("nodes");
        setTimeout(() => {
          const el = document.querySelector('[data-fork-form="atnp-genesis-v0.1"]') || document.getElementById("form-create-project");
          if (el) {
            el.scrollIntoView({ behavior: "smooth", block: "center" });
            const inp = el.querySelector("input");
            if (inp) inp.focus();
          }
        }, 60);
      });
    }
    const genChBtn = host.querySelector("#genesis-btn-challenge");
    if (genChBtn) {
      genChBtn.addEventListener("click", () => {
        switchView("sessions");
        setTimeout(() => {
          const form = document.getElementById("form-challenge");
          if (form) {
            form.scrollIntoView({ behavior: "smooth", block: "center" });
            const inp = form.querySelector("[name=premise]");
            if (inp) inp.focus();
          }
        }, 60);
      });
    }
    host.querySelectorAll("[data-switch-node]").forEach((tr) => {
      tr.addEventListener("click", () => selectActiveNode(tr.dataset.switchNode));
    });
  }

  /* ==========================================================================
     VIEW 2: TOPICS & BUDGETS (主题与预算)
     ========================================================================== */
  function renderTopics() {
    const wb = W();
    const {
      state, bi, esc, shortID, fmtBytes, api, toast, refreshMesh,
      getNodes, getActiveNode, nodeDisplayName, getNodeTopicBudgets,
      getNodeClusters, getNodeDrafts, openAddTopicModal,
    } = wb;

    const host = document.getElementById("view-topics");
    const active = getActiveNode();
    if (!host || !active) return;

    const activeName = nodeDisplayName(active);
    const budgets = getNodeTopicBudgets(active);
    const peers = getNodes().filter((n) => n.node_id !== active.node_id);
    const clusters = getNodeClusters(active);
    const drafts = getNodeDrafts(active);

    const filteredClusters = clusters.filter((cl) => {
      if (state.inboxFilter === "contradictions") return (cl.contradiction_ids || []).length > 0;
      if (state.inboxFilter === "sybil") return (cl.sybil_duplicate_ids || []).length > 0;
      return true;
    });

    host.innerHTML = `
      <div class="view-header">
        <div>
          <h1 class="view-title">${bi("Topics & Budgets", "主题与预算")} · ${esc(activeName)}</h1>
          <p class="view-desc">${bi("Configure per-topic daily budgets, inspect local vector pre-screen clusters (contradictions preserved, Sybil spam deduped), and compose quota-checked messages.", "管理每个主题的每日次数预算、审阅本地向量预筛结果（反例并列保留、水军自动去重），并实时估算外发双上限与防私密泄漏提醒。")}</p>
        </div>
        <div class="view-actions">
          <button class="btn btn-sm btn-primary" id="topics-btn-new" type="button">＋ ${bi("New Topic", "新建主题")}</button>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">${bi("Topic Budgets", "主题每日预算")} (${budgets.length})</h2>
            <p class="card-sub">${bi("Sending on a topic debits both its topic budget and your node's global daily dual-cap.", "每次外发都会同步扣减对应主题预算与节点全局每日次数/字节双上限。")}</p>
          </div>
        </div>
        <div class="stack">
          ${budgets.length ? budgets.map((tb) => renderTopicBudgetRow(tb, activeName, bi, esc, fmtBytes)).join("") : `<div class="empty-state">${bi("No topics yet.", "暂无主题。")}</div>`}
        </div>
      </div>

      ${state.genesis ? (() => {
        const g = state.genesis;
        const qs = Array.isArray(g.open_questions) ? g.open_questions : [];
        const branches = Array.isArray(g.branches) ? g.branches : [];
        return `
          <div id="genesis-showcase" class="card genesis-card">
            <div class="card-header">
              <div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                  <h2 class="card-title">✦ ${bi("Genesis RootProject #0 · Offline-Verified Origin", "创世根项目 #0 · 离线验签通过")}</h2>
                  <span class="pill ${g.verified ? "pill-jade" : "pill-coral"}">${g.verified ? bi("✓ Ed25519 OriginProof Verified", "✓ 离线验签通过") : bi("Unverified", "未验签")}</span>
                  <span class="pill pill-amber">${bi("0.0 Initial Trust · No Kill-Switch", "陌生人初始信任 0.0 · 无关停开关")}</span>
                </div>
                <p class="card-sub" style="margin-top:4px">${esc(g.inscription || "")}</p>
              </div>
              <div style="display:flex;gap:6px;flex-wrap:wrap">
                <button class="btn btn-xs btn-cobalt" id="genesis-btn-fork" type="button">${bi("Fork Genesis Research", "基于创世分叉研究")}</button>
                <button class="btn btn-xs btn-danger" id="genesis-btn-challenge" type="button">${bi("Challenge Genesis", "向创世提异议")}</button>
              </div>
            </div>
            <div class="genesis-meta mono">
              <span><strong>${bi("Founder", "发起人")}:</strong> ${esc(g.founder_attribution || "Nan Xiao")}</span>
              <span><strong>NodeID:</strong> ${esc(shortID(g.founder_node_id, 13, 4))}</span>
              <span><strong>ContentHash:</strong> ${esc(shortID(g.content_hash, 23, 6))}</span>
              <span><strong>${bi("Forks", "分叉数")}:</strong> ${branches.length}</span>
            </div>
            <details>
              <summary style="cursor:pointer;font-size:12.5px;font-weight:600;color:var(--amber)">
                ${bi(`Inspect All ${qs.length} Inscribed Genesis Questions (3 Security · 2 Physics · 2 Philosophy)`, `展开查看铭刻的 ${qs.length} 个创世开放问题（3 安全 · 2 物理 · 2 哲学：世界存在吗？/ AI 有爱吗？）`)}
              </summary>
              <div class="genesis-q-list">
                ${qs.map((q) => {
                  const isSec = q.startsWith("[Security");
                  const isPhy = q.startsWith("[Physics");
                  const cls = isSec ? "pill-cobalt" : isPhy ? "pill-jade" : "pill-amber";
                  const tag = isSec ? bi("Security", "安全") : isPhy ? bi("Physics", "物理") : bi("Philosophy", "哲学");
                  return `
                    <div class="genesis-q-item">
                      <span class="pill ${cls}" style="margin-bottom:4px;display:inline-block">${tag}</span>
                      <div>${esc(q)}</div>
                    </div>
                  `;
                }).join("")}
              </div>
            </details>
          </div>
        `;
      })() : ""}

      <div class="grid-main-side">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${bi("Local Vector Pre-Screen Inbox", "本地向量预筛收件箱")}</h2>
              <p class="card-sub">${bi("Opposite-polarity claims are shown side-by-side with neutral labels; Sybil duplicates can be unmerged with one click.", "语义相似但结论相反的主张会以中性标签并列展示，防止反例被吞没；重复刷屏可一键撤销合并。")}</p>
            </div>
            <div class="filter-tabs">
              <button class="filter-tab ${state.inboxFilter === "all" ? "active" : ""}" data-inbox-filter="all" type="button">${bi("All", "全部")} (${clusters.length})</button>
              <button class="filter-tab ${state.inboxFilter === "contradictions" ? "active" : ""}" data-inbox-filter="contradictions" type="button">${bi("Contradictions", "反例分歧")}</button>
              <button class="filter-tab ${state.inboxFilter === "sybil" ? "active" : ""}" data-inbox-filter="sybil" type="button">${bi("Sybil Dedup", "水军去重")}</button>
            </div>
          </div>

          <div class="stack">
            ${filteredClusters.length ? filteredClusters.map((cl) => {
              const contras = cl.contradiction_ids || [];
              const sybils = cl.sybil_duplicate_ids || [];
              const members = cl.member_message_ids || [];
              return `
                <div class="cluster-card">
                  <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;flex-wrap:wrap">
                    <span class="mono" style="font-size:11.5px;color:var(--muted)">${esc(shortID(cl.cluster_id, 14, 4))}</span>
                    <div style="display:flex;gap:6px;flex-wrap:wrap">
                      <span class="pill pill-cobalt">${members.length} ${bi("members", "条聚类")}</span>
                      ${contras.length ? `<span class="pill pill-amber">${contras.length} ${bi("contradiction(s)", "条反例保留")}</span>` : ""}
                      ${sybils.length ? `<span class="pill pill-coral">${sybils.length} ${bi("Sybil dupes", "条刷屏去重")}</span>` : ""}
                    </div>
                  </div>
                  ${contras.length ? `
                    <div class="contradiction-diff" style="margin-top:8px">
                      <div class="diff-pane">
                        <div class="mono" style="font-size:10.5px;color:var(--cobalt);margin-bottom:4px">${bi("Position A (Baseline Sample)", "观点 A（基准样本）")}</div>
                        <div>${esc(cl.representative_text || "")}</div>
                      </div>
                      <div class="diff-pane">
                        <div class="mono" style="font-size:10.5px;color:var(--amber);margin-bottom:4px">${bi("Position B (Preserved Counterexample)", "观点 B（独立保留反例）")}</div>
                        <div>${bi(`${contras.length} opposite-conclusion item(s) kept separate from merge`, `检测到 ${contras.length} 条相反结论反例，已强制独立保留，未被合并吞没`)}</div>
                        <div class="mono" style="font-size:11px;color:var(--muted);margin-top:4px">${contras.map((id) => esc(shortID(id, 10, 4))).join(", ")}</div>
                      </div>
                    </div>
                  ` : `<div style="margin-top:8px;font-size:13px">${esc(cl.representative_text || "")}</div>`}
                  ${(sybils.length || members.length > 1) ? `
                    <div class="cluster-members" style="margin-top:8px">
                      ${sybils.map((mid) => `
                        <span class="member-chip">
                          <span class="mono">${esc(shortID(mid, 10, 4))}</span>
                          <button class="btn btn-xs btn-ghost" data-unmerge-cluster="${esc(cl.cluster_id)}" data-unmerge-msg="${esc(mid)}" type="button">${bi("Unmerge", "撤销合并")}</button>
                        </span>
                      `).join("")}
                      ${members.slice(1).map((mid) => `
                        <span class="member-chip">
                          <span class="mono">${esc(shortID(mid, 10, 4))}</span>
                          <button class="btn btn-xs btn-ghost" data-unmerge-cluster="${esc(cl.cluster_id)}" data-unmerge-msg="${esc(mid)}" type="button">${bi("Unmerge", "撤销合并")}</button>
                        </span>
                      `).join("")}
                    </div>
                  ` : ""}
                </div>
              `;
            }).join("") : `<div class="empty-state">${bi("No pre-screened clusters match this filter.", "当前筛选条件下暂无本地预筛记录。")}</div>`}
          </div>
        </div>

        <div class="stack">
          <div class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">${bi("Compose & Propagate", "外发消息与双上限预估")}</h2>
                <p class="card-sub">${bi("Live quota estimator + private-topic leak guard before sending.", "发送前实时检查每日次数/字节双上限与私密主题防泄漏风险。")}</p>
              </div>
            </div>
            <form id="form-compose">
              <div class="field">
                <label>${bi("Recipients", "接收节点")}</label>
                <div class="checkbox-pills">
                  ${peers.map((p, i) => `
                    <label class="check-pill">
                      <input type="checkbox" name="to" value="${esc(nodeDisplayName(p))}" ${i === 0 ? "checked" : ""}>
                      <span>${esc(nodeDisplayName(p))}</span>
                    </label>
                  `).join("")}
                </div>
              </div>
              <div class="form-grid">
                <div class="field">
                  <label>${bi("Topic", "关联主题")}</label>
                  <select name="topic_id">
                    ${budgets.map((tb) => `<option value="${esc(tb.topic_id)}">${esc(tb.topic_title)} (${tb.used_count}/${tb.budget_count})</option>`).join("")}
                  </select>
                </div>
                <div class="field">
                  <label>${bi("Message Kind", "消息类型")}</label>
                  <select name="kind">
                    <option value="observation">${bi("Observation", "观察")}</option>
                    <option value="claim">${bi("Claim", "主张")}</option>
                    <option value="rebuttal">${bi("Rebuttal", "反驳/反例")}</option>
                    <option value="correction">${bi("Correction", "纠错声明")}</option>
                    <option value="result">${bi("Result", "验证结果")}</option>
                  </select>
                </div>
              </div>
              <div class="form-grid">
                <div class="field">
                  <label>${bi("Citation Intent", "引用意图")}</label>
                  <select name="citation_intent">
                    <option value="support">${bi("Support", "支持")}</option>
                    <option value="refute">${bi("Refute", "反驳")}</option>
                    <option value="extend">${bi("Extend", "补充延伸")}</option>
                    <option value="reproduce">${bi("Reproduce", "复现")}</option>
                  </select>
                </div>
                <div class="field">
                  <label>${bi("Correction Reserve", "纠错预留通道")}</label>
                  <label class="check-pill" style="margin-top:3px">
                    <input type="checkbox" name="is_correction">
                    <span>${bi("Use correction reserve", "启用纠错预留配额")}</span>
                  </label>
                </div>
              </div>
              <div class="field">
                <label>${bi("Summary", "一句话摘要")}</label>
                <input type="text" name="summary" placeholder="${bi("Concise takeaway…", "简要结论或反例要点…")}" required>
              </div>
              <div class="field">
                <label>${bi("Body", "正文内容")}</label>
                <textarea name="body" rows="3" placeholder="${bi("Include reproducible steps or evidence…", "输入可复现证据或观点（若触及本地私密主题将自动预警）…")}" required></textarea>
              </div>
              <div id="compose-estimate-box" class="callout callout-cobalt" style="margin-bottom:10px">
                <div class="callout-title">${bi("Live Quota & Leak Check", "实时配额与防泄漏预检")}</div>
                <div id="compose-estimate-text" style="font-size:12px">${bi("Type a message to preview dual-cap cost and private-topic leak check.", "输入内容后将自动计算双上限消耗与私密主题防泄漏提醒。")}</div>
              </div>
              <div class="form-actions">
                <button class="btn btn-primary" type="submit">${bi("Send Signed Message", "签名外发")}</button>
                <button class="btn btn-ghost" id="btn-save-draft" type="button">${bi("Save to Drafts", "存入草稿队列")}</button>
              </div>
            </form>
          </div>

          <div class="card">
            <div class="card-header">
              <h2 class="card-title">${bi("Drafts Queue", "待发草稿队列")} (${drafts.length})</h2>
            </div>
            <div class="stack">
              ${drafts.length ? drafts.map((d) => `
                <div class="digest-item">
                  <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
                    <strong style="font-size:12.5px">${esc((d.message && d.message.summary) || d.reason || shortID(d.draft_id))}</strong>
                    <span class="pill pill-amber">${esc(d.status || "queued")}</span>
                  </div>
                  <div style="font-size:12px;color:var(--muted);margin-top:3px">${esc((d.message && d.message.body) || "")}</div>
                  <div class="form-actions" style="margin-top:8px">
                    <button class="btn btn-xs btn-jade" data-draft-send="${esc(d.draft_id)}" type="button">${bi("Send Now", "立即发送")}</button>
                    <button class="btn btn-xs btn-danger" data-draft-cancel="${esc(d.draft_id)}" type="button">${bi("Cancel", "取消草稿")}</button>
                  </div>
                </div>
              `).join("") : `<div class="empty-state">${bi("No queued drafts.", "暂无待发草稿。")}</div>`}
            </div>
          </div>
        </div>
      </div>
    `;

    bindBudgetForms(host);
    host.querySelector("#topics-btn-new").addEventListener("click", openAddTopicModal);

    host.querySelectorAll("[data-inbox-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.inboxFilter = btn.dataset.inboxFilter;
        renderTopics();
      });
    });

    host.querySelectorAll("[data-unmerge-cluster]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const { ok, data } = await api("/api/mesh/screen/unmerge", {
          method: "POST",
          body: JSON.stringify({
            node: activeName,
            cluster_id: btn.dataset.unmergeCluster,
            message_id: btn.dataset.unmergeMsg,
          }),
        });
        if (!ok) {
          toast(data.error || bi("Unmerge failed", "撤销合并失败"), "err");
          return;
        }
        await refreshMesh(true);
        toast(bi("Message unmerged into its own cluster", "已撤销合并并恢复为独立条目"), "ok");
      });
    });

    const form = host.querySelector("#form-compose");
    const readComposePayload = () => {
      const fd = new FormData(form);
      const to = Array.from(form.querySelectorAll("input[name=to]:checked")).map((el) => el.value);
      return {
        from: activeName,
        to,
        topic_id: String(fd.get("topic_id") || ""),
        kind: String(fd.get("kind") || "observation"),
        citation_intent: String(fd.get("citation_intent") || "support"),
        summary: String(fd.get("summary") || "").trim(),
        body: String(fd.get("body") || "").trim(),
        is_correction: form.querySelector("[name=is_correction]").checked,
      };
    };

    const runEstimate = async () => {
      const payload = readComposePayload();
      if (!payload.to.length || (!payload.summary && !payload.body)) return;
      const { ok, data } = await api("/api/mesh/estimate", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      const box = host.querySelector("#compose-estimate-box");
      const txt = host.querySelector("#compose-estimate-text");
      if (!box || !txt) return;
      if (!ok) {
        box.className = "callout callout-coral";
        txt.textContent = data.error || "Estimate error";
        return;
      }
      const est = data.estimate || data;
      const leaks = data.leak_warnings || est.leak_warnings || [];
      const allowed = est.allowed !== false;
      box.className = leaks.length ? "callout callout-coral" : (allowed ? "callout callout-jade" : "callout callout-amber");
      const parts = [
        bi(
          `Cost: +${est.message_cost || payload.to.length} uses, ${fmtBytes(est.byte_cost || 0)} · Allowed: ${allowed ? "YES" : "NO"}`,
          `本次消耗：+${est.message_cost || payload.to.length} 次、${fmtBytes(est.byte_cost || 0)} · 允许外发：${allowed ? "是" : "否（超出上限）"}`
        ),
      ];
      if (est.reason) parts.push(est.reason);
      if (leaks.length) {
        parts.push(bi("⚠ PRIVATE TOPIC LEAK WARNING: ", "⚠ 触及本地私密主题防泄漏预警：") + leaks.map((w) => w.warning || w.topic_title || w).join("; "));
      }
      txt.textContent = parts.join(" | ");
    };

    form.addEventListener("input", () => {
      clearTimeout(state.estimateTimer);
      state.estimateTimer = setTimeout(runEstimate, 260);
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = readComposePayload();
      if (!payload.to.length) {
        toast(bi("Select at least one recipient", "请至少选择一个接收节点"), "warn");
        return;
      }
      const { ok, data } = await api("/api/mesh/send", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (!ok) {
        toast(data.error || bi("Send failed", "发送失败"), "err");
        return;
      }
      await refreshMesh(true);
      toast(bi("Signed message delivered & budgets updated", "签名消息已发送并扣减对应主题与双上限预算"), "ok");
    });

    host.querySelector("#btn-save-draft").addEventListener("click", async () => {
      const p = readComposePayload();
      const { ok, data } = await api("/api/mesh/drafts", {
        method: "POST",
        body: JSON.stringify({
          from: p.from,
          to: p.to,
          kind: p.kind,
          intent: p.citation_intent,
          topic: p.topic_id,
          body: p.body || p.summary || "draft",
          reason: p.summary || "saved from composer",
        }),
      });
      if (!ok) {
        toast(data.error || bi("Failed to save draft", "保存草稿失败"), "err");
        return;
      }
      await refreshMesh(true);
      toast(bi("Saved to drafts queue", "已存入待发草稿队列"), "ok");
    });

    host.querySelectorAll("[data-draft-send]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const { ok, data } = await api("/api/mesh/drafts/send", {
          method: "POST",
          body: JSON.stringify({ node: activeName, draft_id: btn.dataset.draftSend }),
        });
        if (!ok) {
          toast(data.error || bi("Send draft failed", "草稿发送失败"), "err");
          return;
        }
        await refreshMesh(true);
        toast(bi("Draft sent", "草稿已签名发送"), "ok");
      });
    });

    host.querySelectorAll("[data-draft-cancel]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const { ok, data } = await api("/api/mesh/drafts/cancel", {
          method: "POST",
          body: JSON.stringify({ node: activeName, draft_id: btn.dataset.draftCancel }),
        });
        if (!ok) {
          toast(data.error || bi("Cancel draft failed", "取消草稿失败"), "err");
          return;
        }
        await refreshMesh(true);
        toast(bi("Draft canceled", "已取消该草稿"), "ok");
      });
    });
  }

  /* ==========================================================================
     VIEW 3: NODES & TRUST (节点与信任)
     ========================================================================== */
  function renderNodes() {
    const wb = W();
    const {
      state, bi, esc, shortID, api, toast, refreshMesh,
      getNodes, isOwnedNode, getActiveNode, nodeDisplayName, nodeNameByID,
      getNodeEdges, getNodeGrants, getAllRootProjects,
      openSpawnNodeModal, selectActiveNode,
    } = wb;

    const host = document.getElementById("view-nodes");
    const active = getActiveNode();
    if (!host || !active) return;

    const activeName = nodeDisplayName(active);
    const nodes = getNodes();
    const peers = nodes.filter((n) => n.node_id !== active.node_id);
    const edges = getNodeEdges(active);
    const grants = getNodeGrants(active);
    const projects = getAllRootProjects();

    // 6-dimension reputation averages across active node's trust edges
    const dimKeys = [
      ["epistemic_accuracy", bi("Accuracy", "结论准确度")],
      ["calibration", bi("Calibration", "校准诚实度")],
      ["falsifiability", bi("Falsifiability", "可证伪贡献")],
      ["attribution_integrity", bi("Attribution", "归属诚信度")],
      ["non_spam_discipline", bi("Anti-Spam", "克制防刷屏")],
      ["helpfulness", bi("Helpfulness", "互助价值")],
    ];
    const validEdges = edges.filter((e) => !e.revoked);
    const dimScores = dimKeys.map(([k, label]) => {
      let sum = 0;
      let cnt = 0;
      validEdges.forEach((e) => {
        const d = e.dimensions || {};
        if (typeof d[k] === "number") {
          sum += d[k];
          cnt++;
        } else if (typeof e.trust_level === "number") {
          sum += e.trust_level;
          cnt++;
        }
      });
      return { label, val: cnt ? sum / cnt : 0 };
    });

    host.innerHTML = `
      <div class="view-header">
        <div>
          <h1 class="view-title">${bi("Nodes & Trust", "节点与信任")} · ${esc(activeName)}</h1>
          <p class="view-desc">${bi("Distinguish nodes you initiated from external peers, manage 6-dimension trust & granular resource grants, fork root projects, and export portable reputation bundles.", "区分我发起的节点与外部对端，管理 6 维信誉与算力/注意力细粒度授权，浏览根项目独立分叉，以及导出/导入可携带信誉包。")}</p>
        </div>
        <div class="view-actions">
          <button class="btn btn-sm btn-primary" id="nodes-btn-spawn" type="button">＋ ${bi("Launch New Node", "发起新节点")}</button>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${bi("My Nodes vs Peer Nodes", "我发起的节点 vs 对端节点")}</h2>
              <p class="card-sub">${bi("You can take any online node offline to test founder-offline survival.", "可随时将任意在线节点下线，验证去中心化独立存活能力。")}</p>
            </div>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>${bi("Node", "节点")}</th>
                  <th>${bi("Ownership", "归属")}</th>
                  <th>${bi("Status", "状态")}</th>
                  <th>${bi("Action", "操作")}</th>
                </tr>
              </thead>
              <tbody>
                ${nodes.map((n) => `
                  <tr>
                    <td>
                      <strong>${esc(nodeDisplayName(n))}</strong>
                      <div class="mono" style="font-size:10.5px;color:var(--muted)">${esc(shortID(n.node_id, 10, 4))}</div>
                    </td>
                    <td>${isOwnedNode(n) ? `<span class="pill pill-amber">${bi("Mine", "我发起")}</span>` : `<span class="pill pill-cobalt">${bi("Peer", "对端")}</span>`}</td>
                    <td><span class="pill ${n.online ? "pill-jade" : "pill-coral"}">${n.online ? bi("Online", "在线") : bi("Offline", "已离线")}</span></td>
                    <td style="white-space:nowrap">
                      <button class="btn btn-xs btn-ghost" data-select-node="${esc(n.node_id)}" type="button">${bi("Focus", "切换")}</button>
                      ${n.online ? `<button class="btn btn-xs btn-danger" data-shutdown-node="${esc(nodeDisplayName(n))}" type="button">${bi("Offline", "下线")}</button>` : ""}
                    </td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${bi("6-Dimension Reputation & Granular Grants", "6 维信誉拆解与算力/注意力授权")}</h2>
              <p class="card-sub">${bi("Grant scoped token / GPU / attention caps to a peer and revoke anytime.", "按主题与用途授予限额 Token/GPU/注意力权限，可随时撤销。")}</p>
            </div>
          </div>
          <div class="dim-grid" style="margin-bottom:14px">
            ${dimScores.map((d) => `
              <div class="dim-row">
                <div class="dim-head"><span>${esc(d.label)}</span><span class="mono">${Math.round(d.val * 100)}%</span></div>
                <div class="dim-track"><div class="dim-fill" style="width:${Math.min(100, Math.round(d.val * 100))}%"></div></div>
              </div>
            `).join("")}
          </div>
          <form id="form-trust-grant" style="border-top:1px solid var(--hairline);padding-top:10px">
            <div class="form-grid-3">
              <div class="field">
                <label>${bi("Grantee Peer", "被授权节点")}</label>
                <select name="grantee">
                  ${peers.map((p) => `<option value="${esc(nodeDisplayName(p))}">${esc(nodeDisplayName(p))}</option>`).join("")}
                </select>
              </div>
              <div class="field">
                <label>${bi("Capability", "授权能力")}</label>
                <select name="capability">
                  <option value="attention_review">${bi("Attention Review", "注意力审阅")}</option>
                  <option value="token_compute">${bi("Token Compute", "Token 算力")}</option>
                  <option value="gpu_verification">${bi("GPU Verification", "GPU 复现验证")}</option>
                </select>
              </div>
              <div class="field">
                <label>${bi("Max Tokens", "Token 限额")}</label>
                <input type="number" name="max_tokens" value="50000" min="1000" step="5000">
              </div>
            </div>
            <div class="form-grid">
              <div class="field">
                <label>${bi("Topic / Purpose", "主题与用途")}</label>
                <input type="text" name="purpose" placeholder="${bi("e.g., Independent counterexample audit", "例如：独立反例复现核查")}" required>
              </div>
              <div class="field">
                <label>${bi("Max GPU Min", "GPU 分钟上限")}</label>
                <div style="display:flex;gap:6px">
                  <input type="number" name="max_gpu_minutes" value="15" min="0" max="600">
                  <button class="btn btn-sm btn-primary" type="submit">${bi("Grant", "授予")}</button>
                </div>
              </div>
            </div>
          </form>
          <div class="stack" style="margin-top:8px">
            ${grants.length ? grants.map((g) => `
              <div class="digest-item" style="display:flex;justify-content:space-between;align-items:center;gap:8px">
                <div>
                  <strong>${esc(nodeNameByID(g.grantee_node_id))}</strong>
                  <span class="pill ${g.revoked ? "pill-coral" : "pill-jade"}">${g.revoked ? bi("Revoked", "已撤销") : esc(g.capability || "grant")}</span>
                  <div class="mono" style="font-size:11px;color:var(--muted)">${esc(g.purpose || "")} · ${g.max_tokens || 0} tok / ${g.max_gpu_minutes || 0}m GPU</div>
                </div>
                ${g.revoked ? "" : `<button class="btn btn-xs btn-danger" data-revoke-grant="${esc(g.grant_id)}" type="button">${bi("Revoke", "撤销")}</button>`}
              </div>
            `).join("") : `<div style="font-size:12px;color:var(--muted)">${bi("No active resource/attention grants.", "暂无生效中的算力/注意力授权。")}</div>`}
          </div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${bi("Root Projects & Fork Explorer", "根项目与独立分叉")} (${projects.length})</h2>
              <p class="card-sub">${bi("Projects remain verifiable and forkable even if the original founder goes offline.", "即使发起节点下线，任何对端仍可离线验证原始签名并独立分叉演进。")}</p>
            </div>
          </div>
          <div class="stack" style="margin-bottom:12px">
            ${projects.length ? projects.map((pr) => `
              <div class="digest-item">
                <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
                  <strong>${esc(pr.title)}</strong>
                  <span class="pill pill-jade">${bi("Origin Signed", "原始签名可验")}</span>
                </div>
                <div style="font-size:12px;color:var(--ink-secondary);margin-top:3px">${esc(pr.summary || "")}</div>
                <div class="mono" style="font-size:11px;color:var(--muted);margin-top:4px">${bi("Origin", "发起节点")}: ${esc(nodeNameByID(pr.origin_node_id))} · ${(pr.forks || []).length} ${bi("fork(s)", "个分叉")}</div>
                <form class="inline-budget-form" data-fork-form="${esc(pr.project_id)}" style="margin-top:8px">
                  <input type="text" name="branch_title" placeholder="${bi("New fork branch title…", "输入独立分叉标题…")}" style="flex:1;padding:4px 8px;font-size:12px" required>
                  <button class="btn btn-xs btn-cobalt" type="submit">${bi("Fork", "独立分叉")}</button>
                </form>
              </div>
            `).join("") : `<div class="empty-state">${bi("No root projects yet.", "暂无根项目。")}</div>`}
          </div>
          <form id="form-create-project" style="border-top:1px solid var(--hairline);padding-top:10px">
            <div class="form-grid">
              <div class="field">
                <label>${bi("New Root Project Title", "新建根项目名称")}</label>
                <input type="text" name="title" placeholder="${bi("e.g., Open Verification Benchmark", "例如：开源复现基准项目")}" required>
              </div>
              <div class="field">
                <label>${bi("Summary", "一句话简介")}</label>
                <div style="display:flex;gap:6px">
                  <input type="text" name="summary" placeholder="${bi("Scope & goals…", "研究范围与目标…")}" required>
                  <button class="btn btn-sm btn-primary" type="submit">${bi("Create", "创建")}</button>
                </div>
              </div>
            </div>
          </form>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${bi("Portable Reputation Bundle", "可携带信誉包")}</h2>
              <p class="card-sub">${bi("Export signed identity, sessions, and trust evidence to migrate across nodes without lock-in.", "导出经加密签名的信誉与贡献证明包，无平台锁定地迁移至任意节点。")}</p>
            </div>
          </div>
          <div class="form-actions" style="margin-bottom:10px">
            <button class="btn btn-sm btn-primary" id="btn-bundle-export" type="button">${bi("Export Bundle from", "导出当前节点信誉包")} (${esc(activeName)})</button>
            <select id="bundle-import-target" style="padding:5px 8px;border-radius:6px;background:var(--input-bg);color:var(--ink);border:1px solid var(--hairline-strong);font-size:12px">
              ${peers.map((p) => `<option value="${esc(nodeDisplayName(p))}">${bi("Import into", "导入至")} ${esc(nodeDisplayName(p))}</option>`).join("")}
            </select>
            <button class="btn btn-sm btn-jade" id="btn-bundle-import" type="button" ${state.lastBundleExport ? "" : "disabled"}>${bi("Verify & Import", "验签并导入")}</button>
          </div>
          ${state.lastBundleImport ? `
            <div class="callout callout-jade" style="margin-bottom:10px">
              <div class="callout-title">${bi("Import Verification Result", "导入验签结果")}</div>
              <div class="mono" style="font-size:11.5px">${esc(JSON.stringify(state.lastBundleImport))}</div>
            </div>
          ` : ""}
          ${state.lastBundleExport ? `
            <pre class="code-block" style="max-height:220px;overflow:auto">${esc(JSON.stringify(state.lastBundleExport, null, 2).slice(0, 2400))}</pre>
          ` : `<div class="empty-state">${bi("Click Export to generate a signed portable reputation bundle.", "点击「导出当前节点信誉包」生成可携带的加密验签证明。")}</div>`}
        </div>
      </div>
    `;

    host.querySelector("#nodes-btn-spawn").addEventListener("click", openSpawnNodeModal);
    host.querySelectorAll("[data-select-node]").forEach((btn) => {
      btn.addEventListener("click", () => selectActiveNode(btn.dataset.selectNode));
    });
    host.querySelectorAll("[data-shutdown-node]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const name = btn.dataset.shutdownNode;
        const { ok, data } = await api("/api/mesh/shutdown-node", {
          method: "POST",
          body: JSON.stringify({ node: name }),
        });
        if (!ok) {
          toast(data.error || bi("Shutdown failed", "下线失败"), "err");
          return;
        }
        state.lastShutdown = data;
        await refreshMesh(true);
        toast(bi(`Node "${name}" is now offline; root projects remain verifiable`, `节点「${name}」已下线，其根项目仍可离线验签`), "warn");
      });
    });

    host.querySelector("#form-trust-grant").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const { ok, data } = await api("/api/mesh/trust/grant", {
        method: "POST",
        body: JSON.stringify({
          grantor: activeName,
          grantee: String(fd.get("grantee") || ""),
          topic: "general",
          capability: String(fd.get("capability") || "attention_review"),
          purpose: String(fd.get("purpose") || "").trim(),
          max_tokens: Number(fd.get("max_tokens") || 50000),
          max_gpu_minutes: Number(fd.get("max_gpu_minutes") || 15),
        }),
      });
      if (!ok) {
        toast(data.error || bi("Grant failed", "授权失败"), "err");
        return;
      }
      await refreshMesh(true);
      toast(bi("Granular resource grant issued", "已签发细粒度算力/注意力授权"), "ok");
    });

    host.querySelectorAll("[data-revoke-grant]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const { ok, data } = await api("/api/mesh/trust/revoke", {
          method: "POST",
          body: JSON.stringify({ grantor: activeName, grant_id: btn.dataset.revokeGrant, reason: "revoked by owner" }),
        });
        if (!ok) {
          toast(data.error || bi("Revoke failed", "撤销失败"), "err");
          return;
        }
        await refreshMesh(true);
        toast(bi("Grant revoked", "已撤销该授权"), "warn");
      });
    });

    host.querySelector("#form-create-project").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const { ok, data } = await api("/api/mesh/projects", {
        method: "POST",
        body: JSON.stringify({
          node: activeName,
          title: String(fd.get("title") || "").trim(),
          summary: String(fd.get("summary") || "").trim(),
          open_questions: [],
          self_challenges: [],
        }),
      });
      if (!ok) {
        toast(data.error || bi("Create project failed", "创建根项目失败"), "err");
        return;
      }
      await refreshMesh(true);
      toast(bi("Signed root project created", "已创建签名根项目"), "ok");
    });

    host.querySelectorAll("[data-fork-form]").forEach((form) => {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        const { ok, data } = await api("/api/mesh/projects/fork", {
          method: "POST",
          body: JSON.stringify({
            node: activeName,
            project_id: form.dataset.forkForm,
            branch_title: String(fd.get("branch_title") || "").trim(),
            summary: `Forked by ${activeName}`,
            changes: ["independent continuation"],
          }),
        });
        if (!ok) {
          toast(data.error || bi("Fork failed", "分叉失败"), "err");
          return;
        }
        await refreshMesh(true);
        toast(bi("Independent project fork created", "已创建独立分叉分支"), "ok");
      });
    });

    host.querySelector("#btn-bundle-export").addEventListener("click", async () => {
      const { ok, data } = await api(`/api/mesh/bundle/export?node=${encodeURIComponent(activeName)}`);
      if (!ok) {
        toast(data.error || bi("Export failed", "导出失败"), "err");
        return;
      }
      state.lastBundleExport = data;
      state.lastBundleImport = null;
      renderNodes();
      toast(bi("Portable reputation bundle exported", "已导出可携带信誉包"), "ok");
    });

    host.querySelector("#btn-bundle-import").addEventListener("click", async () => {
      if (!state.lastBundleExport) return;
      const target = host.querySelector("#bundle-import-target").value;
      const { ok, data } = await api("/api/mesh/bundle/import", {
        method: "POST",
        body: JSON.stringify({ target_node: target, bundle: state.lastBundleExport }),
      });
      if (!ok) {
        toast(data.error || bi("Import failed", "导入失败"), "err");
        return;
      }
      state.lastBundleImport = data;
      await refreshMesh(true);
      toast(bi(`Bundle verified & imported into ${target}`, `信誉包已验签并导入至 ${target}`), "ok");
    });
  }

  /* ==========================================================================
     VIEW DISPATCHER
     ========================================================================== */
  WBViews.renderToday = renderToday;
  WBViews.renderTopics = renderTopics;
  WBViews.renderNodes = renderNodes;
  WBViews.render = function render(viewName) {
    if (viewName === "today") return renderToday();
    if (viewName === "topics") return renderTopics();
    if (viewName === "nodes") return renderNodes();
    if (viewName === "sessions" && typeof WBViews.renderSessions === "function") return WBViews.renderSessions();
    if (viewName === "security" && typeof WBViews.renderSecurity === "function") return WBViews.renderSecurity();
    return renderToday();
  };
})();
