/* ============================================================================
   attn-trust Workbench — Views 1–4:
   1. Overview & Mesh
   2. Inbox & Screener (with Contradiction Diff & Unmerge)
   3. Propagation & Drafts (Live Dual-Cap Estimator, Leak Guard, Draft Queue)
   4. Sessions & Privacy (AI Attribution, AES-256-GCM Grants/Decrypt, Bundles)
   ============================================================================ */

(() => {
  "use strict";

  const WB = window.WB;
  const {
    state, $, bi, esc, shortID, fmtBytes, fmtTime, toast, api,
    getNodes, getActiveNode, nodeDisplayName, nodeNameByID,
    getNodeDrafts, getNodeTopics, getNodeClusters, getNodeEdges,
    getAllSessions, switchView, selectActiveNode, refreshMesh,
    renderSVGTrustGraph, openAddTopicModal,
  } = WB;

  window.WBViews = window.WBViews || {
    registry: {},
    register(name, fn) {
      this.registry[name] = fn;
    },
    render(name) {
      const fn = this.registry[name];
      if (typeof fn === "function") fn();
    },
  };

  // ==========================================================================
  // VIEW 1: OVERVIEW & MESH (总览与主观图谱)
  // ==========================================================================
  window.WBViews.register("overview", () => {
    const el = $("#view-overview");
    const active = getActiveNode();
    if (!el || !active) return;

    const nodes = getNodes();
    const edges = getNodeEdges(active);
    const topics = getNodeTopics(active);
    const clusters = getNodeClusters(active);
    const qs = active.quota_state || {};
    const qc = active.quota_config || (active.role && active.role.quota_config) || { max_messages: 12, max_bytes: 16384, reserved_for_corrections: 3, reserved_bytes_for_corrections: 4096 };
    const rep = active.reputation_view || {};

    // Aggregate average dimensions across non-revoked edges observed by active node (or show reputation_view)
    const activeEdges = edges.filter((e) => !e.revoked);
    const avgDim = (key, fallback = 0) => {
      if (!activeEdges.length) return fallback;
      const sum = activeEdges.reduce((a, e) => a + ((e.dimensions && e.dimensions[key]) || 0), 0);
      return sum / activeEdges.length;
    };

    const dims = [
      { label: bi("GPU Capacity", "GPU 算力"), val: rep.gpu_capacity_score || avgDim("compute_capacity"), color: "var(--cobalt)" },
      { label: bi("Helpfulness", "助人意愿"), val: rep.helpfulness_score || avgDim("helpfulness"), color: "var(--jade)" },
      { label: bi("Domain Judgment", "领域判断力"), val: avgDim("domain_judgment"), color: "var(--amber)" },
      { label: bi("Honesty", "诚实度"), val: avgDim("honesty"), color: "var(--jade)" },
      { label: bi("Interest Alignment", "利益一致性"), val: avgDim("interest_alignment"), color: "var(--amber)" },
      { label: bi("Competence", "专业能力"), val: avgDim("competence"), color: "var(--cobalt)" },
    ];

    const roleTitle = state.lang === "zh"
      ? ((active.role && active.role.role_zh) || (active.identity && active.identity.taste && active.identity.taste.purpose) || "")
      : ((active.role && active.role.role_en) || (active.identity && active.identity.taste && active.identity.taste.purpose) || "");

    const msgPct = Math.min(100, ((qs.messages_sent || 0) / Math.max(1, qc.max_messages || 12)) * 100);
    const bytePct = Math.min(100, ((qs.bytes_sent || 0) / Math.max(1, qc.max_bytes || 16384)) * 100);
    const msgResPct = Math.min(50, ((qc.reserved_for_corrections || 0) / Math.max(1, qc.max_messages || 12)) * 100);
    const byteResPct = Math.min(50, ((qc.reserved_bytes_for_corrections || 0) / Math.max(1, qc.max_bytes || 16384)) * 100);

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h2 class="view-title">
            ${bi("Overview & Subjective Mesh", "总览与主观信任图谱")}
            <span class="pill pill-amber">${esc(nodeDisplayName(active))}</span>
          </h2>
          <p class="view-desc">${bi(
            "Every edge, quota, and cluster shown here belongs exclusively to the active sovereign node's local database — proving there is no global trust score.",
            "此处展示的每一条信任边、配额与预筛簇均来自当前主权节点的本地隔离存储——证明网络中不存在全局统一信任分。"
          )}</p>
        </div>
        <div class="view-actions">
          <button class="btn btn-sm" id="ov-btn-refresh" type="button">↻ ${bi("Refresh", "刷新")}</button>
          <button class="btn btn-sm btn-primary" id="ov-btn-compose" type="button">↗ ${bi("Compose Message", "撰写传播消息")}</button>
          <button class="btn btn-sm btn-danger" id="ov-btn-shutdown" type="button" ${!active.online ? "disabled" : ""}>⏻ ${bi("Shutdown Node", "模拟离线")}</button>
        </div>
      </div>

      <div class="kpi-strip">
        <div class="kpi-card">
          <div class="kpi-label">${bi("Sovereign Status", "主权节点状态")}</div>
          <div class="kpi-value" style="color:${active.online ? "var(--jade)" : "var(--coral)"}">${active.online ? bi("ONLINE", "在线") : bi("OFFLINE", "离线")}</div>
          <div class="kpi-meta mono">${esc(active.addr || "offline")} · ${(active.peers || []).length} ${bi("peers", "个对端")}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">${bi("Local Trust Edges", "本地主观信任边")}</div>
          <div class="kpi-value tabular">${activeEdges.length} <span style="font-size:13px;color:var(--muted)">/ ${Math.max(0, nodes.length - 1)}</span></div>
          <div class="kpi-meta">${edges.filter((e) => e.revoked).length} ${bi("revoked", "条已吊销")} · ${bi("strangers = 0.0", "陌生人默认 0.0")}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">${bi("Pre-Screen Clusters", "本地预筛簇")}</div>
          <div class="kpi-value tabular">${clusters.length}</div>
          <div class="kpi-meta">${clusters.reduce((a, c) => a + ((c.contradiction_ids || []).length), 0)} ${bi("contradictions preserved", "条对立反驳已保留")}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">${bi("Style Bias Guard", "反文风偏见保护")}</div>
          <div class="kpi-value" style="font-size:16px;margin-top:8px">${active.identity && active.identity.taste && active.identity.taste.style_bias_guard ? `<span class="pill pill-jade">ENABLED · §11</span>` : `<span class="pill">OFF</span>`}</div>
          <div class="kpi-meta">${topics.length} ${bi("topics", "个主题")} (${topics.filter((x) => x.visibility === "private_local").length} private_local)</div>
        </div>
      </div>

      <div class="grid-main-side">
        <div class="stack">
          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">${bi("Subjective Trust Topology", "主观信任拓扑图")}</h3>
                <p class="card-sub">${bi("Click any node to switch sovereign perspective. Dashed 0.0 edges = zero initial trust.", "点击任意节点切换主权视角。虚线 0.00 代表零初始信任。")}</p>
              </div>
              <span class="pill pill-cobalt mono">${bi("Perspective", "视角")}: ${esc(nodeDisplayName(active))}</span>
            </div>
            <div class="graph-stage">
              <svg id="ov-mesh-svg" viewBox="0 0 680 320" role="img" aria-label="Subjective Trust Graph"></svg>
            </div>
            <div class="graph-legend">
              <span><i class="legend-dot" style="background:var(--jade)"></i>${bi("High Trust ≥ 0.70", "高信任 ≥ 0.70")}</span>
              <span><i class="legend-dot" style="background:var(--amber)"></i>${bi("Growing 0.01–0.69", "建立中 0.01–0.69")}</span>
              <span><i class="legend-dot" style="background:var(--muted-dim)"></i>${bi("0.00 Unknown", "0.00 未知陌生人")}</span>
              <span><i class="legend-dot" style="background:var(--coral)"></i>${bi("Revoked / Betrayal", "已吊销 / 熔断")}</span>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">${bi("Local Subjective Trust Edges", "本地主观信任边明细")}</h3>
                <p class="card-sub">${bi("Topic-scoped, asymmetric, evidence-backed. Conflict-of-interest notes stay attached.", "按主题隔离、非对称、附带证据与利益冲突备注。")}</p>
              </div>
            </div>
            ${edges.length ? `
              <div class="table-wrap">
                <table class="data-table">
                  <thead>
                    <tr>
                      <th>${bi("Peer", "对端")}</th>
                      <th>${bi("Topic Scope", "主题范围")}</th>
                      <th>${bi("Trust", "信任值")}</th>
                      <th>${bi("Comp / Hon / Align", "能力 / 诚实 / 一致")}</th>
                      <th>${bi("Judge / Help / GPU", "判断 / 助人 / 算力")}</th>
                      <th>${bi("Status", "状态")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${edges.map((e) => {
                      const d = e.dimensions || {};
                      const st = e.revoked
                        ? `<span class="pill pill-coral">${bi("Revoked", "已吊销")}</span>`
                        : `<span class="pill pill-jade">${bi("Active", "生效")}</span>`;
                      return `<tr>
                        <td><strong>${esc(nodeNameByID(e.to_node_id))}</strong>${e.conflict_of_interest_note ? `<div style="font-size:11px;color:var(--coral)">⚠ ${esc(e.conflict_of_interest_note)}</div>` : ""}</td>
                        <td class="mono">${esc(e.topic_scope)}</td>
                        <td class="mono" style="font-weight:650;color:${e.revoked ? "var(--coral)" : e.trust_level >= 0.7 ? "var(--jade)" : "var(--amber)"}">${Number(e.trust_level || 0).toFixed(2)}</td>
                        <td class="mono">${(d.competence || 0).toFixed(2)} / ${(d.honesty || 0).toFixed(2)} / ${(d.interest_alignment || 0).toFixed(2)}</td>
                        <td class="mono">${(d.domain_judgment || 0).toFixed(2)} / ${(d.helpfulness || 0).toFixed(2)} / ${(d.compute_capacity || 0).toFixed(2)}</td>
                        <td>${st}</td>
                      </tr>`;
                    }).join("")}
                  </tbody>
                </table>
              </div>
            ` : `<div class="empty-state"><strong>${bi("Zero outbound trust edges", "尚无出向信任边")}</strong>${bi("This node starts at 0.0 trust for all peers until it verifies concrete work.", "该节点对所有对端默认保持 0.0 零初始信任，直到亲自验证可复现贡献。")}</div>`}
          </div>
        </div>

        <div class="stack">
          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">${bi("Node Identity & Dual-Cap Quota", "节点身份与每日双上限配额")}</h3>
                <p class="card-sub">${esc(roleTitle)}</p>
              </div>
            </div>
            <div style="font-size:12px;color:var(--ink-secondary);margin-bottom:12px">
              <div><span style="color:var(--muted)">NodeID:</span> <span class="mono">${esc(shortID(active.node_id, 18, 8))}</span></div>
              <div><span style="color:var(--muted)">Active Key:</span> <span class="mono">${esc((active.identity && active.identity.active_key_id) || "—")}</span> · <span class="pill pill-cobalt">Ed25519 + ML-KEM-768</span></div>
            </div>

            <div class="quota-bar-block">
              <div class="quota-bar-head">
                <span>${bi("Daily Messages Cap", "每日条数上限")}</span>
                <span class="mono">${qs.messages_sent || 0} / ${qc.max_messages || 12} (${bi("res", "预留")}: ${qc.reserved_for_corrections || 0})</span>
              </div>
              <div class="progress-track">
                <div class="progress-fill ${msgPct >= 75 ? "danger" : ""}" style="width:${msgPct}%"></div>
                <div class="reserve-zone" style="width:${msgResPct}%"></div>
              </div>
            </div>

            <div class="quota-bar-block">
              <div class="quota-bar-head">
                <span>${bi("Daily Bytes Cap", "每日总字节上限")}</span>
                <span class="mono">${fmtBytes(qs.bytes_sent || 0)} / ${fmtBytes(qc.max_bytes || 16384)}</span>
              </div>
              <div class="progress-track">
                <div class="progress-fill ${bytePct >= 75 ? "danger" : ""}" style="width:${bytePct}%"></div>
                <div class="reserve-zone" style="width:${byteResPct}%"></div>
              </div>
            </div>
            <div style="font-size:11.5px;color:var(--muted)">${bi("Hatched cobalt zone = protected correction/challenge reserve inside total daily cap (§13).", "右侧蓝色斜纹区 = 总上限内的纠错/质询保护预留额度（§13）。")}</div>
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">${bi("Multi-Dimensional Reputation", "多维信誉拆分 (§12)")}</h3>
                <p class="card-sub">${bi("GPU capacity, helpfulness, honesty, and domain judgment are never collapsed into one number.", "GPU 算力、助人意愿、诚实度与领域判断力绝不混为一谈。")}</p>
              </div>
            </div>
            <div class="dim-grid">
              ${dims.map((d) => `
                <div class="dim-row">
                  <div class="dim-head">
                    <span>${d.label}</span>
                    <span class="mono">${Number(d.val || 0).toFixed(2)}</span>
                  </div>
                  <div class="dim-track">
                    <div class="dim-fill" style="width:${Math.min(100, Math.round((d.val || 0) * 100))}%;background:${d.color}"></div>
                  </div>
                </div>
              `).join("")}
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">${bi("Local Topics & Privacy Guard", "节点主题与本地私密保护")} (${topics.length})</h3>
                <p class="card-sub">${bi("private_local topics never leave this node and arm leak warnings.", "private_local 主题仅保存在本地并触发外发防泄漏告警。")}</p>
              </div>
              <button class="btn btn-xs btn-cobalt" id="ov-btn-add-topic" type="button">＋ ${bi("Add Topic", "添加主题")}</button>
            </div>
            ${topics.length ? topics.map((tp) => `
              <div style="padding:8px 0;border-bottom:1px solid var(--hairline)">
                <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
                  <strong>${esc(tp.title)}</strong>
                  <span class="pill ${tp.visibility === "private_local" ? "pill-coral" : "pill-jade"}">${esc(tp.visibility)}</span>
                </div>
                <div style="font-size:12px;color:var(--muted);margin-top:2px">${esc(tp.description)}</div>
              </div>
            `).join("") : `<div class="empty-state">${bi("No topics configured on this node.", "该节点暂无主题。")}</div>`}
          </div>
        </div>
      </div>
    `;

    renderSVGTrustGraph($("#ov-mesh-svg", el));
    $("#ov-btn-refresh", el).addEventListener("click", () => refreshMesh());
    $("#ov-btn-compose", el).addEventListener("click", () => switchView("propagation"));
    $("#ov-btn-add-topic", el).addEventListener("click", openAddTopicModal);
    $("#ov-btn-shutdown", el).addEventListener("click", async () => {
      const { ok, data } = await api("/api/mesh/shutdown-node", {
        method: "POST",
        body: JSON.stringify({ node: nodeDisplayName(active) }),
      });
      if (!ok) {
        toast(data.error || "Shutdown failed", "err");
        return;
      }
      state.lastShutdown = data;
      await refreshMesh(true);
      toast(bi(`Node "${nodeDisplayName(active)}" is now offline; peers verified OriginProof offline.`, `节点「${nodeDisplayName(active)}」已离线，存活节点已完成离线 OriginProof 校验。`), "warn");
    });
  });

  // ==========================================================================
  // VIEW 2: INBOX & SCREENER (收件箱与向量预筛)
  // ==========================================================================
  window.WBViews.register("inbox", () => {
    const el = $("#view-inbox");
    const active = getActiveNode();
    if (!el || !active) return;

    const clusters = getNodeClusters(active);
    const classifyCluster = (c) => {
      if ((c.contradiction_ids || []).length > 0) return "preserve_contradiction";
      if ((c.sybil_duplicate_ids || []).length > 0) return "dedup_sybil_cluster";
      if ((c.delta_message_ids || []).length > 0 || (c.delta_facts || []).length > 0) return "append_delta";
      if ((c.independent_source_count || 0) > 1) return "cluster_independent";
      return "accept_novel";
    };

    const counts = { all: clusters.length, preserve_contradiction: 0, dedup_sybil_cluster: 0, cluster_independent: 0, append_delta: 0, accept_novel: 0 };
    clusters.forEach((c) => { counts[classifyCluster(c)] = (counts[classifyCluster(c)] || 0) + 1; });

    const filtered = state.inboxFilter === "all"
      ? clusters
      : clusters.filter((c) => classifyCluster(c) === state.inboxFilter);

    const badgeFor = (cat) => {
      if (cat === "preserve_contradiction") return `<span class="pill pill-coral">preserve_contradiction</span>`;
      if (cat === "dedup_sybil_cluster") return `<span class="pill pill-amber">dedup_sybil_cluster</span>`;
      if (cat === "append_delta") return `<span class="pill pill-cobalt">append_delta</span>`;
      if (cat === "cluster_independent") return `<span class="pill pill-jade">cluster_independent</span>`;
      return `<span class="pill">accept_novel</span>`;
    };

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h2 class="view-title">${bi("Inbox & Local Vector Pre-Screener", "收件箱与本地向量预筛 (§13)")}</h2>
          <p class="view-desc">${bi(
            `Showing ${nodeDisplayName(active)}'s local TF-IDF + negation-polarity clusters. High-similarity opposite-polarity rebuttals are NEVER silently merged, and any member can be unmerged with one click.`,
            `当前展示「${nodeDisplayName(active)}」的本地 TF-IDF + 否定极性预筛结果。高相似度的对立反驳绝不会被静默合并，任意簇成员均可一键拆分（Unmerge）。`
          )}</p>
        </div>
        <div class="view-actions">
          ${nodeDisplayName(active) !== "meridian" ? `<button class="btn btn-sm" id="inb-switch-meridian" type="button">${bi("Switch to meridian (seeded)", "切换到 meridian 查看预置簇")}</button>` : ""}
          <button class="btn btn-sm btn-primary" id="inb-send-demo" type="button">⚡ ${bi("Send Live Contradiction Pair", "发送实时对立反驳测试对")}</button>
        </div>
      </div>

      <div class="filter-tabs">
        ${[
          ["all", bi("All Clusters", "全部簇")],
          ["preserve_contradiction", bi("Contradictions", "对立反驳保留")],
          ["dedup_sybil_cluster", bi("Sybil Dedup", "女巫重复折叠")],
          ["cluster_independent", bi("Independent Cluster", "独立多源归并")],
          ["append_delta", bi("Delta Facts", "增量事实追加")],
          ["accept_novel", bi("Novel", "新消息")],
        ].map(([k, lbl]) => `
          <button class="filter-tab ${state.inboxFilter === k ? "active" : ""}" data-filter="${k}" type="button">
            ${lbl} <span class="mono">(${counts[k] || 0})</span>
          </button>
        `).join("")}
      </div>

      <div id="inb-list">
        ${filtered.length ? filtered.map((c) => {
          const cat = classifyCluster(c);
          const members = c.member_message_ids || [];
          const sybils = c.sybil_duplicate_ids || [];
          const contras = c.contradiction_ids || [];
          const deltas = c.delta_facts || [];
          return `
            <div class="cluster-card">
              <div class="card-header" style="margin-bottom:8px">
                <div>
                  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                    <span class="mono" style="font-weight:650">${esc(c.cluster_id)}</span>
                    ${badgeFor(cat)}
                    <span class="pill pill-cobalt mono">${bi("Independent Sources", "独立来源")}: ${c.independent_source_count || 1}</span>
                    ${sybils.length ? `<span class="pill pill-amber mono">${bi("Sybil Dups", "女巫折叠")}: ${sybils.length}</span>` : ""}
                  </div>
                  <div style="font-size:11.5px;color:var(--muted);margin-top:3px">
                    ${bi("Representative", "代表消息")}: <span class="mono">${esc(c.representative_msg_id)}</span> · ${fmtTime(c.updated_at)}
                  </div>
                </div>
              </div>

              ${contras.length ? `
                <div class="contradiction-diff">
                  <div class="diff-pane original">
                    <div class="callout-title" style="color:var(--cobalt)">${bi("Representative Statement", "代表表述")}</div>
                    <div>${esc(c.representative_text || "(no text)")}</div>
                  </div>
                  <div class="diff-pane counter">
                    <div class="callout-title" style="color:var(--coral)">${bi("Contradicting Counterpart", "关联相反结论")}</div>
                    <div style="font-size:12px;color:var(--ink-secondary)">${bi("Explicit polarity separation blocked deduplication for:", "否定极性分离已阻止以下高相似度反驳被折叠：")}</div>
                    <div class="cluster-members" style="margin-top:6px">
                      ${contras.map((cid) => `<span class="pill pill-coral mono">${esc(cid)}</span>`).join("")}
                    </div>
                  </div>
                </div>
              ` : `
                <div class="callout" style="margin-top:6px">${esc(c.representative_text || "(no representative text)")}</div>
              `}

              ${deltas.length ? `
                <div class="callout callout-cobalt" style="margin-top:8px">
                  <div class="callout-title">${bi("Appended Delta Facts", "提取的增量事实")}</div>
                  <ul style="margin:4px 0 0 16px;padding:0">${deltas.map((df) => `<li>${esc(df)}</li>`).join("")}</ul>
                </div>
              ` : ""}

              <div class="section-subhead">${bi("Cluster Members (click Unmerge to split out)", "簇内成员消息（点击 Unmerge 可人工纠偏拆分）")}</div>
              <div class="cluster-members">
                ${(() => {
                  const sybilSet = new Set(sybils);
                  const nonSybilMembers = members.filter((mid) => !sybilSet.has(mid));
                  const totalMembers = nonSybilMembers.length + sybils.length;
                  const normalChips = nonSybilMembers.map((mid) => `
                    <span class="member-chip">
                      <span class="mono">${esc(mid)}</span>
                      ${mid === c.representative_msg_id ? `<span class="pill">rep</span>` : ""}
                      ${totalMembers > 1 ? `<button class="btn btn-xs btn-danger btn-unmerge" data-cluster="${esc(c.cluster_id)}" data-msg="${esc(mid)}" type="button">${bi("Unmerge", "拆分")}</button>` : ""}
                    </span>
                  `).join("");
                  const sybilChips = sybils.map((sid) => `
                    <span class="member-chip" style="border-color:var(--amber-border)">
                      <span class="mono">${esc(sid)}</span>
                      ${sid === c.representative_msg_id ? `<span class="pill">rep</span>` : ""}
                      <span class="pill pill-amber">sybil-dup</span>
                      <button class="btn btn-xs btn-danger btn-unmerge" data-cluster="${esc(c.cluster_id)}" data-msg="${esc(sid)}" type="button">${bi("Unmerge", "拆分")}</button>
                    </span>
                  `).join("");
                  return normalChips + sybilChips;
                })()}
              </div>
            </div>
          `;
        }).join("") : `
          <div class="empty-state">
            <strong>${bi("No clusters in this filter for", "当前筛选条件下暂无预筛簇：")} ${esc(nodeDisplayName(active))}</strong>
            ${bi("Switch to meridian to inspect seeded contradiction + Sybil clusters, or send a live pair above.", "可点击右上角切换到 meridian 查看预置的对立反驳与女巫折叠簇，或点击「发送实时对立反驳测试对」。")}
          </div>
        `}
      </div>
    `;

    el.querySelectorAll(".filter-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.inboxFilter = btn.dataset.filter;
        window.WBViews.render("inbox");
      });
    });

    const btnSwitchMeridian = $("#inb-switch-meridian", el);
    if (btnSwitchMeridian) {
      btnSwitchMeridian.addEventListener("click", () => {
        const m = getNodes().find((n) => nodeDisplayName(n) === "meridian");
        if (m) selectActiveNode(m.node_id);
        else toast("meridian node not found", "warn");
      });
    }

    $("#inb-send-demo", el).addEventListener("click", async () => {
      const target = nodeDisplayName(active);
      const sender = getNodes().find((n) => n.online && nodeDisplayName(n) !== target);
      if (!sender) { toast("Need another online node", "warn"); return; }
      const sName = nodeDisplayName(sender);
      await api("/api/mesh/send", {
        method: "POST",
        body: JSON.stringify({
          from: sName, to: [target], kind: "original",
          body: "Fast-path consensus verification succeeds reliably under clock skew across all test nodes.",
        }),
      });
      await api("/api/mesh/send", {
        method: "POST",
        body: JSON.stringify({
          from: sName, to: [target], kind: "correction", citation_intent: "dispute", is_correction: true,
          body: "Fast-path consensus verification does NOT succeed reliably under clock skew across all test nodes.",
        }),
      });
      await refreshMesh(true);
      toast(bi(`Sent opposite-polarity pair from ${sName} → ${target}`, `已从 ${sName} 向 ${target} 发送高相似度对立反驳对`), "ok");
    });

    el.querySelectorAll(".btn-unmerge").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const { ok, data } = await api("/api/mesh/screen/unmerge", {
          method: "POST",
          body: JSON.stringify({
            node: nodeDisplayName(active),
            cluster_id: btn.dataset.cluster,
            message_id: btn.dataset.msg,
          }),
        });
        if (!ok) {
          toast(data.error || "Unmerge failed", "err");
          return;
        }
        await refreshMesh(true);
        toast(bi(`Unmerged ${btn.dataset.msg} into its own independent cluster`, `已将 ${btn.dataset.msg} 拆分为独立簇`), "ok");
      });
    });
  });

  // ==========================================================================
  // VIEW 3: PROPAGATION & DRAFTS (传播调度与草稿箱)
  // ==========================================================================
  window.WBViews.register("propagation", () => {
    const el = $("#view-propagation");
    const active = getActiveNode();
    if (!el || !active) return;

    const nodes = getNodes();
    const peers = nodes.filter((n) => n.node_id !== active.node_id);
    const drafts = getNodeDrafts(active);
    const topics = getNodeTopics(active);

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h2 class="view-title">${bi("Propagation Composer & Drafts Queue", "传播调度器与草稿箱 (§13)")}</h2>
          <p class="view-desc">${bi(
            `Sending as sovereign node "${nodeDisplayName(active)}". Live dual-cap quota estimation, 4 typed citation intents, private_local topic leak warnings, and full draft lifecycle.`,
            `当前以「${nodeDisplayName(active)}」身份调度传播。实时预览每日条数+字节双上限、4 种引用意图、本地私密主题防泄漏告警与完整草稿队列。`
          )}</p>
        </div>
      </div>

      <div class="grid-main-side">
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">${bi("Signed P2P Message Composer", "签名 P2P 消息撰写")}</h3>
              <p class="card-sub">${bi("Corrections & challenges may draw from the protected correction reserve inside the daily cap.", "纠错（correction）与质询（challenge）可使用总上限内的保护预留额度。")}</p>
            </div>
            <div class="view-actions">
              <button class="btn btn-xs btn-ghost" id="pr-fill-leak" type="button">⚠ ${bi("Test Private Leak", "测试私密泄漏")}</button>
              <button class="btn btn-xs btn-ghost" id="pr-fill-corr" type="button">✦ ${bi("Correction Preset", "纠错模板")}</button>
            </div>
          </div>

          <div class="form-grid-3">
            <div class="field">
              <label>${bi("Message Kind", "消息类型")}</label>
              <select id="pr-kind">
                <option value="original">original (${bi("Original", "原创")})</option>
                <option value="citation">citation (${bi("Citation", "引用")})</option>
                <option value="forward">forward (${bi("Forward", "转发")})</option>
                <option value="recommendation">recommendation (${bi("Recommend", "推荐")})</option>
                <option value="correction">correction (${bi("Correction · Reserve", "纠错 · 可用预留")})</option>
                <option value="challenge">challenge (${bi("Challenge · Reserve", "质询 · 可用预留")})</option>
              </select>
            </div>
            <div class="field">
              <label>${bi("Typed Citation Intent", "引用意图 (§13)")}</label>
              <select id="pr-intent">
                <option value="">(${bi("none", "无")})</option>
                <option value="endorse">endorse (${bi("Endorse", "赞同")})</option>
                <option value="dispute">dispute (${bi("Dispute", "反对/反驳")})</option>
                <option value="verify">verify (${bi("Verify", "求证")})</option>
                <option value="warn">warn (${bi("Warn Risk", "风险提醒")})</option>
              </select>
            </div>
            <div class="field">
              <label>${bi("Topic (optional)", "关联主题")}</label>
              <select id="pr-topic">
                <option value="">(${bi("none", "无")})</option>
                ${topics.map((tp) => `<option value="${esc(tp.topic_id)}">${esc(tp.title)} (${esc(tp.visibility)})</option>`).join("")}
              </select>
            </div>
          </div>

          <div class="field">
            <label>${bi("Recipients (Sovereign Peers)", "接收节点（多选）")}</label>
            <div class="checkbox-pills" id="pr-recipients">
              ${peers.map((p, idx) => `
                <label class="check-pill">
                  <input type="checkbox" value="${esc(nodeDisplayName(p))}" ${idx === 0 && p.online ? "checked" : ""}>
                  <span>${esc(nodeDisplayName(p))}${p.online ? "" : " (off)"}</span>
                </label>
              `).join("")}
            </div>
          </div>

          <div class="field">
            <label>${bi("Message Body", "消息正文")}</label>
            <textarea id="pr-body" rows="4" placeholder="${bi("Write verifiable evidence, correction, or citation…", "输入可核验的证据、反例、引用或讨论内容…")}"></textarea>
          </div>

          <div id="pr-leak-banner" class="callout callout-coral hidden" style="margin-bottom:10px"></div>
          <div id="pr-estimate-box" class="callout" style="margin-bottom:10px">
            <span style="color:var(--muted)">${bi("Type a message to preview live dual-cap quota cost…", "输入内容后自动计算实时每日双上限配额消耗…")}</span>
          </div>

          <div class="form-actions">
            <button class="btn btn-primary" id="pr-btn-send" type="button" ${!active.online ? "disabled" : ""}>↗ ${bi("Sign & Send P2P", "签名并发送")}</button>
            <button class="btn btn-cobalt" id="pr-btn-draft" type="button">▤ ${bi("Save to Drafts", "存为草稿")}</button>
          </div>

          <div id="pr-outcomes" style="margin-top:12px"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">${bi("Drafts Queue", "草稿队列")} (${drafts.length})</h3>
              <p class="card-sub">${bi("Messages saved for deliberation or deferred when daily quota is exhausted.", "主动暂存或配额不足时自动转存的草稿，可随时补发或取消。")}</p>
            </div>
          </div>
          ${drafts.length ? drafts.map((d) => {
            const m = d.message || {};
            const activeDraft = d.status !== "sent" && d.status !== "abandoned";
            return `
              <div class="cluster-card" style="margin-bottom:10px">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px">
                  <span class="mono" style="font-size:11.5px">${esc(d.draft_id)}</span>
                  <span class="pill ${d.status === "sent" ? "pill-jade" : d.status === "abandoned" ? "pill-coral" : "pill-amber"}">${esc(d.status)}</span>
                </div>
                <div style="font-size:12.5px;margin-bottom:4px">${esc(m.payload_body || m.payload_summary || "")}</div>
                <div style="font-size:11.5px;color:var(--muted);margin-bottom:8px">
                  ${bi("Kind", "类型")}: <span class="mono">${esc(m.kind)}</span> · ${fmtBytes(m.payload_bytes || 0)} · ${esc(d.reason_deferred || "")}
                </div>
                ${activeDraft ? `
                  <div style="display:flex;gap:6px">
                    <button class="btn btn-xs btn-jade btn-send-draft" data-id="${esc(d.draft_id)}" type="button">${bi("Send Now", "立即发送")}</button>
                    <button class="btn btn-xs btn-danger btn-cancel-draft" data-id="${esc(d.draft_id)}" type="button">${bi("Cancel Draft", "取消草稿")}</button>
                  </div>
                ` : ""}
              </div>
            `;
          }).join("") : `<div class="empty-state"><strong>${bi("Drafts queue is empty", "草稿箱为空")}</strong>${bi("Click 'Save to Drafts' to defer a message before spending daily quota.", "点击「存为草稿」可在消耗每日传播配额前先保存审慎思考。")}</div>`}
        </div>
      </div>
    `;

    const getRecipients = () => Array.from(el.querySelectorAll("#pr-recipients input:checked")).map((i) => i.value);

    async function runEstimate() {
      const body = $("#pr-body", el).value.trim();
      const to = getRecipients();
      const box = $("#pr-estimate-box", el);
      const leakBox = $("#pr-leak-banner", el);
      if (!body || !to.length) {
        leakBox.classList.add("hidden");
        box.innerHTML = `<span style="color:var(--muted)">${bi("Select ≥1 recipient and enter message text to estimate dual-cap quota.", "请至少选择一个接收节点并输入消息正文以预览配额。")}</span>`;
        return;
      }
      const kind = $("#pr-kind", el).value;
      const { ok, data } = await api("/api/mesh/estimate", {
        method: "POST",
        body: JSON.stringify({
          from: nodeDisplayName(active),
          to,
          kind,
          citation_intent: $("#pr-intent", el).value,
          topic_id: $("#pr-topic", el).value,
          body,
          is_correction: kind === "correction" || kind === "challenge",
        }),
      });
      if (!ok || !data.estimate) return;
      const est = data.estimate;
      const leak = data.private_topic_leak || {};
      if (leak.leaked) {
        leakBox.classList.remove("hidden");
        leakBox.innerHTML = `<div class="callout-title" style="color:var(--coral)">⚠ ${bi("Private Local Topic Leak Warning (§11)", "本地私密主题间接泄漏预警 (§11)")}</div>
          <div>${bi("Text overlaps with local private topic", "正文中包含与本地私密主题高度相似的内容")}: <strong>${esc(leak.matched_topic)}</strong> (similarity <span class="mono">${Number(leak.similarity || 0).toFixed(2)}</span>).</div>`;
      } else {
        leakBox.classList.add("hidden");
      }
      box.className = "callout " + (est.allowed ? "callout-jade" : "callout-coral");
      box.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <strong>${est.allowed ? bi("✓ Within Daily Dual-Cap Quota", "✓ 符合每日双上限配额") : bi("✕ Quota Exceeded (Will Defer to Draft)", "✕ 超出每日配额（发送将自动转存草稿）")}</strong>
          <span class="mono">${bi("Cost", "预计消耗")}: ${est.estimated_messages} msg · ${fmtBytes(est.estimated_bytes)}</span>
        </div>
        <div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:4px">
          ${bi("Remaining", "剩余")}: ${est.remaining_messages} msgs / ${fmtBytes(est.remaining_bytes)} · ${bi("Correction Reserve", "纠错预留剩余")}: ${est.remaining_correction_messages} msgs
          ${est.reason ? ` · ${esc(est.reason)}` : ""}
        </div>
      `;
    }

    const scheduleEst = () => {
      clearTimeout(state.estimateTimer);
      state.estimateTimer = setTimeout(runEstimate, 180);
    };

    $("#pr-body", el).addEventListener("input", scheduleEst);
    $("#pr-kind", el).addEventListener("change", scheduleEst);
    $("#pr-intent", el).addEventListener("change", scheduleEst);
    $("#pr-recipients", el).addEventListener("change", scheduleEst);

    $("#pr-fill-leak", el).addEventListener("click", () => {
      const atlas = getNodes().find((n) => nodeDisplayName(n) === "atlas");
      if (atlas && active.node_id !== atlas.node_id) {
        selectActiveNode(atlas.node_id);
        toast(bi("Switched to atlas (holds private_local HSM topic)", "已切换至 atlas（持有 private_local HSM 主题）"), "warn");
      }
      setTimeout(() => {
        const b = $("#pr-body");
        if (b) {
          b.value = "Sharing our internal HSM timing side-channel key extraction defense notes for the vault hardware cluster.";
          b.dispatchEvent(new Event("input"));
        }
      }, 40);
    });

    $("#pr-fill-corr", el).addEventListener("click", () => {
      $("#pr-kind", el).value = "correction";
      $("#pr-intent", el).value = "dispute";
      $("#pr-body", el).value = "Correction: the benchmark does NOT hold under adversarial paraphrase injection; reproducible counterexample attached.";
      runEstimate();
    });

    $("#pr-btn-send", el).addEventListener("click", async () => {
      const to = getRecipients();
      const body = $("#pr-body", el).value.trim();
      const kind = $("#pr-kind", el).value;
      if (!to.length || !body) { toast(bi("Select recipients and enter message text", "请选择接收节点并输入消息内容"), "warn"); return; }
      const { ok, data } = await api("/api/mesh/send", {
        method: "POST",
        body: JSON.stringify({
          from: nodeDisplayName(active),
          to,
          kind,
          citation_intent: $("#pr-intent", el).value,
          topic_id: $("#pr-topic", el).value,
          body,
          is_correction: kind === "correction" || kind === "challenge",
        }),
      });
      await refreshMesh(true);
      if (!ok) {
        toast(data.error || "Send blocked by quota (saved as draft)", "warn");
        return;
      }
      const outs = data.outcomes || [];
      toast(bi(`Delivered to ${outs.filter((o) => o.delivered).length}/${outs.length} peers`, `已成功投递至 ${outs.filter((o) => o.delivered).length}/${outs.length} 个对端`), "ok");
      const outEl = $("#pr-outcomes");
      if (outEl) {
        outEl.innerHTML = outs.map((o) => `
          <div class="callout ${o.delivered ? "callout-jade" : "callout-coral"}" style="margin-bottom:6px">
            <strong>${esc(nodeNameByID(o.peer_id))}</strong> ·
            ${o.screen_result ? `<span class="pill pill-cobalt mono">${esc(o.screen_result.decision)}</span>` : ""}
            ${o.privacy_leak_warning ? `<span class="pill pill-coral">⚠ ${esc(o.privacy_leak_warning)}</span>` : ""}
            <div style="font-size:12px;color:var(--muted);margin-top:3px">${esc((o.screen_result && o.screen_result.rationale) || o.error || "Delivered")}</div>
          </div>
        `).join("");
      }
    });

    $("#pr-btn-draft", el).addEventListener("click", async () => {
      const to = getRecipients();
      const body = $("#pr-body", el).value.trim();
      if (!body) { toast(bi("Enter message body first", "请先输入消息正文"), "warn"); return; }
      const { ok, data } = await api("/api/mesh/drafts", {
        method: "POST",
        body: JSON.stringify({
          from: nodeDisplayName(active),
          to,
          kind: $("#pr-kind", el).value,
          intent: $("#pr-intent", el).value,
          topic: $("#pr-topic", el).value,
          body,
          reason: "saved via workbench for quota deliberation",
        }),
      });
      if (!ok) { toast(data.error || "Failed to save draft", "err"); return; }
      await refreshMesh(true);
      toast(bi("Draft saved to node ledger", "已保存至节点本地草稿箱"), "ok");
    });

    el.querySelectorAll(".btn-send-draft").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const { ok, data } = await api("/api/mesh/drafts/send", {
          method: "POST",
          body: JSON.stringify({ node: nodeDisplayName(active), draft_id: btn.dataset.id }),
        });
        await refreshMesh(true);
        if (!ok) { toast(data.error || "Failed to send draft", "err"); return; }
        toast(bi("Draft sent via live HTTP P2P", "草稿已签名发送"), "ok");
      });
    });

    el.querySelectorAll(".btn-cancel-draft").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const { ok, data } = await api("/api/mesh/drafts/cancel", {
          method: "POST",
          body: JSON.stringify({ node: nodeDisplayName(active), draft_id: btn.dataset.id }),
        });
        await refreshMesh(true);
        if (!ok) { toast(data.error || "Failed to cancel draft", "err"); return; }
        toast(bi("Draft cancelled", "草稿已取消"), "ok");
      });
    });
  });

  // ==========================================================================
  // VIEW 4: SESSIONS & PRIVACY (会话归属、隐私披露与便携包)
  // ==========================================================================
  window.WBViews.register("sessions", () => {
    const el = $("#view-sessions");
    const active = getActiveNode();
    if (!el || !active) return;

    const nodes = getNodes();
    const sessions = getAllSessions();
    const privSessions = sessions.filter((s) => s.privacy_envelope && s.privacy_envelope.encrypted_payload);
    const topics = getNodeTopics(active);

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h2 class="view-title">${bi("Sessions, Selective Disclosure & Portable Bundles", "会话归属、AES-256-GCM 隐私披露与便携信誉包")}</h2>
          <p class="view-desc">${bi(
            "Publish signed Sessions with explicit Human / Model / Harness attribution boundaries, attach real AES-256-GCM PrivacyEnvelopes with revocable DisclosureGrants, and export/import SHA-384 Portable Reputation Bundles.",
            "发布带人类/模型/Harness 边界声明的签名会话，附加真实 AES-256-GCM 隐私信封与可吊销的选择性披露授权，并导出/导入 SHA-384 便携信誉包。"
          )}</p>
        </div>
      </div>

      <div class="grid-2" style="margin-bottom:16px">
        <!-- Publish Signed Session -->
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">${bi("Publish Signed Session", "发布签名会话 (§1 / §8)")}</h3>
              <p class="card-sub">${bi("Signed by", "签名节点")}: <strong>${esc(nodeDisplayName(active))}</strong>. ${bi("Optional Private Note encrypts with AES-256-GCM + ML-KEM-768.", "填写私密备注将自动封装真实 AES-256-GCM + ML-KEM-768 隐私信封。")}</p>
            </div>
          </div>
          <form id="sp-session-form">
            <div class="form-grid">
              <div class="field">
                <label>${bi("Session Title", "会话标题")}</label>
                <input type="text" name="title" required placeholder="e.g. Independent Replay-Window Audit">
              </div>
              <div class="field">
                <label>${bi("Topic", "主题")}</label>
                <select name="topic">
                  <option value="">(${bi("none", "无")})</option>
                  ${topics.map((tp) => `<option value="${esc(tp.topic_id)}">${esc(tp.title)}</option>`).join("")}
                </select>
              </div>
            </div>
            <div class="field">
              <label>${bi("Public Summary", "公开摘要")}</label>
              <textarea name="summary" rows="2" placeholder="What was verified and under what scope…"></textarea>
            </div>
            <div class="field">
              <label>${bi("Falsifiable Claim Statement", "可证伪主张")}</label>
              <input type="text" name="claim_statement" placeholder="e.g. Nonce tracking prevents replay across 120s skew window">
            </div>
            <div class="form-grid">
              <div class="field">
                <label>${bi("Human Decisions (comma-sep)", "人类判断与决策（逗号分隔）")}</label>
                <input type="text" name="human_decisions" value="Defined threat model, Approved final conclusion">
              </div>
              <div class="field">
                <label>${bi("Model Suggestions (comma-sep)", "AI 模型建议（逗号分隔）")}</label>
                <input type="text" name="model_suggestions" value="Drafted test cases">
              </div>
            </div>
            <div class="form-grid">
              <div class="field">
                <label>${bi("Harness Actions (comma-sep)", "Agent Harness 操作（逗号分隔）")}</label>
                <input type="text" name="harness_actions" value="Ran go test -race">
              </div>
              <div class="field">
                <label>${bi("Uncertainty Bounds", "不确定性边界声明")}</label>
                <input type="text" name="uncertainty_note" value="Tested on local loopback only">
              </div>
            </div>
            <div class="field">
              <label>${bi("Confidential Private Note (Optional → Real AES-256-GCM PrivacyEnvelope)", "机密私密备注（可选 → 自动触发真实 AES-256-GCM 加密信封）")}</label>
              <textarea name="private_note" rows="2" placeholder="e.g. Internal benchmark fixture hash & confidential dataset pointer…"></textarea>
            </div>
            <button type="submit" class="btn btn-primary">✦ ${bi("Sign & Publish Session", "签名并发布会话")}</button>
          </form>
        </div>

        <!-- Selective Disclosure & Live Decryption Console -->
        <div class="stack">
          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">${bi("Selective Disclosure & Live AES-256-GCM Decrypt", "选择性披露授权与实时解密测试")}</h3>
                <p class="card-sub">${bi("Issue or revoke time-bounded DisclosureGrants and test decryption as authorized vs unauthorized nodes.", "签发或吊销带作用域与有效期的披露授权，实时对比授权/未授权节点解密结果。")}</p>
              </div>
            </div>
            ${privSessions.length ? `
              <div class="field">
                <label>${bi("Encrypted Session", "含隐私信封的会话")}</label>
                <select id="priv-sess-select">
                  ${privSessions.map((s) => `<option value="${esc(s.session_id)}" data-owner="${esc(nodeNameByID(s.declared_node_id))}">${esc(s.title)} (${esc(nodeNameByID(s.declared_node_id))})</option>`).join("")}
                </select>
              </div>
              <div class="form-grid-3">
                <div class="field">
                  <label>${bi("Grantee / Requester", "被授权 / 请求节点")}</label>
                  <select id="priv-peer-select">
                    ${nodes.map((n) => `<option value="${esc(nodeDisplayName(n))}">${esc(nodeDisplayName(n))}</option>`).join("")}
                  </select>
                </div>
                <div class="field">
                  <label>${bi("Scope", "披露作用域")}</label>
                  <input type="text" id="priv-scope" value="private_note">
                </div>
                <div class="field">
                  <label>${bi("TTL (min)", "有效期(分)")}</label>
                  <input type="number" id="priv-ttl" value="60" min="1">
                </div>
              </div>
              <div class="form-actions" style="margin-bottom:10px">
                <button class="btn btn-sm btn-cobalt" id="btn-priv-grant" type="button">🔑 ${bi("Issue DisclosureGrant", "签发披露授权")}</button>
                <button class="btn btn-sm btn-jade" id="btn-priv-decrypt" type="button">🔓 ${bi("Test Live Decrypt", "测试实时解密")}</button>
              </div>
              <div id="priv-decrypt-out">
                ${state.lastDecryptResult ? `
                  <div class="callout ${state.lastDecryptResult.decrypted ? "callout-jade" : "callout-coral"}" style="margin-bottom:10px">
                    <div class="callout-title">${state.lastDecryptResult.decrypted ? bi("✓ AES-256-GCM Decrypted", "✓ AES-256-GCM 解密成功") : bi("✕ Cryptographically Rejected (403)", "✕ 密码学拒绝访问 (403)")}</div>
                    <div class="mono" style="font-size:12px">${esc(state.lastDecryptResult.decrypted ? state.lastDecryptResult.plaintext : state.lastDecryptResult.error)}</div>
                  </div>
                ` : ""}
              </div>
              <div id="priv-grants-list"></div>
            ` : `<div class="empty-state"><strong>${bi("No encrypted sessions yet", "尚无加密隐私信封会话")}</strong>${bi("Publish a session on the left with a non-empty Private Note to test real AES-256-GCM selective disclosure.", "请在左侧填写「机密私密备注」发布一条会话，即可立即测试真实 AES-256-GCM 选择性披露与吊销。")}</div>`}
          </div>

          <!-- Portable Reputation Bundle -->
          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">${bi("Portable Reputation Bundle", "便携信誉包导入 / 导出 (§3)")}</h3>
                <p class="card-sub">${bi("Export SHA-384 signed history or import into", "导出 SHA-384 签名历史记录，或导入至当前节点")} <strong>${esc(nodeDisplayName(active))}</strong>.</p>
              </div>
            </div>
            <div class="form-actions" style="margin-top:0;margin-bottom:10px">
              <button class="btn btn-sm btn-primary" id="btn-bundle-export" type="button">↓ ${bi("Export & Download .json", "导出并下载 .json")}</button>
              <label class="btn btn-sm btn-cobalt" style="margin:0;cursor:pointer">
                ↑ ${bi("Import .json File", "选择 .json 导入")}
                <input type="file" id="inp-bundle-file" accept=".json,application/json" style="display:none">
              </label>
            </div>
            ${state.lastBundleExport ? `
              <div class="callout callout-cobalt" style="margin-bottom:8px">
                <div class="callout-title">${bi("Exported Bundle SHA-384", "已导出信誉包 SHA-384 摘要")}</div>
                <div class="mono" style="font-size:11px;word-break:break-all">${esc(state.lastBundleExport.content_digest)}</div>
                <div style="font-size:11.5px;color:var(--muted);margin-top:3px">Sessions: ${(state.lastBundleExport.sessions || []).length} · Topics: ${(state.lastBundleExport.topics || []).length} · TrustEdges: ${(state.lastBundleExport.trust_edges || []).length}</div>
              </div>
            ` : ""}
            ${state.lastBundleImport ? `
              <div class="callout callout-jade">
                <div class="callout-title">${bi("Import Verified (Zero-Start Sovereignty)", "导入校验通过（零起点主权保护）")}</div>
                <div class="mono" style="font-size:11.5px">
                  Identity: ${state.lastBundleImport.imported_identity} · Sessions: ${state.lastBundleImport.imported_sessions} · Challenges: ${state.lastBundleImport.imported_challenges} · Skipped Self-Trust: ${state.lastBundleImport.skipped_self_trust_edges}
                </div>
              </div>
            ` : ""}
          </div>
        </div>
      </div>

      <!-- Mesh Sessions Directory -->
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">${bi("Signed Sessions Directory", "已签名会话目录")} (${sessions.length})</h3>
          </div>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>${bi("Session", "会话")}</th>
                <th>${bi("Author", "声明节点")}</th>
                <th>${bi("AI / Human Boundary", "人机归属边界")}</th>
                <th>${bi("Privacy", "隐私信封")}</th>
                <th>${bi("SHA-384 VersionHash", "版本哈希")}</th>
                <th>${bi("Audit", "审查")}</th>
              </tr>
            </thead>
            <tbody>
              ${sessions.map((s) => {
                const ai = s.ai_attribution || {};
                const hasPriv = !!(s.privacy_envelope && s.privacy_envelope.encrypted_payload);
                return `<tr>
                  <td><strong>${esc(s.title)}</strong><div style="font-size:11.5px;color:var(--muted)">${esc(s.summary)}</div></td>
                  <td class="mono">${esc(nodeNameByID(s.declared_node_id))}</td>
                  <td style="font-size:11.5px">H:${(ai.human_judgments || []).length} · M:${(ai.model_suggestions || []).length} · A:${(ai.agent_harness_actions || []).length}</td>
                  <td>${hasPriv ? `<span class="pill pill-cobalt">AES-256-GCM</span>` : `<span class="pill">public</span>`}</td>
                  <td class="mono" style="font-size:11px">${esc(shortID(s.version_hash, 12, 6))}</td>
                  <td><button class="btn btn-xs btn-ghost btn-jump-audit" data-id="${esc(s.session_id)}" type="button">⚖ ${bi("Audit", "审查")}</button></td>
                </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;

    // Render grants list for currently selected private session
    function renderSelectedGrants() {
      const sel = $("#priv-sess-select", el);
      const host = $("#priv-grants-list", el);
      if (!sel || !host) return;
      const sess = privSessions.find((s) => s.session_id === sel.value);
      const grants = (sess && sess.privacy_envelope && sess.privacy_envelope.disclosure_grants) || [];
      if (!grants.length) {
        host.innerHTML = `<div style="font-size:12px;color:var(--muted)">${bi("No disclosure grants issued yet for this session.", "该会话尚未签发任何选择性披露授权。")}</div>`;
        return;
      }
      host.innerHTML = grants.map((g) => `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 8px;border:1px solid var(--hairline);border-radius:7px;margin-bottom:6px;font-size:12px">
          <div>
            <strong>${esc(nodeNameByID(g.grantee_node_id))}</strong>
            <span class="mono" style="color:var(--muted)">[${esc((g.allowed_scopes || []).join(","))}]</span>
            ${g.revoked ? `<span class="pill pill-coral">REVOKED</span>` : `<span class="pill pill-jade">ACTIVE</span>`}
          </div>
          ${!g.revoked ? `<button class="btn btn-xs btn-danger btn-revoke-priv" data-grant="${esc(g.grant_id)}" type="button">${bi("Revoke", "吊销")}</button>` : ""}
        </div>
      `).join("");

      host.querySelectorAll(".btn-revoke-priv").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const opt = sel.options[sel.selectedIndex];
          const { ok, data } = await api("/api/mesh/privacy/revoke", {
            method: "POST",
            body: JSON.stringify({
              owner_node: opt.dataset.owner,
              session_id: sel.value,
              grant_id: btn.dataset.grant,
            }),
          });
          if (!ok) { toast(data.error || "Revoke failed", "err"); return; }
          await refreshMesh(true);
          toast(bi("DisclosureGrant revoked", "披露授权已吊销"), "warn");
        });
      });
    }
    renderSelectedGrants();

    const privSel = $("#priv-sess-select", el);
    if (privSel) privSel.addEventListener("change", renderSelectedGrants);

    const btnGrant = $("#btn-priv-grant", el);
    if (btnGrant) {
      btnGrant.addEventListener("click", async () => {
        const opt = privSel.options[privSel.selectedIndex];
        const { ok, data } = await api("/api/mesh/privacy/grant", {
          method: "POST",
          body: JSON.stringify({
            owner_node: opt.dataset.owner,
            session_id: privSel.value,
            grantee_node: $("#priv-peer-select", el).value,
            scope: $("#priv-scope", el).value.trim() || "private_note",
            ttl_minutes: Number($("#priv-ttl", el).value || 60),
          }),
        });
        if (!ok) { toast(data.error || "Grant failed", "err"); return; }
        await refreshMesh(true);
        toast(bi("Signed DisclosureGrant issued", "已签发选择性披露授权"), "ok");
      });
    }

    const btnDecrypt = $("#btn-priv-decrypt", el);
    if (btnDecrypt) {
      btnDecrypt.addEventListener("click", async () => {
        const opt = privSel.options[privSel.selectedIndex];
        const { data } = await api("/api/mesh/privacy/decrypt", {
          method: "POST",
          body: JSON.stringify({
            owner_node: opt.dataset.owner,
            session_id: privSel.value,
            requester_node: $("#priv-peer-select", el).value,
            scope: $("#priv-scope", el).value.trim() || "private_note",
          }),
        });
        state.lastDecryptResult = data;
        window.WBViews.render("sessions");
        toast(data.decrypted ? bi("Decrypted with valid grant", "解密成功") : (data.error || "Access denied (403)"), data.decrypted ? "ok" : "warn");
      });
    }

    $("#sp-session-form", el).addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const csv = (v) => String(v || "").split(",").map((s) => s.trim()).filter(Boolean);
      const { ok, data } = await api("/api/mesh/sessions", {
        method: "POST",
        body: JSON.stringify({
          node: nodeDisplayName(active),
          title: String(fd.get("title") || "").trim(),
          summary: String(fd.get("summary") || "").trim(),
          topic: String(fd.get("topic") || ""),
          claim_statement: String(fd.get("claim_statement") || "").trim(),
          human_decisions: csv(fd.get("human_decisions")),
          model_suggestions: csv(fd.get("model_suggestions")),
          harness_actions: csv(fd.get("harness_actions")),
          uncertainty_note: String(fd.get("uncertainty_note") || "").trim(),
          private_note: String(fd.get("private_note") || "").trim(),
        }),
      });
      if (!ok) { toast(data.error || "Publish failed", "err"); return; }
      await refreshMesh(true);
      toast(bi(
        data.has_privacy_envelope ? "Published Session + AES-256-GCM PrivacyEnvelope" : "Published signed Session",
        data.has_privacy_envelope ? "已发布签名会话并封装 AES-256-GCM 隐私信封" : "已发布签名会话"
      ), "ok");
    });

    $("#btn-bundle-export", el).addEventListener("click", async () => {
      const name = nodeDisplayName(active);
      const { ok, data } = await api(`/api/mesh/bundle/export?node=${encodeURIComponent(name)}`);
      if (!ok) { toast(data.error || "Export failed", "err"); return; }
      state.lastBundleExport = data;
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `attn-trust-bundle-${name}.json`;
      a.click();
      URL.revokeObjectURL(url);
      window.WBViews.render("sessions");
      toast(bi(`Exported SHA-384 PortableBundle for ${name}`, `已导出并下载「${name}」的 SHA-384 便携信誉包`), "ok");
    });

    $("#inp-bundle-file", el).addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      try {
        const text = await file.text();
        const bundle = JSON.parse(text);
        const { ok, data } = await api("/api/mesh/bundle/import", {
          method: "POST",
          body: JSON.stringify({ target_node: nodeDisplayName(active), bundle }),
        });
        if (!ok) { toast(data.error || "Import failed", "err"); return; }
        state.lastBundleImport = data.report;
        await refreshMesh(true);
        toast(bi("PortableBundle SHA-384 verified & imported", "便携信誉包 SHA-384 校验通过并已导入"), "ok");
      } catch (err) {
        toast("Invalid JSON bundle file: " + err.message, "err");
      }
    });

    el.querySelectorAll(".btn-jump-audit").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.auditTargetID = btn.dataset.id;
        switchView("audits");
      });
    });
  });
})();
