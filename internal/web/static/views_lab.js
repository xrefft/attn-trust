/* ============================================================================
   attn-trust Workbench — Sessions & Disputes + Unified Security Center
   User-centric 5-workspace architecture · Zero external dependencies
   ============================================================================ */

(() => {
  "use strict";

  const WBViews = (window.WBViews = window.WBViews || {});

  function W() {
    return window.WB;
  }

  function splitCSV(v) {
    return String(v || "").split(",").map((s) => s.trim()).filter(Boolean);
  }

  /* ==========================================================================
     VIEW 4: SESSIONS & DISPUTES (会话与异议)
     ========================================================================== */
  function renderSessions() {
    const wb = W();
    const {
      state, bi, esc, shortID, api, toast, refreshMesh,
      getNodes, getActiveNode, nodeDisplayName, nodeNameByID,
      getNodeTopicBudgets, getAllSessions, getAllChallenges,
    } = wb;

    const host = document.getElementById("view-sessions");
    const active = getActiveNode();
    if (!host || !active) return;

    const activeName = nodeDisplayName(active);
    const nodes = getNodes();
    const peers = nodes.filter((n) => n.node_id !== active.node_id);
    const budgets = getNodeTopicBudgets(active);
    const sessions = getAllSessions();
    const challenges = getAllChallenges();

    const auditTargets = [];
    sessions.forEach((s) => {
      auditTargets.push({ id: s.session_id, label: `[Session] ${s.title}` });
      (s.claims || []).forEach((c) => {
        auditTargets.push({ id: c.claim_id, label: `[Claim] ${c.statement.slice(0, 48)}` });
      });
    });
    if (!state.auditTargetID && auditTargets.length) {
      state.auditTargetID = auditTargets[0].id;
    }

    host.innerHTML = `
      <div class="view-header">
        <div>
          <h1 class="view-title">${bi("Sessions & Disputes", "会话与异议")} · ${esc(activeName)}</h1>
          <p class="view-desc">${bi("Publish signed sessions with Human / Model / Harness attribution and optional AES-256-GCM private notes, run ClaimAuditReport, and file or reply to zero-trust challenges.", "发布带有人类/模型/执行框架三元归属与可选 AES-256-GCM 私密备注的签名会话，独立核查任意主张，并发起或回应零信任质询。")}</p>
        </div>
      </div>

      <div class="grid-main-side">
        <div class="stack">
          <div class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">${bi("Publish Signed Session", "发布签名会话与归属声明")}</h2>
                <p class="card-sub">${bi("Clearly separate human decisions, model suggestions, and harness actions; attach an encrypted private note if needed.", "明确区分人类决策、模型建议与执行器动作；如需保护敏感细节可附加 AES-256-GCM 加密私密备注。")}</p>
              </div>
            </div>
            <form id="form-publish-session">
              <div class="form-grid">
                <div class="field">
                  <label>${bi("Session Title", "会话标题")}</label>
                  <input type="text" name="title" placeholder="${bi("e.g., Independent Reproducibility Check", "例如：独立复现核验报告")}" required>
                </div>
                <div class="field">
                  <label>${bi("Topic", "关联主题")}</label>
                  <select name="topic">
                    ${budgets.length ? budgets.map((tb) => `<option value="${esc(tb.topic_id)}">${esc(tb.topic_title)}</option>`).join("") : `<option value="general">general</option>`}
                  </select>
                </div>
              </div>
              <div class="field">
                <label>${bi("Summary", "结论摘要")}</label>
                <input type="text" name="summary" placeholder="${bi("Key takeaway of this session…", "本次会话的核心结论…")}" required>
              </div>
              <div class="field">
                <label>${bi("Verifiable Claim Statement", "可核验主张陈述")}</label>
                <input type="text" name="claim_statement" placeholder="${bi("Falsifiable claim with clear scope…", "给出边界清晰、可被反例证伪的主张…")}" required>
              </div>
              <div class="form-grid-3">
                <div class="field">
                  <label>${bi("Human Decisions (CSV)", "人类决策（逗号分隔）")}</label>
                  <input type="text" name="human_decisions" placeholder="${bi("Set threshold, approved test", "设定核验阈值, 审查边界")}">
                </div>
                <div class="field">
                  <label>${bi("Model Suggestions (CSV)", "模型建议（逗号分隔）")}</label>
                  <input type="text" name="model_suggestions" placeholder="${bi("Proposed edge cases", "提出边界反例")}">
                </div>
                <div class="field">
                  <label>${bi("Harness Actions (CSV)", "执行器动作（逗号分隔）")}</label>
                  <input type="text" name="harness_actions" placeholder="${bi("Ran benchmark suite", "执行自动化基准")}">
                </div>
              </div>
              <div class="form-grid">
                <div class="field">
                  <label>${bi("Uncertainty / Scope Limit", "不确定性与适用边界")}</label>
                  <input type="text" name="uncertainty_note" placeholder="${bi("Where this might fail…", "尚未覆盖的场景或潜在局限…")}">
                </div>
                <div class="field">
                  <label>${bi("Optional AES-256-GCM Private Note", "可选 AES-256-GCM 加密私密备注")}</label>
                  <input type="text" name="private_note" placeholder="${bi("Encrypted at rest; grantable in Security Center", "本地加密存储，可在安全中心按需选择性披露")}">
                </div>
              </div>
              <div class="form-actions">
                <button class="btn btn-primary" type="submit">${bi("Sign & Publish Session", "签名发布会话")}</button>
              </div>
            </form>
          </div>

          <div class="card">
            <div class="card-header">
              <h2 class="card-title">${bi("Signed Sessions", "已签署会话列表")} (${sessions.length})</h2>
            </div>
            <div class="stack">
              ${sessions.length ? sessions.map((s) => {
                const attr = s.attribution || {};
                const env = s.privacy_envelope || {};
                const hasPriv = Boolean(env.encrypted_payload);
                const grants = env.disclosure_grants || [];
                return `
                  <div class="digest-item">
                    <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;flex-wrap:wrap">
                      <strong>${esc(s.title)}</strong>
                      <div style="display:flex;gap:5px;flex-wrap:wrap">
                        <span class="pill pill-cobalt">${esc(nodeNameByID(s.declared_node_id))}</span>
                        ${hasPriv ? `<span class="pill pill-amber">${bi("AES-256-GCM", "已加密备注")} (${grants.filter((g) => !g.revoked).length} ${bi("grants", "授权")})</span>` : ""}
                        <button class="btn btn-xs btn-ghost" data-audit-id="${esc(s.session_id)}" type="button">${bi("Audit", "独立核查")}</button>
                      </div>
                    </div>
                    <div style="font-size:12.5px;color:var(--ink-secondary);margin-top:4px">${esc(s.summary || "")}</div>
                    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px">
                      <span class="pill pill-jade">Human: ${(attr.human_decisions || []).length}</span>
                      <span class="pill pill-cobalt">Model: ${(attr.model_suggestions || []).length}</span>
                      <span class="pill pill-amber">Harness: ${(attr.harness_actions || []).length}</span>
                    </div>
                    ${(s.claims || []).length ? `
                      <div class="stack" style="margin-top:8px">
                        ${s.claims.map((c) => `
                          <div style="font-size:12px;padding:6px 8px;border-radius:6px;background:var(--surface-2);display:flex;justify-content:space-between;gap:8px;align-items:center">
                            <span><strong>${bi("Claim", "主张")}:</strong> ${esc(c.statement)}</span>
                            <button class="btn btn-xs btn-ghost" data-audit-id="${esc(c.claim_id)}" type="button">${bi("Audit Claim", "核查主张")}</button>
                          </div>
                        `).join("")}
                      </div>
                    ` : ""}
                  </div>
                `;
              }).join("") : `<div class="empty-state">${bi("No sessions published yet.", "暂无已签署会话。")}</div>`}
            </div>
          </div>
        </div>

        <div class="stack">
          <div class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">${bi("Claim Audit Report", "主张独立核查报告")}</h2>
                <p class="card-sub">${bi("Discovers witness-held challenges and audits claim reliability from your node's perspective.", "从当前节点视角自动发现见证节点保存的异议并生成核查报告。")}</p>
              </div>
            </div>
            <div class="form-actions" style="margin-bottom:10px">
              <select id="audit-target-select" style="flex:1;padding:6px 8px;border-radius:6px;background:var(--input-bg);color:var(--ink);border:1px solid var(--hairline-strong);font-size:12px">
                ${auditTargets.map((at) => `<option value="${esc(at.id)}" ${at.id === state.auditTargetID ? "selected" : ""}>${esc(at.label)}</option>`).join("")}
              </select>
              <button class="btn btn-sm btn-primary" id="btn-run-audit" type="button">${bi("Run Audit", "运行核查")}</button>
            </div>
            ${state.auditReport ? (() => {
              const rep = state.auditReport.audit || state.auditReport;
              const chs = state.auditReport.challenges || [];
              return `
                <div class="callout ${chs.length ? "callout-amber" : "callout-jade"}">
                  <div class="callout-title">${bi("Target", "核查目标")}: ${esc(shortID(state.auditReport.target_id, 18, 6))}</div>
                  <div style="font-size:12px;margin-top:4px">
                    ${bi("Verdict", "核查结论")}: <strong>${esc(rep.verdict || rep.status || "audited")}</strong> ·
                    ${bi("Challenges Found", "发现异议")}: <strong>${chs.length}</strong>
                  </div>
                  <pre class="code-block" style="margin-top:8px;max-height:200px;overflow:auto">${esc(JSON.stringify(rep, null, 2))}</pre>
                </div>
              `;
            })() : `<div class="empty-state">${bi("Select a session or claim and click Run Audit.", "选择任意会话或主张后点击「运行核查」。")}</div>`}
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">${bi("File Zero-Trust Challenge", "发起零信任公开质询")}</h2>
                <p class="card-sub">${bi("Even a 0.0-trust newcomer can file a signed challenge replicated to witness peers.", "即使初始信任为 0.0 的新节点，也可无需许可发起签名质询并同步至见证节点。")}</p>
              </div>
            </div>
            <form id="form-challenge">
              <div class="field">
                <label>${bi("Target Session / Claim", "质询目标")}</label>
                <select name="target_id">
                  ${auditTargets.map((at) => `<option value="${esc(at.id)}">${esc(at.label)}</option>`).join("")}
                </select>
              </div>
              <div class="field">
                <label>${bi("Challenged Premise", "质疑的前提或结论")}</label>
                <input type="text" name="premise" placeholder="${bi("Which premise fails under counterexample?", "指出哪一前提在反例下不成立…")}" required>
              </div>
              <div class="form-grid">
                <div class="field">
                  <label>${bi("Checked Scope", "已核查范围")}</label>
                  <input type="text" name="checked_scope" placeholder="${bi("Datasets / commit / env", "已验证范围与环境")}" required>
                </div>
                <div class="field">
                  <label>${bi("Witness Peers", "见证节点")}</label>
                  <div class="checkbox-pills">
                    ${peers.slice(0, 3).map((p, i) => `
                      <label class="check-pill">
                        <input type="checkbox" name="witness_peers" value="${esc(nodeDisplayName(p))}" ${i === 0 ? "checked" : ""}>
                        <span>${esc(nodeDisplayName(p))}</span>
                      </label>
                    `).join("")}
                  </div>
                </div>
              </div>
              <div class="field">
                <label>${bi("Evidence Summary", "反例证据摘要")}</label>
                <textarea name="evidence_summary" rows="2" placeholder="${bi("Reproducible counterexample details…", "可复现反例步骤或数据摘要…")}" required></textarea>
              </div>
              <div class="form-actions">
                <button class="btn btn-sm btn-danger" type="submit">${bi("File Signed Challenge", "提交签名质询")}</button>
              </div>
            </form>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h2 class="card-title">${bi("Active Challenges & Threaded Replies", "公开质询与讨论串")} (${challenges.length})</h2>
        </div>
        <div class="stack">
          ${challenges.length ? challenges.map((ch) => {
            const stCls = ch.status === "retracted" ? "pill-jade" : ch.status === "revised" ? "pill-cobalt" : "pill-coral";
            const replies = ch.replies || [];
            return `
              <div class="digest-item">
                <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;flex-wrap:wrap">
                  <div>
                    <span class="pill ${stCls}">${esc(ch.status || "open")}</span>
                    <strong style="margin-left:6px">${esc(ch.challenged_premise)}</strong>
                  </div>
                  <span class="mono" style="font-size:11px;color:var(--muted)">${bi("By", "发起人")}: ${esc(nodeNameByID(ch.challenger_node_id))} · ${bi("Target", "目标")}: ${esc(shortID(ch.target_id, 12, 4))}</span>
                </div>
                <div style="font-size:12px;color:var(--ink-secondary);margin-top:4px">${esc(ch.evidence_summary || "")}</div>
                ${replies.length ? `
                  <div class="stack" style="margin-top:8px;padding-left:12px;border-left:2px solid var(--hairline-strong)">
                    ${replies.map((rp) => `
                      <div style="font-size:12px">
                        <span class="pill pill-cobalt">${esc(rp.kind || "reply")}</span>
                        <strong>${esc(nodeNameByID(rp.author_node_id))}</strong>: ${esc(rp.body)}
                      </div>
                    `).join("")}
                  </div>
                ` : ""}
                <form class="inline-budget-form" data-reply-form="${esc(ch.challenge_id)}" style="margin-top:8px;flex-wrap:wrap">
                  <select name="stance" style="padding:4px 6px;border-radius:6px;background:var(--input-bg);color:var(--ink);border:1px solid var(--hairline-strong);font-size:12px">
                    <option value="respond">${bi("Respond", "回应")}</option>
                    <option value="counter">${bi("Counter", "反驳")}</option>
                    <option value="clarify">${bi("Clarify / Revise", "澄清修正")}</option>
                    <option value="retract">${bi("Retract", "撤回异议")}</option>
                  </select>
                  <input type="text" name="body" placeholder="${bi("Write signed reply as", "以当前节点身份回复")} ${esc(activeName)}…" style="flex:1;min-width:200px;padding:4px 8px;font-size:12px" required>
                  <button class="btn btn-xs btn-primary" type="submit">${bi("Post Reply", "提交回应")}</button>
                </form>
              </div>
            `;
          }).join("") : `<div class="empty-state">${bi("No challenges filed yet.", "当前暂无公开质询记录。")}</div>`}
        </div>
      </div>
    `;

    const runAudit = async (targetID) => {
      if (!targetID) return;
      state.auditTargetID = targetID;
      const { ok, data } = await api(`/api/mesh/audit?node=${encodeURIComponent(activeName)}&target_id=${encodeURIComponent(targetID)}`);
      if (!ok) {
        toast(data.error || bi("Audit failed", "核查失败"), "err");
        return;
      }
      state.auditReport = data;
      renderSessions();
      toast(bi("Independent claim audit completed", "已完成独立主张核查"), "ok");
    };

    host.querySelector("#btn-run-audit").addEventListener("click", () => {
      runAudit(host.querySelector("#audit-target-select").value);
    });
    host.querySelectorAll("[data-audit-id]").forEach((btn) => {
      btn.addEventListener("click", () => runAudit(btn.dataset.auditId));
    });

    host.querySelector("#form-publish-session").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const { ok, data } = await api("/api/mesh/sessions", {
        method: "POST",
        body: JSON.stringify({
          node: activeName,
          title: String(fd.get("title") || "").trim(),
          topic: String(fd.get("topic") || "general"),
          summary: String(fd.get("summary") || "").trim(),
          claim_statement: String(fd.get("claim_statement") || "").trim(),
          human_decisions: splitCSV(fd.get("human_decisions")),
          model_suggestions: splitCSV(fd.get("model_suggestions")),
          harness_actions: splitCSV(fd.get("harness_actions")),
          uncertainty_note: String(fd.get("uncertainty_note") || "").trim(),
          private_note: String(fd.get("private_note") || "").trim(),
        }),
      });
      if (!ok) {
        toast(data.error || bi("Publish failed", "发布失败"), "err");
        return;
      }
      await refreshMesh(true);
      toast(bi("Signed session published", "签名会话已发布"), "ok");
    });

    host.querySelector("#form-challenge").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const witnesses = Array.from(e.target.querySelectorAll("input[name=witness_peers]:checked")).map((el) => el.value);
      const { ok, data } = await api("/api/mesh/challenge", {
        method: "POST",
        body: JSON.stringify({
          challenger: activeName,
          target_id: String(fd.get("target_id") || ""),
          target_kind: "session",
          premise: String(fd.get("premise") || "").trim(),
          checked_scope: String(fd.get("checked_scope") || "").trim(),
          evidence_summary: String(fd.get("evidence_summary") || "").trim(),
          witness_peers: witnesses,
        }),
      });
      if (!ok) {
        toast(data.error || bi("Challenge failed", "发起质询失败"), "err");
        return;
      }
      await refreshMesh(true);
      toast(bi("Signed zero-trust challenge filed & replicated to witnesses", "已发起零信任签名质询并同步至见证节点"), "warn");
    });

    host.querySelectorAll("[data-reply-form]").forEach((form) => {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        const { ok, data } = await api("/api/mesh/challenge/reply", {
          method: "POST",
          body: JSON.stringify({
            node: activeName,
            challenge_id: form.dataset.replyForm,
            stance: String(fd.get("stance") || "respond"),
            body: String(fd.get("body") || "").trim(),
          }),
        });
        if (!ok) {
          toast(data.error || bi("Reply failed", "提交回应失败"), "err");
          return;
        }
        await refreshMesh(true);
        toast(bi("Challenge reply posted", "已提交质询回应"), "ok");
      });
    });
  }

  /* ==========================================================================
     VIEW 5: SECURITY CENTER (安全中心)
     ========================================================================== */
  async function runCryptoDemo() {
    const { state, api, toast, bi } = W();
    const { ok, data } = await api("/api/crypto/demo", { method: "POST" });
    if (!ok) {
      toast(data.error || bi("Crypto test failed", "加密测试失败"), "err");
      return;
    }
    state.cryptoResult = data;
    renderSecurity();
    toast(bi("Ed25519 + NIST FIPS 203 ML-KEM-768 + AES-256-GCM live test passed", "实时身份握手、ML-KEM-768 后量子封装与选择性披露测试全部通过"), "ok");
  }

  async function runAllDrills() {
    const { state, api, toast, bi } = W();
    toast(bi("Running all 8 security & resilience drills…", "正在运行全部 8 项安全与对抗演练…"), "ok");
    const { ok, data } = await api("/api/scenarios/run-all", { method: "POST" });
    if (!ok) {
      toast(data.error || bi("Drills failed", "演练运行失败"), "err");
      return;
    }
    (data.reports || []).forEach((rep) => {
      if (rep && rep.id) state.scenarioReports[rep.id] = rep;
    });
    renderSecurity();
    toast(bi(`Security drills completed: ${data.passed}/${data.total} passed`, `全部安全演练完成：${data.passed}/${data.total} 项通过`), data.failed ? "warn" : "ok");
  }

  async function runSingleDrill(id) {
    const { state, api, toast, bi } = W();
    const { ok, data } = await api(`/api/scenarios/${encodeURIComponent(id)}/run`, { method: "POST" });
    if (!ok) {
      toast(data.error || bi("Drill failed", "演练失败"), "err");
      return;
    }
    state.scenarioReports[id] = data;
    state.activeDrillDetail = id;
    renderSecurity();
    toast(bi(`Drill "${id}": ${data.passed ? "PASSED" : "FAILED"}`, `安全演练「${id}」：${data.passed ? "通过" : "未通过"}`), data.passed ? "ok" : "err");
  }

  function renderSecurity() {
    const wb = W();
    const {
      state, bi, esc, shortID, fmtBytes, api, toast, refreshMesh, loadSecurityOverview,
      getNodes, getActiveNode, nodeDisplayName, nodeNameByID, getAllSessions,
    } = wb;

    const host = document.getElementById("view-security");
    const active = getActiveNode();
    if (!host || !active) return;

    const activeName = nodeDisplayName(active);
    const ov = state.securityOverview || {};
    const idc = ov.identity_crypto || {};
    const priv = ov.privacy_controls || {};
    const flood = ov.anti_flood_quota || {};
    const ta = ov.trust_and_audit || {};
    const drills = Array.isArray(ov.security_drills) ? ov.security_drills : [];
    const peers = getNodes().filter((n) => n.node_id !== active.node_id);
    const encryptedSessions = getAllSessions().filter((s) => s.privacy_envelope && s.privacy_envelope.encrypted_payload);

    const passedDrills = drills.filter((d) => state.scenarioReports[d.id] && state.scenarioReports[d.id].passed).length;
    const msgPct = Math.min(100, Math.round(((flood.messages_sent || 0) / Math.max(1, flood.max_messages || 12)) * 100));
    const bytePct = Math.min(100, Math.round(((flood.bytes_sent || 0) / Math.max(1, flood.max_bytes || 16384)) * 100));

    host.innerHTML = `
      <div class="view-header">
        <div>
          <h1 class="view-title">${bi("Security Center", "安全中心")} · ${esc(activeName)}</h1>
          <p class="view-desc">${bi("All cryptographic identity, post-quantum key encapsulation, selective privacy disclosure, anti-flood quotas, trust circuit-breakers, and live resilience drills in one place.", "一站式掌控后量子加密握手、AES-256-GCM 隐私选择性披露、防刷屏双上限配额、背叛一键熔断与 8 项安全对抗演练。")}</p>
        </div>
        <div class="view-actions">
          <button class="btn btn-sm btn-ghost" id="sec-btn-refresh" type="button">${bi("Refresh Status", "刷新状态")}</button>
          <button class="btn btn-sm btn-primary" id="sec-btn-run-all" type="button">${bi("Run All 8 Security Drills", "一键运行全部 8 项安全演练")}</button>
        </div>
      </div>

      <div class="shield-grid">
        <!-- SHIELD 1: Identity & Post-Quantum Crypto -->
        <div class="card shield-card">
          <div class="card-header">
            <div>
              <h2 class="card-title">1. ${bi("Identity & Post-Quantum Crypto", "身份与后量子加密")}</h2>
              <p class="card-sub">${bi("Ed25519 signatures + NIST FIPS 203 ML-KEM-768 + SHA-384 fingerprint", "Ed25519 身份签名 + NIST FIPS 203 ML-KEM-768 后量子密钥封装 + SHA-384 指纹")}</p>
            </div>
            <span class="pill ${idc.mlkem_768_ready ? "pill-jade" : "pill-amber"}">${idc.mlkem_768_ready ? "ML-KEM-768 Ready" : "Init"}</span>
          </div>
          <div class="shield-metrics">
            <div><span style="color:var(--muted)">Ed25519 Key:</span> <span class="mono">${esc(shortID(idc.active_ed25519_key, 12, 4))}</span></div>
            <div><span style="color:var(--muted)">ML-KEM-768:</span> <span class="mono">${esc(shortID(idc.mlkem_768_key, 12, 4))}</span></div>
            <div><span style="color:var(--muted)">SHA-384 ID:</span> <span class="mono">${esc(shortID(idc.node_id_sha384 || active.node_id, 12, 6))}</span></div>
            <div><span style="color:var(--muted)">${bi("Verified Handshakes", "已验证握手")}:</span> <strong class="mono">${idc.verified_handshakes || 0}/${idc.total_peers || 0}</strong></div>
          </div>
          <div class="form-actions" style="margin-top:10px">
            <button class="btn btn-sm btn-cobalt" id="sec-btn-crypto" type="button">${bi("Run Live Crypto & Replay Test", "一键运行实时后量子加密测试")}</button>
          </div>
          ${state.cryptoResult ? (() => {
            const cr = state.cryptoResult;
            const sd = cr.selective_disclosure || {};
            return `
              <div class="callout callout-jade" style="margin-top:10px">
                <div class="callout-title">${bi("Live Verification Passed", "实时加密验证全部通过")}</div>
                <div class="mono" style="font-size:11.5px;margin-top:4px">
                  Handshake: ${cr.handshake && cr.handshake.verified ? "OK" : "FAIL"} · Replay Blocked: ${cr.handshake && cr.handshake.replay_rejected ? "OK" : "FAIL"} ·
                  ML-KEM-768 CT: ${cr.envelope ? cr.envelope.kem_ciphertext_bytes : 0}B · AES-256-GCM CT: ${cr.envelope ? cr.envelope.aes_ciphertext_bytes : 0}B<br>
                  Valid Grant: ${sd.valid_grant && sd.valid_grant.passed ? "DECRYPTED" : "FAIL"} ·
                  Wrong Scope: ${sd.unauthorized_scope && sd.unauthorized_scope.rejected ? "BLOCKED" : "FAIL"} ·
                  Expired: ${sd.expired_grant && sd.expired_grant.rejected ? "BLOCKED" : "FAIL"} ·
                  Revoked: ${sd.revoked_grant && sd.revoked_grant.rejected ? "BLOCKED" : "FAIL"}
                </div>
              </div>
            `;
          })() : ""}
        </div>

        <!-- SHIELD 2: Privacy & Selective Disclosure -->
        <div class="card shield-card">
          <div class="card-header">
            <div>
              <h2 class="card-title">2. ${bi("Privacy & Selective Disclosure", "隐私与选择性披露")}</h2>
              <p class="card-sub">${bi("AES-256-GCM scoped disclosure grants + private-topic outbound leak guard", "AES-256-GCM 按字段选择性授权/吊销 + 本地私密主题防外发泄漏守卫")}</p>
            </div>
            <span class="pill ${priv.private_leak_guard_active !== false ? "pill-jade" : "pill-coral"}">${bi("Leak Guard ON", "防泄漏开启")}</span>
          </div>
          <div class="shield-metrics">
            <div><span style="color:var(--muted)">${bi("Private Topics", "私密主题")}:</span> <strong class="mono">${priv.private_topics_count || 0}</strong></div>
            <div><span style="color:var(--muted)">${bi("Encrypted Sessions", "加密会话")}:</span> <strong class="mono">${priv.encrypted_sessions_count || 0}</strong></div>
            <div><span style="color:var(--muted)">${bi("Active Grants", "生效披露授权")}:</span> <strong class="mono">${priv.active_grants_count || 0}</strong></div>
            <div><span style="color:var(--muted)">${bi("Revoked Grants", "已吊销授权")}:</span> <strong class="mono">${priv.revoked_grants_count || 0}</strong></div>
          </div>
          ${encryptedSessions.length ? `
            <form id="form-privacy-ctl" style="margin-top:10px;border-top:1px solid var(--hairline);padding-top:8px">
              <div class="form-grid">
                <div class="field">
                  <label>${bi("Encrypted Session", "加密会话")}</label>
                  <select name="session_id">
                    ${encryptedSessions.map((s) => `<option value="${esc(s.session_id)}" data-owner="${esc(nodeNameByID(s.declared_node_id))}">${esc(s.title)} (${esc(nodeNameByID(s.declared_node_id))})</option>`).join("")}
                  </select>
                </div>
                <div class="field">
                  <label>${bi("Peer", "目标节点")}</label>
                  <select name="peer">
                    ${peers.map((p) => `<option value="${esc(nodeDisplayName(p))}">${esc(nodeDisplayName(p))}</option>`).join("")}
                  </select>
                </div>
              </div>
              <div class="form-actions">
                <button class="btn btn-xs btn-jade" id="btn-priv-grant" type="button">${bi("Grant Scope", "授予解密权")}</button>
                <button class="btn btn-xs btn-cobalt" id="btn-priv-decrypt" type="button">${bi("Test Decrypt", "测试解密")}</button>
                <button class="btn btn-xs btn-danger" id="btn-priv-revoke" type="button">${bi("Revoke Latest", "吊销最新授权")}</button>
              </div>
            </form>
          ` : `<div style="font-size:12px;color:var(--muted);margin-top:8px">${bi("Publish a session with a private note in Sessions & Disputes to test live AES-256-GCM grants.", "在「会话与异议」中发布带私密备注的会话后，可在此实时测试授权、解密与吊销。")}</div>`}
          ${state.lastDecryptResult ? `
            <div class="callout ${state.lastDecryptResult.ok ? "callout-jade" : "callout-coral"}" style="margin-top:8px">
              <div class="callout-title">${state.lastDecryptResult.ok ? bi("Decrypt Allowed", "验签解密成功") : bi("Decrypt Blocked", "解密被加密拒绝")}</div>
              <div class="mono" style="font-size:11.5px">${esc(state.lastDecryptResult.detail)}</div>
            </div>
          ` : ""}
        </div>

        <!-- SHIELD 3: Anti-Flood & Dual-Cap Quotas -->
        <div class="card shield-card">
          <div class="card-header">
            <div>
              <h2 class="card-title">3. ${bi("Anti-Flood & Quota Defense", "防刷屏与配额防线")}</h2>
              <p class="card-sub">${bi("Daily message + byte dual-cap, correction reserve, receiver flood cap, and local vector screener", "每日条数与字节双上限、纠错预留配额、接收端防洪阈值与本地向量去重")}</p>
            </div>
            <span class="pill pill-cobalt">${bi("Dual-Cap Active", "双上限生效")}</span>
          </div>
          <div class="quota-bar-block">
            <div class="quota-bar-head"><span>${bi("Daily Uses", "今日外发次数")}</span><span class="mono">${flood.messages_sent || 0} / ${flood.max_messages || 12}</span></div>
            <div class="progress-track"><div class="progress-fill" style="width:${msgPct}%;background:${msgPct >= 75 ? "var(--coral)" : "var(--amber)"}"></div></div>
          </div>
          <div class="quota-bar-block" style="margin-top:8px">
            <div class="quota-bar-head"><span>${bi("Daily Traffic", "今日外发流量")}</span><span class="mono">${fmtBytes(flood.bytes_sent || 0)} / ${fmtBytes(flood.max_bytes || 16384)}</span></div>
            <div class="progress-track"><div class="progress-fill" style="width:${bytePct}%;background:${bytePct >= 75 ? "var(--coral)" : "var(--jade)"}"></div></div>
          </div>
          <div class="shield-metrics" style="margin-top:10px">
            <div><span style="color:var(--muted)">${bi("Correction Reserve", "纠错预留剩余")}:</span> <strong class="mono">${flood.correction_reserve_remaining || 0}</strong></div>
            <div><span style="color:var(--muted)">${bi("Receiver Ingress", "接收防洪水位")}:</span> <strong class="mono">${flood.receiver_ingress_messages || 0}/${flood.receiver_max_ingress_messages || 30}</strong></div>
            <div><span style="color:var(--muted)">${bi("Sybil Blocked", "本地拦截刷屏")}:</span> <strong class="mono" style="color:var(--jade)">${flood.sybil_duplicates_blocked || 0}</strong></div>
          </div>
        </div>

        <!-- SHIELD 4: Trust Circuit-Breaker & Audit -->
        <div class="card shield-card">
          <div class="card-header">
            <div>
              <h2 class="card-title">4. ${bi("Trust Circuit-Breaker & Audit", "信任熔断与审计")}</h2>
              <p class="card-sub">${bi("One-click betrayal blast-radius revocation + witness challenges + offline root verification", "老伙伴背叛一键熔断与影响范围回溯 + 见证异议 + 根项目离线验签")}</p>
            </div>
            <span class="pill pill-jade">${bi("Zero-Trust Default", "默认零信任")}</span>
          </div>
          <div class="shield-metrics">
            <div><span style="color:var(--muted)">${bi("Trusted Peers", "信任节点")}:</span> <strong class="mono">${ta.trusted_peers_count || 0}</strong></div>
            <div><span style="color:var(--muted)">${bi("COI Flagged", "利益冲突标记")}:</span> <strong class="mono">${ta.coi_flagged_edges || 0}</strong></div>
            <div><span style="color:var(--muted)">${bi("Revoked Edges", "已熔断边")}:</span> <strong class="mono" style="color:var(--coral)">${ta.revoked_edges || 0}</strong></div>
            <div><span style="color:var(--muted)">${bi("Offline Projects", "可离线验签项目")}:</span> <strong class="mono">${ta.offline_verifiable_projects || 0}</strong></div>
          </div>
          <form id="form-betrayal" style="margin-top:10px;border-top:1px solid var(--hairline);padding-top:8px">
            <div style="display:flex;gap:8px;align-items:center">
              <select name="betrayer" style="flex:1;padding:5px 8px;border-radius:6px;background:var(--input-bg);color:var(--ink);border:1px solid var(--hairline-strong);font-size:12px">
                ${peers.map((p) => `<option value="${esc(nodeDisplayName(p))}">${bi("Trip circuit-breaker on", "一键熔断对端")}: ${esc(nodeDisplayName(p))}</option>`).join("")}
              </select>
              <button class="btn btn-xs btn-danger" type="submit">${bi("Revoke & Trace", "立即熔断")}</button>
            </div>
          </form>
          ${state.lastBetrayal ? `
            <div class="callout callout-coral" style="margin-top:8px">
              <div class="callout-title">${bi("Circuit-Breaker Tripped", "熔断已触发")}</div>
              <div class="mono" style="font-size:11.5px">${esc(JSON.stringify(state.lastBetrayal).slice(0, 260))}</div>
            </div>
          ` : ""}
        </div>
      </div>

      <!-- 8 SAFETY & RESILIENCE DRILLS -->
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">${bi("Safety & Resilience Drills", "安全与对抗演练")} (${passedDrills}/${drills.length || 8})</h2>
            <p class="card-sub">${bi("Run real end-to-end adversarial drills against live sovereign nodes to verify every security guarantee.", "在真实多节点网络上运行端到端对抗演练，逐项验证安全机制是否生效。")}</p>
          </div>
          <button class="btn btn-sm btn-primary" id="sec-btn-run-all-2" type="button">${bi("Run All 8 Drills", "一键运行全部 8 项演练")}</button>
        </div>
        <div class="scenarios-grid">
          ${drills.map((d) => {
            const rep = state.scenarioReports[d.id];
            const badge = rep
              ? (rep.passed ? `<span class="pill pill-jade">${bi("PASS", "通过")}</span>` : `<span class="pill pill-coral">${bi("FAIL", "未通过")}</span>`)
              : `<span class="pill pill-cobalt">${bi("Ready", "待演练")}</span>`;
            const isOpen = state.activeDrillDetail === d.id && rep;
            return `
              <div class="scenario-card">
                <div style="display:flex;justify-content:space-between;gap:8px;align-items:flex-start">
                  <strong style="font-size:13px">${esc(bi(d.title_en, d.title_zh))}</strong>
                  ${badge}
                </div>
                <div style="font-size:12px;color:var(--ink-secondary);margin-top:5px">${esc(d.expectation || "")}</div>
                <div style="font-size:11.5px;color:var(--muted);margin-top:4px">${bi("Prevents", "防范")}: ${esc(d.anti_pattern || "")}</div>
                <div class="form-actions" style="margin-top:10px">
                  <button class="btn btn-xs btn-ghost" data-run-drill="${esc(d.id)}" type="button">${bi("Run Drill", "运行演练")}</button>
                  ${rep ? `<button class="btn btn-xs btn-ghost" data-toggle-trace="${esc(d.id)}" type="button">${isOpen ? bi("Hide Trace", "收起详情") : bi("View Trace", "查看执行记录")}</button>` : ""}
                </div>
                ${isOpen ? `
                  <pre class="code-block" style="margin-top:8px;max-height:180px;overflow:auto">${esc(JSON.stringify({ passed: rep.passed, duration_ms: rep.duration_ms, checks: rep.checks || rep.steps || rep.summary }, null, 2))}</pre>
                ` : ""}
              </div>
            `;
          }).join("")}
        </div>
      </div>

      <!-- COLLAPSIBLE HONEST BOUNDARIES -->
      <details class="card">
        <summary style="cursor:pointer;font-weight:600;font-size:13.5px;list-style:none;display:flex;justify-content:space-between;align-items:center">
          <span>${bi("Honest Boundaries & Open Hypotheses (Click to Expand)", "诚实边界与待验证开放假设（点击展开）")}</span>
          <span class="pill pill-amber">${bi("Falsifiable", "诚实声明")}</span>
        </summary>
        <div style="margin-top:10px">
          ${state.hypotheses ? `
            <p style="font-size:12.5px;color:var(--ink-secondary);margin-top:0">${esc(bi(state.hypotheses.honest_stance && state.hypotheses.honest_stance.en, state.hypotheses.honest_stance && state.hypotheses.honest_stance.zh))}</p>
            <div class="stack">
              ${(state.hypotheses.open_hypotheses || []).map((h) => `
                <div class="digest-item">
                  <strong>${esc(bi(h.title_en, h.title_zh))}</strong>
                  <div style="font-size:12px;color:var(--muted);margin-top:3px">${esc(h.question || "")}</div>
                </div>
              `).join("")}
            </div>
          ` : `<div style="font-size:12px;color:var(--muted)">${bi("Loading honest boundary notes…", "正在加载诚实边界说明…")}</div>`}
        </div>
      </details>
    `;

    host.querySelector("#sec-btn-refresh").addEventListener("click", () => loadSecurityOverview(false));
    host.querySelector("#sec-btn-run-all").addEventListener("click", runAllDrills);
    host.querySelector("#sec-btn-run-all-2").addEventListener("click", runAllDrills);
    host.querySelector("#sec-btn-crypto").addEventListener("click", runCryptoDemo);

    host.querySelectorAll("[data-run-drill]").forEach((btn) => {
      btn.addEventListener("click", () => runSingleDrill(btn.dataset.runDrill));
    });
    host.querySelectorAll("[data-toggle-trace]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.toggleTrace;
        state.activeDrillDetail = state.activeDrillDetail === id ? null : id;
        renderSecurity();
      });
    });

    const privForm = host.querySelector("#form-privacy-ctl");
    if (privForm) {
      const getPrivSelection = () => {
        const sel = privForm.querySelector("[name=session_id]");
        const opt = sel.options[sel.selectedIndex];
        return {
          session_id: sel.value,
          owner_node: (opt && opt.dataset.owner) || activeName,
          peer: privForm.querySelector("[name=peer]").value,
        };
      };

      host.querySelector("#btn-priv-grant").addEventListener("click", async () => {
        const p = getPrivSelection();
        const { ok, data } = await api("/api/mesh/privacy/grant", {
          method: "POST",
          body: JSON.stringify({
            owner_node: p.owner_node,
            session_id: p.session_id,
            grantee_node: p.peer,
            scope: "private_note",
            ttl_minutes: 60,
          }),
        });
        if (!ok) {
          toast(data.error || bi("Grant failed", "授权失败"), "err");
          return;
        }
        await refreshMesh(true);
        toast(bi(`Granted private_note scope to ${p.peer}`, `已向 ${p.peer} 授予 private_note 选择性解密权`), "ok");
      });

      host.querySelector("#btn-priv-decrypt").addEventListener("click", async () => {
        const p = getPrivSelection();
        const { ok, data } = await api("/api/mesh/privacy/decrypt", {
          method: "POST",
          body: JSON.stringify({
            owner_node: p.owner_node,
            session_id: p.session_id,
            requester_node: p.peer,
            scope: "private_note",
          }),
        });
        state.lastDecryptResult = {
          ok,
          detail: ok ? JSON.stringify(data.disclosed || data.plaintext || data) : (data.error || "Cryptographically rejected"),
        };
        renderSecurity();
      });

      host.querySelector("#btn-priv-revoke").addEventListener("click", async () => {
        const p = getPrivSelection();
        const sess = encryptedSessions.find((s) => s.session_id === p.session_id);
        const grants = (sess && sess.privacy_envelope && sess.privacy_envelope.disclosure_grants) || [];
        const activeGrant = grants.find((g) => !g.revoked);
        if (!activeGrant) {
          toast(bi("No active disclosure grant to revoke", "该会话暂无可吊销的生效授权"), "warn");
          return;
        }
        const { ok, data } = await api("/api/mesh/privacy/revoke", {
          method: "POST",
          body: JSON.stringify({
            owner_node: p.owner_node,
            session_id: p.session_id,
            grant_id: activeGrant.grant_id,
          }),
        });
        if (!ok) {
          toast(data.error || bi("Revoke failed", "吊销失败"), "err");
          return;
        }
        await refreshMesh(true);
        toast(bi("Disclosure grant revoked; subsequent decrypts will fail", "已吊销解密授权，后续解密请求将被加密拒绝"), "warn");
      });
    }

    host.querySelector("#form-betrayal").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const betrayer = String(fd.get("betrayer") || "");
      const { ok, data } = await api("/api/mesh/betrayal", {
        method: "POST",
        body: JSON.stringify({ evaluator: activeName, betrayer }),
      });
      if (!ok) {
        toast(data.error || bi("Circuit-breaker failed", "熔断失败"), "err");
        return;
      }
      state.lastBetrayal = data;
      await refreshMesh(true);
      toast(bi(`Trust circuit-breaker tripped on "${betrayer}"`, `已一键熔断对「${betrayer}」的信任并标记影响范围`), "warn");
    });
  }

  WBViews.renderSessions = renderSessions;
  WBViews.renderSecurity = renderSecurity;
  WBViews.runAllDrills = runAllDrills;
  WBViews.runCryptoDemo = runCryptoDemo;
})();
