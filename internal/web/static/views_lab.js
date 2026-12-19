/* ============================================================================
   attn-trust Workbench — Views 5–8:
   5. Audits & Challenges (ClaimAuditReport, Zero-Trust Challenge, Replies)
   6. Governance & Projects (Attention Grants, Betrayal Blast-Radius, Root Projects & Forks)
   7. Section 17 Lab (8 Live P2P Scenarios + Execution Traces)
   8. Crypto & Hypotheses (Ed25519 + ML-KEM-768 + AES-256-GCM + Section 18)
   ============================================================================ */

(() => {
  "use strict";

  const WB = window.WB;
  const {
    state, $, bi, esc, shortID, fmtBytes, fmtTime, toast, api,
    getNodes, getActiveNode, nodeDisplayName, nodeNameByID,
    getNodeGrants, getAllSessions, getAllChallenges, getAllRootProjects,
    refreshMesh,
  } = WB;

  // ==========================================================================
  // VIEW 5: AUDITS & CHALLENGES (主张审查与异议台)
  // ==========================================================================
  window.WBViews.register("audits", () => {
    const el = $("#view-audits");
    const active = getActiveNode();
    if (!el || !active) return;

    const sessions = getAllSessions();
    const challenges = getAllChallenges();
    if (!state.auditTargetID && sessions.length) {
      state.auditTargetID = sessions[0].session_id;
    }

    const rep = state.auditReport;
    const verdictPill = (v) => {
      if (!v) return `<span class="pill">—</span>`;
      const s = String(v);
      if (s.includes("challenged") || s.includes("concern") || s.includes("retracted")) {
        return `<span class="pill pill-coral mono">${esc(s)}</span>`;
      }
      if (s.includes("verified") || s.includes("independent")) {
        return `<span class="pill pill-jade mono">${esc(s)}</span>`;
      }
      return `<span class="pill pill-amber mono">${esc(s)}</span>`;
    };

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h2 class="view-title">${bi("Claim Audits & Zero-Trust Challenges", "主张审查与零信任异议台 (§4 / §5 / §14)")}</h2>
          <p class="view-desc">${bi(
            `Auditing from "${nodeDisplayName(active)}"'s sovereign perspective. Explicitly separates "no issues found in inspected subset" from "sufficient evidence to rule out concern".`,
            `以「${nodeDisplayName(active)}」为主权审查视角，显式区分「已查范围未发现问题」与「足够证据排除风险」，并支持零信任新人免作者许可提交质询与多方回复。`
          )}</p>
        </div>
      </div>

      <div class="grid-main-side">
        <div class="stack">
          <!-- Audit Runner -->
          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">${bi("Run ClaimAuditReport", "运行主张深度审查")}</h3>
                <p class="card-sub">${bi("Aggregates original claims, AI/human attribution, coverage gaps, and witness-discovered challenges.", "聚合原始主张、人机边界、覆盖缺口（如 cherry-picking / 隐私截断）以及见证节点保存的质询。")}</p>
              </div>
            </div>
            <div style="display:flex;gap:8px;align-items:flex-end;margin-bottom:12px">
              <div class="field" style="flex:1;margin:0">
                <label>${bi("Target Session / Claim", "审查目标会话")}</label>
                <select id="aud-target-sel">
                  ${sessions.map((s) => `<option value="${esc(s.session_id)}" ${s.session_id === state.auditTargetID ? "selected" : ""}>${esc(s.title)} (${esc(s.session_id)})</option>`).join("")}
                </select>
              </div>
              <button class="btn btn-primary" id="btn-run-audit" type="button">⚖ ${bi("Run Audit", "执行审查")}</button>
            </div>

            ${rep ? `
              <div class="callout ${rep.sufficient_to_rule_out_concern ? "callout-jade" : "callout-amber"}" style="margin-bottom:12px">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
                  <strong>${bi("Epistemic Verdict", "认识论裁定")}</strong>
                  ${verdictPill(rep.verdict)}
                </div>
                <div style="margin-top:5px;font-size:12.5px">${esc(rep.verdict_explanation || "")}</div>
                <div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:6px">
                  no_issues_in_inspected_subset=${rep.no_issues_in_inspected_subset} ·
                  sufficient_to_rule_out_concern=${rep.sufficient_to_rule_out_concern} ·
                  zero_trust_challengers=${rep.zero_trust_challenger_count || 0} ·
                  open=${rep.open_challenge_count || 0}
                </div>
              </div>

              <div class="grid-2" style="gap:10px">
                <div class="callout">
                  <div class="callout-title">${bi("Coverage Gaps (§4 / §8 / §9)", "覆盖缺口与局限性")}</div>
                  <div class="mono" style="font-size:11.5px">
                    Attempts: ${rep.coverage ? `${rep.coverage.shown_attempts}/${rep.coverage.total_attempts}` : "—"} ·
                    Cherry-pick: ${rep.coverage && rep.coverage.cherry_picking_suspected ? "YES" : "no"} ·
                    Private/Redacted: ${rep.coverage && rep.coverage.redacted_or_private ? "YES" : "no"}
                  </div>
                  ${rep.coverage && (rep.coverage.reasons_cannot_rule_out_concern || []).length ? `
                    <ul style="margin:6px 0 0 16px;padding:0;font-size:12px;color:var(--ink-secondary)">
                      ${rep.coverage.reasons_cannot_rule_out_concern.map((r) => `<li>${esc(r)}</li>`).join("")}
                    </ul>
                  ` : ""}
                </div>
                <div class="callout">
                  <div class="callout-title">${bi("AI / Human / Harness Boundary", "人机归属与不确定性边界")}</div>
                  <div style="font-size:12px">
                    <div><strong>Human:</strong> ${esc(((rep.attribution && rep.attribution.human_judgments) || []).join("; ") || "—")}</div>
                    <div><strong>Uncertainty:</strong> ${esc(((rep.attribution && rep.attribution.uncertainty_bounds) || []).join("; ") || "—")}</div>
                    <div class="mono" style="font-size:11px;color:var(--muted);margin-top:3px">Unaudited harness actions: ${(rep.attribution && rep.attribution.unaudited_harness_actions) || 0}</div>
                  </div>
                </div>
              </div>
            ` : `<div class="empty-state">${bi("Pick a session above and click Run Audit to inspect its full epistemic report.", "请选择上方会话并点击「执行审查」查看完整认识论报告与覆盖缺口。")}</div>`}
          </div>

          <!-- Active Challenges & Threaded Replies -->
          <div class="card">
            <div class="card-header">
              <div>
                <h3 class="card-title">${bi("Challenges & Replies", "质询与多方回复线程")} (${challenges.length})</h3>
                <p class="card-sub">${bi("Post a reply, counter-challenge, clarification, or retraction as", "以当前节点身份发表回复、反质询、澄清或撤回")}: <strong>${esc(nodeDisplayName(active))}</strong>.</p>
              </div>
            </div>
            ${challenges.length ? challenges.map((ch) => `
              <div class="cluster-card">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px">
                  <div>
                    <span class="mono" style="font-weight:650">${esc(ch.challenge_id)}</span>
                    <span class="pill pill-amber">${esc(ch.status)}</span>
                    <span class="pill">target: ${esc(ch.target_id)}</span>
                  </div>
                  <span class="mono" style="font-size:11px;color:var(--muted)">by ${esc(nodeNameByID(ch.challenger_node_id))} (trust=${Number(ch.challenger_trust_at_filing || 0).toFixed(1)})</span>
                </div>
                <div style="font-weight:550;margin-bottom:4px">${esc(ch.challenged_premise)}</div>
                <div style="font-size:12px;color:var(--muted);margin-bottom:8px">
                  ${bi("Scope", "核查范围")}: ${esc(ch.checked_scope)} ·
                  ${bi("Review Session", "核查会话")}: <span class="mono">${esc(ch.review_session_id)}</span>
                </div>
                ${(ch.replies || []).length ? `
                  <div style="border-left:2px solid var(--hairline-strong);padding-left:10px;margin:8px 0">
                    ${ch.replies.map((r) => `
                      <div style="margin-bottom:6px;font-size:12px">
                        <span class="pill pill-cobalt">${esc(r.kind)}</span>
                        <strong>${esc(nodeNameByID(r.author_node_id))}</strong>:
                        <span>${esc(r.body)}</span>
                      </div>
                    `).join("")}
                  </div>
                ` : ""}
                <form class="form-ch-reply" data-ch-id="${esc(ch.challenge_id)}" style="display:flex;gap:6px;margin-top:8px;flex-wrap:wrap">
                  <select name="stance" style="width:128px;padding:5px 8px;border-radius:6px;border:1px solid var(--hairline-strong);background:var(--input-bg);color:var(--ink);font-size:12px">
                    <option value="respond">respond (${bi("Respond", "回应")})</option>
                    <option value="counter">counter (${bi("Counter", "反质询")})</option>
                    <option value="clarify">clarify (${bi("Clarify", "澄清修订")})</option>
                    <option value="retract">retract (${bi("Retract", "撤回")})</option>
                  </select>
                  <input type="text" name="body" required placeholder="${bi("Write signed reply or counter-evidence…", "输入回复、补充证据或撤回说明…")}" style="flex:1;min-width:180px;padding:5px 9px;border-radius:6px;border:1px solid var(--hairline-strong);background:var(--input-bg);color:var(--ink);font-size:12px">
                  <button class="btn btn-xs btn-cobalt" type="submit">${bi("Post Reply", "提交回复")}</button>
                </form>
              </div>
            `).join("") : `<div class="empty-state"><strong>${bi("No challenges filed yet", "尚无质询记录")}</strong>${bi("Use the Zero-Trust Challenge form on the right to attach a signed counterexample without author permission.", "可在右侧以任意节点（即使 0.0 信任）免作者许可提交带反例的签名质询。")}</div>`}
          </div>
        </div>

        <!-- Zero-Trust Challenge Filing Form -->
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">${bi("File Zero-Trust Challenge", "提交零信任签名质询 (§5 / §14)")}</h3>
              <p class="card-sub">${bi("Filing as", "质询节点")}: <strong>${esc(nodeDisplayName(active))}</strong>. ${bi("Requires NO author permission; automatically attaches a review session and propagates to witness peers.", "无需原作者许可，自动创建核查会话并同步至见证对端。")}</p>
            </div>
          </div>
          <form id="aud-challenge-form">
            <div class="field">
              <label>${bi("Target Session", "目标会话")}</label>
              <select name="target_id">
                ${sessions.map((s) => `<option value="${esc(s.session_id)}">${esc(s.title)} (${esc(nodeNameByID(s.declared_node_id))})</option>`).join("")}
              </select>
            </div>
            <div class="field">
              <label>${bi("Challenged Premise", "质疑的前提或结论")}</label>
              <input type="text" name="premise" required value="Single-pass cosine deduplication preserves 99.4% of objections without polarity checks">
            </div>
            <div class="field">
              <label>${bi("Checked Scope", "已核查范围")}</label>
              <input type="text" name="checked_scope" value="Minimal pair counterexample under bilingual negation">
            </div>
            <div class="field">
              <label>${bi("Reproducible Counterexample Evidence", "可复现反例证据")}</label>
              <textarea name="evidence_summary" rows="3">Pair ("Method X succeeds" vs "Method X does NOT succeed") has cosine > 0.85 yet opposite conclusions; naive dedup collapses the rebuttal.</textarea>
            </div>
            <button type="submit" class="btn btn-primary" ${!active.online ? "disabled" : ""}>⚖ ${bi("Sign & Propagate Challenge", "签名并广播至见证节点")}</button>
          </form>
        </div>
      </div>
    `;

    async function doAudit() {
      const targetID = $("#aud-target-sel", el).value;
      if (!targetID) return;
      state.auditTargetID = targetID;
      const { ok, data } = await api(`/api/mesh/audit?node=${encodeURIComponent(nodeDisplayName(active))}&target_id=${encodeURIComponent(targetID)}`);
      if (!ok) { toast(data.error || "Audit failed", "err"); return; }
      state.auditReport = data.audit;
      window.WBViews.render("audits");
    }

    $("#btn-run-audit", el).addEventListener("click", doAudit);

    $("#aud-challenge-form", el).addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const { ok, data } = await api("/api/mesh/challenge", {
        method: "POST",
        body: JSON.stringify({
          challenger: nodeDisplayName(active),
          target_id: String(fd.get("target_id") || ""),
          target_kind: "session",
          premise: String(fd.get("premise") || "").trim(),
          checked_scope: String(fd.get("checked_scope") || "").trim(),
          evidence_summary: String(fd.get("evidence_summary") || "").trim(),
        }),
      });
      if (!ok) { toast(data.error || "Challenge failed", "err"); return; }
      await refreshMesh(true);
      toast(bi(
        `Challenge signed & preserved by ${(data.discovered_by_witnesses || []).length} witness peers`,
        `零信任质询已签名，并由 ${(data.discovered_by_witnesses || []).length} 个见证节点留存`
      ), "ok");
    });

    el.querySelectorAll(".form-ch-reply").forEach((form) => {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        const { ok, data } = await api("/api/mesh/challenge/reply", {
          method: "POST",
          body: JSON.stringify({
            node: nodeDisplayName(active),
            challenge_id: form.dataset.chId,
            stance: String(fd.get("stance") || "respond"),
            body: String(fd.get("body") || "").trim(),
          }),
        });
        if (!ok) { toast(data.error || "Reply failed", "err"); return; }
        await refreshMesh(true);
        toast(bi("Signed challenge reply posted", "质询回复已提交并同步至见证节点"), "ok");
      });
    });
  });

  // ==========================================================================
  // VIEW 6: GOVERNANCE & PROJECTS (算力治理、背叛熔断与根项目)
  // ==========================================================================
  window.WBViews.register("governance", () => {
    const el = $("#view-governance");
    const active = getActiveNode();
    if (!el || !active) return;

    const nodes = getNodes();
    const peers = nodes.filter((n) => n.node_id !== active.node_id);
    const grants = getNodeGrants(active);
    const projects = getAllRootProjects();
    const rb = active.resource_budget || {};
    const lim = rb.limits || {};
    const used = rb.used || {};

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h2 class="view-title">${bi("Resource Governance, Betrayal Blast-Radius & Root Projects", "算力治理、背叛熔断与根项目 (§10 / §12 / §15)")}</h2>
          <p class="view-desc">${bi(
            `Acting as "${nodeDisplayName(active)}". Grant granular capabilities with non-endorsement risk-investigation guards, trigger betrayal re-audits, and fork founder-independent Root Projects.`,
            `以「${nodeDisplayName(active)}」身份执行细粒度算力授权（含 investigate_risk 非背书护栏）、信任背叛爆炸半径熔断、以及无创始人单点依赖的根项目与分支演进。`
          )}</p>
        </div>
      </div>

      <div class="grid-2" style="margin-bottom:16px">
        <!-- Granular Attention & Resource Grants -->
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">${bi("Granular Attention & Compute Grants (§12)", "细粒度注意力与算力授权 (§12)")}</h3>
              <p class="card-sub">${bi("Budget", "预算")}: <span class="mono">${used.tokens || 0}/${lim.tokens || 1000000} tok · ${Math.round(used.gpu_seconds || 0)}/${Math.round(lim.gpu_seconds || 120)}s GPU · ${Math.round((rb.exploration_reserve_ratio || 0.15) * 100)}% ${bi("explore reserve", "新人探索预留")}</span></p>
            </div>
          </div>

          <form id="gov-grant-form">
            <div class="form-grid">
              <div class="field">
                <label>${bi("Grantee Peer", "被授权节点")}</label>
                <select name="grantee">
                  ${peers.map((p) => `<option value="${esc(nodeDisplayName(p))}">${esc(nodeDisplayName(p))}</option>`).join("")}
                </select>
              </div>
              <div class="field">
                <label>${bi("Capability", "细粒度权限")}</label>
                <select name="capability">
                  <option value="read_summary">read_summary</option>
                  <option value="read_full_session">read_full_session</option>
                  <option value="pin_root_project">pin_root_project</option>
                  <option value="reproduce">reproduce</option>
                  <option value="recommend">recommend</option>
                  <option value="allocate_compute">allocate_compute (GPU)</option>
                </select>
              </div>
            </div>
            <div class="form-grid-3">
              <div class="field">
                <label>${bi("Purpose", "授权目的")}</label>
                <select name="purpose" id="gov-purpose-sel">
                  <option value="verify_claim">verify_claim</option>
                  <option value="help_cold_topic">help_cold_topic</option>
                  <option value="investigate_risk">investigate_risk (NO endorsement!)</option>
                  <option value="reproduce">reproduce</option>
                  <option value="collaborate">collaborate</option>
                </select>
              </div>
              <div class="field">
                <label>${bi("Max Tokens", "Token 上限")}</label>
                <input type="number" name="max_tokens" value="20000" min="0">
              </div>
              <div class="field">
                <label>${bi("Max GPU (min)", "GPU 分钟上限")}</label>
                <input type="number" name="max_gpu_minutes" value="1" min="0">
              </div>
            </div>
            <div id="gov-risk-note" class="callout callout-amber hidden" style="margin-bottom:10px;font-size:12px">
              ⚠ ${bi("Spec §12 Non-Endorsement Guard: investigate_risk forces counts_as_endorsement=false and never increases grantee trust.", "规范 §12 非背书护栏：选择 investigate_risk 时强制 counts_as_endorsement=false，绝不提升对方信任分。")}
            </div>
            <button type="submit" class="btn btn-primary btn-sm">✦ ${bi("Issue Attention Grant", "签发细粒度授权")}</button>
          </form>

          <div class="section-subhead">${bi("Active & Revoked Grants on", "当前节点授权列表：")} ${esc(nodeDisplayName(active))} (${grants.length})</div>
          ${grants.length ? grants.map((g) => `
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:7px 9px;border:1px solid var(--hairline);border-radius:7px;margin-bottom:6px;font-size:12px">
              <div>
                <strong>${esc(nodeNameByID(g.grantee_node_id))}</strong>
                <span class="pill pill-cobalt mono">${esc((g.capabilities || []).join(","))}</span>
                <span class="pill">${esc(g.purpose)}</span>
                ${!g.counts_as_endorsement ? `<span class="pill pill-amber">no-endorse</span>` : ""}
                ${g.revoked ? `<span class="pill pill-coral">REVOKED</span>` : ""}
              </div>
              ${!g.revoked ? `<button class="btn btn-xs btn-danger btn-revoke-grant" data-id="${esc(g.grant_id)}" type="button">${bi("Revoke", "吊销")}</button>` : ""}
            </div>
          `).join("") : `<div style="font-size:12px;color:var(--muted)">${bi("No attention grants recorded on this node yet.", "该节点暂无算力或注意力授权记录。")}</div>`}
        </div>

        <!-- Betrayal Blast-Radius Re-Audit -->
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">${bi("Trust Betrayal & Blast-Radius Re-Audit (§15)", "信任背叛与爆炸半径重审 (§15)")}</h3>
              <p class="card-sub">${bi("Suspend direct + transitive trust edges for a betraying peer and list every past decision requiring re-audit.", "对发生利益冲突或背叛的对端立即熔断直接与传递信任边，并列出受影响的历史决策。")}</p>
            </div>
          </div>
          <div style="display:flex;gap:8px;align-items:flex-end;margin-bottom:12px">
            <div class="field" style="flex:1;margin:0">
              <label>${bi("Betraying Peer (evaluated by", "背叛对端（评估节点：")}${esc(nodeDisplayName(active))})</label>
              <select id="gov-betrayer-sel">
                ${peers.map((p) => `<option value="${esc(nodeDisplayName(p))}">${esc(nodeDisplayName(p))}</option>`).join("")}
              </select>
            </div>
            <button class="btn btn-danger" id="btn-gov-betrayal" type="button">⚡ ${bi("Trigger Blast-Radius", "触发熔断重审")}</button>
          </div>
          ${state.lastBetrayal ? `
            <div class="callout callout-coral">
              <div class="callout-title">${bi("Blast-Radius Report", "爆炸半径熔断报告")}: ${esc(state.lastBetrayal.evaluator_name)} → ${esc(state.lastBetrayal.betrayer_name)}</div>
              <pre class="code-block" style="margin-top:6px;max-height:190px">${esc(JSON.stringify(state.lastBetrayal.report, null, 2))}</pre>
            </div>
          ` : `<div class="empty-state">${bi("Select a peer and trigger betrayal to inspect suspended direct/transitive edges.", "选择一个对端触发背叛熔断，查看被吊销的直接/传递边及受影响决策。")}</div>`}
        </div>
      </div>

      <!-- Root Projects & Fork Explorer -->
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">${bi("Root Projects & Founder-Independent Fork Explorer (§10 / §16)", "根项目与去创始人分支浏览器 (§10 / §16)")}</h3>
            <p class="card-sub">${bi("Shutting down a founder node never kills surviving branches — peers verify OriginProof offline.", "即使创始人节点彻底下线，已分叉分支仍可离线验证 OriginProof 并继续独立演进。")}</p>
          </div>
        </div>

        <div class="grid-side-main">
          <!-- Create Root Project Form -->
          <form id="gov-create-proj" class="callout" style="margin:0">
            <div class="callout-title" style="margin-bottom:8px">${bi("Create Root Project as", "以当前节点发起根项目：")} ${esc(nodeDisplayName(active))}</div>
            <div class="field">
              <label>${bi("Project Title", "根项目标题")}</label>
              <input type="text" name="title" required placeholder="e.g. Open Anti-Sybil Benchmark">
            </div>
            <div class="field">
              <label>${bi("Vision / Summary", "愿景与目标")}</label>
              <textarea name="summary" rows="2" placeholder="Decentralized problem statement…"></textarea>
            </div>
            <div class="field">
              <label>${bi("Open Questions (one per line)", "尚未解决的核心开放问题（每行一条）")}</label>
              <textarea name="open_questions" rows="2">How to bound colluding relays without a global ledger?</textarea>
            </div>
            <div class="field">
              <label>${bi("Founder Self-Challenges (one per line)", "创始人主动自我质疑（每行一条）")}</label>
              <textarea name="self_challenges" rows="2">TF-IDF screening may underperform on cross-lingual paraphrases.</textarea>
            </div>
            <button type="submit" class="btn btn-primary btn-sm">⬡ ${bi("Sign & Bootstrap Root Project", "签名并创建根项目")}</button>
          </form>

          <!-- Existing Root Projects List -->
          <div class="stack">
            ${projects.map((rp) => {
              const founder = getNodes().find((n) => n.node_id === rp.founder_node_id);
              const founderName = founder ? nodeDisplayName(founder) : shortID(rp.founder_node_id);
              const founderOnline = founder ? founder.online : false;
              return `
                <div class="cluster-card" style="margin:0">
                  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;margin-bottom:6px">
                    <div>
                      <strong style="font-size:14px">${esc(rp.title)}</strong>
                      <div style="font-size:11.5px;color:var(--muted)">
                        <span class="mono">${esc(rp.project_id)}</span> ·
                        ${bi("Founder", "发起人")}: <strong>${esc(founderName)}</strong>
                        ${founderOnline ? `<span class="pill pill-jade">online</span>` : `<span class="pill pill-coral">OFFLINE (OriginProof survives!)</span>`}
                      </div>
                    </div>
                    ${founder && founder.online ? `
                      <button class="btn btn-xs btn-danger btn-shutdown-founder" data-node="${esc(founderName)}" type="button">⏻ ${bi("Shutdown Founder", "下线发起人验证存活")}</button>
                    ` : ""}
                  </div>
                  <div style="font-size:12.5px;margin-bottom:8px">${esc(rp.vision)}</div>
                  ${(rp.open_questions || []).length ? `
                    <div style="font-size:11.5px;color:var(--ink-secondary);margin-bottom:6px">
                      <strong>${bi("Open Questions", "开放问题")}:</strong> ${rp.open_questions.map((q) => esc(q)).join(" · ")}
                    </div>
                  ` : ""}
                  <div style="font-size:11.5px;color:var(--muted);margin-bottom:8px">
                    <strong>${bi("Branches", "独立分支")} (${(rp.branches || []).length}):</strong>
                    ${(rp.branches || []).map((b) => `<span class="pill pill-cobalt" style="margin:2px">${esc(b.title)} (${esc(nodeNameByID(b.maintainer_node_id))})</span>`).join(" ") || bi("None yet", "暂无")}
                  </div>
                  <form class="form-fork-proj" data-proj="${esc(rp.project_id)}" style="display:flex;gap:6px;flex-wrap:wrap">
                    <input type="text" name="branch_title" required placeholder="${bi("New branch title…", "新独立分支标题…")}" style="flex:1;min-width:150px;padding:5px 8px;border-radius:6px;border:1px solid var(--hairline-strong);background:var(--input-bg);color:var(--ink);font-size:12px">
                    <input type="text" name="changes" required placeholder="${bi("What changed…", "相对根项目的改动说明…")}" style="flex:1;min-width:160px;padding:5px 8px;border-radius:6px;border:1px solid var(--hairline-strong);background:var(--input-bg);color:var(--ink);font-size:12px">
                    <button class="btn btn-xs btn-jade" type="submit">⑂ ${bi("Fork as", "分叉为")} ${esc(nodeDisplayName(active))}</button>
                  </form>
                </div>
              `;
            }).join("")}

            ${state.lastShutdown && (state.lastShutdown.offline_origin_verification || []).length ? `
              <div class="callout callout-jade">
                <div class="callout-title">✓ ${bi("Offline OriginProof Verification After Founder Shutdown", "创始人离线后 OriginProof 离线校验结果")} (${esc(state.lastShutdown.name)} offline)</div>
                ${state.lastShutdown.offline_origin_verification.map((v) => `
                  <div class="mono" style="font-size:11.5px">
                    verifier=${esc(v.verifier_node)} · project=${esc(v.project_id)} · valid=<strong>${v.valid}</strong> · branches=${v.branches}
                  </div>
                `).join("")}
              </div>
            ` : ""}
          </div>
        </div>
      </div>
    `;

    const purposeSel = $("#gov-purpose-sel", el);
    const riskNote = $("#gov-risk-note", el);
    const syncRisk = () => riskNote.classList.toggle("hidden", purposeSel.value !== "investigate_risk");
    purposeSel.addEventListener("change", syncRisk);
    syncRisk();

    $("#gov-grant-form", el).addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const { ok, data } = await api("/api/mesh/trust/grant", {
        method: "POST",
        body: JSON.stringify({
          grantor: nodeDisplayName(active),
          grantee: String(fd.get("grantee") || ""),
          topic: "distributed-verification",
          capability: String(fd.get("capability") || "read_summary"),
          purpose: String(fd.get("purpose") || "verify_claim"),
          max_tokens: Number(fd.get("max_tokens") || 0),
          max_gpu_minutes: Number(fd.get("max_gpu_minutes") || 0),
        }),
      });
      if (!ok) { toast(data.error || "Grant denied by trust threshold", "warn"); return; }
      await refreshMesh(true);
      toast(bi("Granular AttentionGrant issued", "已签发细粒度注意力/算力授权"), "ok");
    });

    el.querySelectorAll(".btn-revoke-grant").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const { ok, data } = await api("/api/mesh/trust/revoke", {
          method: "POST",
          body: JSON.stringify({ grantor: nodeDisplayName(active), grant_id: btn.dataset.id }),
        });
        if (!ok) { toast(data.error || "Revoke failed", "err"); return; }
        await refreshMesh(true);
        toast(bi("AttentionGrant revoked", "授权已吊销"), "warn");
      });
    });

    $("#btn-gov-betrayal", el).addEventListener("click", async () => {
      const betrayer = $("#gov-betrayer-sel", el).value;
      const { ok, data } = await api("/api/mesh/betrayal", {
        method: "POST",
        body: JSON.stringify({ evaluator: nodeDisplayName(active), betrayer }),
      });
      if (!ok) { toast(data.error || "Betrayal trigger failed", "err"); return; }
      state.lastBetrayal = data;
      await refreshMesh(true);
      toast(bi(`Betrayal blast-radius executed against ${betrayer}`, `已对 ${betrayer} 执行信任背叛爆炸半径熔断`), "warn");
    });

    $("#gov-create-proj", el).addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const lines = (v) => String(v || "").split("\n").map((s) => s.trim()).filter(Boolean);
      const { ok, data } = await api("/api/mesh/projects", {
        method: "POST",
        body: JSON.stringify({
          node: nodeDisplayName(active),
          title: String(fd.get("title") || "").trim(),
          summary: String(fd.get("summary") || "").trim(),
          open_questions: lines(fd.get("open_questions")),
          self_challenges: lines(fd.get("self_challenges")),
        }),
      });
      if (!ok) { toast(data.error || "Create project failed", "err"); return; }
      await refreshMesh(true);
      toast(bi("Signed RootProject created & shared to peers", "根项目已签名创建并广播至对端"), "ok");
    });

    el.querySelectorAll(".form-fork-proj").forEach((form) => {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        const { ok, data } = await api("/api/mesh/projects/fork", {
          method: "POST",
          body: JSON.stringify({
            node: nodeDisplayName(active),
            project_id: form.dataset.proj,
            branch_title: String(fd.get("branch_title") || "").trim(),
            summary: String(fd.get("changes") || "").trim(),
            changes: [String(fd.get("changes") || "").trim()],
          }),
        });
        if (!ok) { toast(data.error || "Fork failed", "err"); return; }
        await refreshMesh(true);
        toast(bi("Forked independent branch with verified OriginProof", "已完成离线 OriginProof 校验并创建独立分支"), "ok");
      });
    });

    el.querySelectorAll(".btn-shutdown-founder").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const { ok, data } = await api("/api/mesh/shutdown-node", {
          method: "POST",
          body: JSON.stringify({ node: btn.dataset.node }),
        });
        if (!ok) { toast(data.error || "Shutdown failed", "err"); return; }
        state.lastShutdown = data;
        await refreshMesh(true);
        toast(bi(`Founder ${btn.dataset.node} offline — OriginProof verified on surviving peers`, `创始人 ${btn.dataset.node} 已离线，存活节点离线验证 OriginProof 成功`), "ok");
      });
    });
  });

  // ==========================================================================
  // VIEW 7: SECTION 17 LAB (17 节 8 场景验证台)
  // ==========================================================================
  async function runAllScenarios() {
    toast(bi("Running all 8 live P2P scenarios…", "正在并行运行全部 8 个真实 P2P 场景…"), "ok");
    const { ok, data } = await api("/api/scenarios/run-all", { method: "POST" });
    if (!ok) { toast(data.error || "Run all failed", "err"); return; }
    (data.reports || []).forEach((r) => { state.scenarioReports[r.scenario_id] = r; });
    if (data.reports && data.reports.length) state.activeScenarioDetail = data.reports[0].scenario_id;
    window.WBViews.render("scenarios");
    toast(bi(`Completed: ${data.passed}/${data.total} scenarios passed`, `全部运行完成：${data.passed}/${data.total} 场景通过`), data.failed ? "warn" : "ok");
  }

  window.WBViews.runAllScenarios = runAllScenarios;

  window.WBViews.register("scenarios", () => {
    const el = $("#view-scenarios");
    if (!el) return;

    const list = state.scenarios || [];
    const passed = Object.values(state.scenarioReports).filter((r) => r && r.passed).length;
    const ran = Object.keys(state.scenarioReports).length;
    const detail = state.activeScenarioDetail ? state.scenarioReports[state.activeScenarioDetail] : null;

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h2 class="view-title">${bi("Section 17 Live Verification Lab", "第 17 节 8 场景实测验证台")}</h2>
          <p class="view-desc">${bi(
            "Every scenario boots isolated sovereign HTTP P2P nodes, executes Ed25519 handshakes, and verifies both the positive expectation and the anti-pattern that must NOT occur.",
            "每个场景都会启动真实隔离的 HTTP P2P 主权节点，执行 Ed25519 握手，并同时校验「期望看到的正向结果」与「必须避免的反例」。"
          )}</p>
        </div>
        <div class="view-actions">
          <span class="pill ${passed === list.length && ran > 0 ? "pill-jade" : "pill-amber"} mono">${passed}/${list.length} PASS</span>
          <button class="btn btn-primary btn-sm" id="sc-btn-run-all" type="button">▷ ${bi("Run All 8 Scenarios", "一键运行全部 8 场景")}</button>
        </div>
      </div>

      <div class="scenarios-grid" style="margin-bottom:16px">
        ${list.map((sc) => {
          const rep = state.scenarioReports[sc.id];
          const cls = rep ? (rep.passed ? "passed" : "failed") : "";
          const badge = rep
            ? `<span class="pill ${rep.passed ? "pill-jade" : "pill-coral"}">${rep.passed ? "PASS" : "FAIL"}</span>`
            : `<span class="pill">READY</span>`;
          return `
            <div class="scenario-card ${cls}">
              <div>
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
                  <span class="mono" style="font-size:11px;color:var(--muted)">SCENARIO #${sc.number}</span>
                  ${badge}
                </div>
                <div style="font-weight:650;font-size:13.5px">${esc(state.lang === "zh" ? sc.title_zh : sc.title_en)}</div>
                <div style="font-size:11.5px;color:var(--muted);margin-bottom:8px">${esc(state.lang === "zh" ? sc.title_en : sc.title_zh)}</div>
                <div style="font-size:12px;color:var(--ink-secondary)"><strong>✓</strong> ${esc(sc.expectation)}</div>
                <div style="font-size:11.5px;color:var(--coral);margin-top:3px"><strong>✕</strong> ${esc(sc.anti_pattern)}</div>
              </div>
              <div style="display:flex;gap:6px;margin-top:6px">
                <button class="btn btn-xs btn-cobalt btn-run-sc" data-id="${esc(sc.id)}" type="button">▷ ${bi("Run", "运行")}</button>
                ${rep ? `<button class="btn btn-xs btn-ghost btn-view-sc" data-id="${esc(sc.id)}" type="button">${bi("Inspect Trace", "查看追踪")}</button>` : ""}
              </div>
            </div>
          `;
        }).join("")}
      </div>

      ${detail ? `
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">#${detail.number} ${esc(state.lang === "zh" ? (detail.title_zh || detail.title) : detail.title)}</h3>
              <p class="card-sub">${esc(detail.summary)}</p>
            </div>
            <button class="btn btn-xs btn-ghost" id="sc-close-detail" type="button">✕ ${bi("Close", "收起")}</button>
          </div>
          <div class="grid-2" style="margin-bottom:12px">
            <div class="callout callout-jade">
              <div class="callout-title">${bi("Expected Outcome", "期望看到")}</div>
              <div>${esc(detail.expected_outcome)}</div>
            </div>
            <div class="callout callout-coral">
              <div class="callout-title">${bi("Anti-Pattern Checked", "必须避免的反例")}</div>
              <div>${esc(detail.anti_pattern_checked)}</div>
            </div>
          </div>
          <div class="table-wrap" style="margin-bottom:12px">
            <table class="data-table">
              <thead>
                <tr><th>#</th><th>Actor</th><th>Action</th><th>Detail</th><th>Quota / Screen</th><th>Observed</th></tr>
              </thead>
              <tbody>
                ${(detail.steps || []).map((st) => `
                  <tr>
                    <td class="mono">${st.step_number}</td>
                    <td class="mono">${esc(shortID(st.actor_node_id, 10, 4))}</td>
                    <td class="mono">${esc(st.action)}</td>
                    <td>${esc(st.detail)}</td>
                    <td class="mono" style="font-size:11px">${esc(st.quota_impact || "")} ${st.screen_decision ? `<span class="pill pill-cobalt">${esc(st.screen_decision)}</span>` : ""}</td>
                    <td>${esc(st.observed_result)}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
          <details>
            <summary style="cursor:pointer;font-size:12px;color:var(--muted)">${bi("Inspect Raw Node Snapshots (JSON)", "查看原始节点状态快照 (JSON)")}</summary>
            <pre class="code-block" style="margin-top:8px">${esc(JSON.stringify(detail.snapshots || [], null, 2))}</pre>
          </details>
        </div>
      ` : ""}
    `;

    $("#sc-btn-run-all", el).addEventListener("click", runAllScenarios);
    el.querySelectorAll(".btn-run-sc").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        const { ok, data } = await api(`/api/scenarios/${encodeURIComponent(btn.dataset.id)}/run`, { method: "POST" });
        btn.disabled = false;
        if (!ok) { toast(data.error || "Scenario failed", "err"); return; }
        state.scenarioReports[data.scenario_id] = data;
        state.activeScenarioDetail = data.scenario_id;
        window.WBViews.render("scenarios");
        toast(`#${data.number}: ${data.passed ? "PASS" : "FAIL"}`, data.passed ? "ok" : "err");
      });
    });
    el.querySelectorAll(".btn-view-sc").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeScenarioDetail = btn.dataset.id;
        window.WBViews.render("scenarios");
      });
    });
    const closeBtn = $("#sc-close-detail", el);
    if (closeBtn) closeBtn.addEventListener("click", () => { state.activeScenarioDetail = null; window.WBViews.render("scenarios"); });
  });

  // ==========================================================================
  // VIEW 8: CRYPTO & HYPOTHESES (密码学实验室与待验证 §16 / §18)
  // ==========================================================================
  async function runCryptoDemo() {
    const { ok, data } = await api("/api/crypto/demo", { method: "POST" });
    if (!ok) { toast(data.error || "Crypto demo failed", "err"); return; }
    state.cryptoResult = data;
    window.WBViews.render("crypto");
    toast(bi("Live Ed25519 + ML-KEM-768 + AES-256-GCM trace verified", "实时 Ed25519 + ML-KEM-768 + AES-256-GCM 验证完成"), "ok");
  }

  window.WBViews.runCryptoDemo = runCryptoDemo;

  window.WBViews.register("crypto", () => {
    const el = $("#view-crypto");
    if (!el) return;

    const c = state.cryptoResult;
    const h = state.hypotheses;

    el.innerHTML = `
      <div class="view-header">
        <div>
          <h2 class="view-title">${bi("Cryptography Lab & Section 18 Open Hypotheses", "密码学实验室与第 18 节待验证边界 (§16 / §18)")}</h2>
          <p class="view-desc">${bi(
            "100% Go stdlib Ed25519 + SHA-384 + NIST FIPS 203 ML-KEM-768 + AES-256-GCM selective disclosure, paired with our honest list of falsifiable open hypotheses.",
            "100% Go 标准库实现的 Ed25519 + SHA-384 + NIST FIPS 203 ML-KEM-768 + AES-256-GCM 选择性披露实测，以及诚实保留的第 18 节「待验证」开放假设。"
          )}</p>
        </div>
        <div class="view-actions">
          <button class="btn btn-primary btn-sm" id="cr-btn-run" type="button">⚿ ${bi("Run Live PQC & AEAD Trace", "运行实时后量子密码学验证")}</button>
        </div>
      </div>

      <div class="card" style="margin-bottom:16px">
        <div class="card-header">
          <div>
            <h3 class="card-title">${bi("Live Cryptographic & Post-Quantum Trace", "实时密码学与 NIST FIPS 203 ML-KEM-768 追踪")}</h3>
          </div>
        </div>
        ${c ? `
          <div class="grid-3">
            <div class="callout callout-cobalt">
              <div class="callout-title">1. Ed25519 Handshake &amp; Replay</div>
              <div class="mono" style="font-size:12px">
                Verified: <strong>${c.handshake.verified}</strong><br>
                Replay Rejected: <strong>${c.handshake.replay_rejected}</strong><br>
                Nonce: ${esc(c.handshake.nonce_preview)}
              </div>
            </div>
            <div class="callout callout-amber">
              <div class="callout-title">2. NIST FIPS 203 ML-KEM-768</div>
              <div class="mono" style="font-size:12px">
                EK Size: ${c.identities.kem_ek_bytes} B<br>
                KEM CT: ${c.envelope.kem_ciphertext_bytes} B<br>
                AES-GCM CT: ${c.envelope.aes_ciphertext_bytes} B<br>
                SHA-384: ${esc(shortID(c.envelope.envelope_sha384, 14, 6))}
              </div>
            </div>
            <div class="callout callout-jade">
              <div class="callout-title">3. Selective Disclosure Checks</div>
              <div class="mono" style="font-size:12px">
                Valid Scope: <strong>${c.selective_disclosure.valid_grant.passed ? "PASS" : "FAIL"}</strong><br>
                Wrong Scope Rejected: <strong>${c.selective_disclosure.unauthorized_scope.rejected}</strong><br>
                Expired Rejected: <strong>${c.selective_disclosure.expired_grant.rejected}</strong><br>
                Revoked Rejected: <strong>${c.selective_disclosure.revoked_grant.rejected}</strong>
              </div>
            </div>
          </div>
        ` : `<div class="empty-state">${bi("Click 'Run Live PQC & AEAD Trace' to generate ephemeral Ed25519 + ML-KEM-768 keys and execute all 4 selective-disclosure checks live.", "点击右上角按钮，实时生成临时 Ed25519 + ML-KEM-768 密钥对并运行全部 4 项选择性披露密码学校验。")}</div>`}
      </div>

      ${h ? `
        <div class="callout callout-amber" style="margin-bottom:16px">
          <div class="callout-title">${bi("Honest Engineering Stance (§18)", "诚实工程边界声明 (§18)")}</div>
          <div>${esc(state.lang === "zh" ? h.honest_stance.zh : h.honest_stance.en)}</div>
        </div>

        <div class="grid-2" style="margin-bottom:16px">
          <div class="card">
            <h3 class="card-title" style="margin-bottom:10px">${bi("Open Hypotheses (待验证)", "开放假设与待验证问题 (§18)")}</h3>
            ${(h.open_hypotheses || []).map((item) => `
              <div style="padding:8px 0;border-bottom:1px solid var(--hairline)">
                <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
                  <strong>${esc(item.section)} · ${esc(state.lang === "zh" ? item.title_zh : item.title_en)}</strong>
                  <span class="pill pill-amber mono">${esc(item.status)}</span>
                </div>
                <div style="font-size:12px;color:var(--muted);margin-top:3px">${esc(item.question)}</div>
              </div>
            `).join("")}
          </div>

          <div class="card">
            <h3 class="card-title" style="margin-bottom:10px">${bi("Threat Model & Residual Risks", "威胁模型与残余风险")}</h3>
            ${(h.threat_model_summary || []).map((tm) => `
              <div style="padding:8px 0;border-bottom:1px solid var(--hairline);font-size:12px">
                <strong style="color:var(--ink)">${esc(tm.threat)}</strong>
                <div style="color:var(--jade);margin-top:2px">✓ ${esc(tm.mitigation)}</div>
                <div style="color:var(--coral);margin-top:2px">⚠ ${esc(tm.residual)}</div>
              </div>
            `).join("")}
          </div>
        </div>

        <div class="card">
          <h3 class="card-title" style="margin-bottom:10px">${bi("Comparative Protocol References", "相关协议与文献对照")}</h3>
          <div class="grid-3">
            ${(h.comparative_references || []).map((ref) => `
              <div class="callout">
                <div style="font-weight:650;font-size:12.5px;margin-bottom:4px">${esc(ref.reference)}</div>
                <div style="font-size:12px;color:var(--muted)">${esc(ref.question)}</div>
              </div>
            `).join("")}
          </div>
        </div>
      ` : ""}
    `;

    $("#cr-btn-run", el).addEventListener("click", runCryptoDemo);
  });
})();
