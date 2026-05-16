(() => {
  const $ = (id) => document.getElementById(id);
  const els = {
    file: $("rule-file"),
    sourceName: $("rule-source-name"),
    parserMode: $("rule-parser-mode"),
    text: $("rule-text"),
    enableOcr: $("rule-enable-ocr"),
    analyzeBtn: $("rule-analyze-btn"),
    approveBtn: $("rule-approve-btn"),
    refreshBtn: $("rule-refresh-btn"),
    refreshVersionBtn: $("rule-refresh-version-btn"),
    status: $("rule-status"),
    summary: $("rule-summary"),
    warnings: $("rule-warnings"),
    drafts: $("rule-drafts"),
    activeList: $("rule-active-list"),
    versionList: $("rule-version-list"),
  };

  if (!els.analyzeBtn) return;

  let currentAnalysisId = null;
  let currentDrafts = [];

  function escapeHtml(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#039;");
  }

  function setStatus(message, tone = "info") {
    els.status.textContent = message;
    els.status.dataset.tone = tone;
  }

  async function analyzeRules() {
    const form = new FormData();
    if (els.file.files[0]) form.append("file", els.file.files[0]);
    form.append("text", els.text.value || "");
    form.append("source_name", els.sourceName.value || "人工上传规则");
    form.append("parser_mode", els.parserMode.value || "auto");
    form.append("enable_ocr", els.enableOcr.checked ? "true" : "false");

    setStatus("正在解析规则材料...");
    const resp = await fetch("/api/rule-ingest/analyze", {
      method: "POST",
      body: form,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || "规则解析失败");
    }
    currentAnalysisId = data.analysis_id;
    currentDrafts = data.drafts || [];
    renderAnalyzeResult(data);
    setStatus(`解析完成：${data.analysis_id}`, "success");
  }

  async function approveRules() {
    if (!currentDrafts.length) {
      throw new Error("没有可写入的规则草案");
    }
    setStatus("正在写入自定义规则库...");
    const resp = await fetch("/api/rule-ingest/approve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        analysis_id: currentAnalysisId,
        drafts: currentDrafts,
        operator: "web_user",
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || "规则写入失败");
    }
    els.approveBtn.disabled = true;
    window.PiiInsights?.addHistory({ task: '规则入库', title: data.active_rules_file, risk: 'low', decision: 'approved', summary: `已写入 ${data.approved_count} 条动态规则`, recommendation: '动态规则已进入自定义规则库，可在知识库浏览中删除。' });
    setStatus(`已写入 ${data.approved_count} 条规则：${data.active_rules_file}`, "success");
    await loadRuleManagement();
  }

  async function requestJson(url, options = {}) {
    const resp = await fetch(url, options);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || "请求失败");
    }
    return data;
  }

  async function loadRuleManagement() {
    const data = await requestJson("/api/rule-ingest/rules");
    renderActiveRules(data.rules || []);
    renderVersions(data.versions || []);
  }

  async function setRuleEnabled(ruleId, enabled) {
    await requestJson(`/api/rule-ingest/rules/${encodeURIComponent(ruleId)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled, operator: "web_user" }),
    });
    setStatus(enabled ? `已启用规则：${ruleId}` : `已禁用规则：${ruleId}`, "success");
    await loadRuleManagement();
  }

  async function deleteRule(ruleId) {
    await requestJson(`/api/rule-ingest/rules/${encodeURIComponent(ruleId)}`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ operator: "web_user" }),
    });
    setStatus(`已删除规则：${ruleId}`, "success");
    await loadRuleManagement();
  }

  async function rollbackRules(versionId) {
    await requestJson("/api/rule-ingest/rollback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ version_id: versionId, operator: "web_user" }),
    });
    setStatus(`已回滚到版本：${versionId}`, "success");
    await loadRuleManagement();
  }

  function renderAnalyzeResult(data) {
    els.summary.innerHTML = `
      <div class="stat-card"><span>来源</span><strong>${escapeHtml(data.source_name)}</strong></div>
      <div class="stat-card"><span>草案数</span><strong>${data.rule_count ?? 0}</strong></div>
      <div class="stat-card"><span>解析器</span><strong>${escapeHtml(data.parser_mode || "auto")} → ${escapeHtml(data.parser_used || "-")}</strong></div>
      <div class="stat-card"><span>LLM</span><strong>${data.llm_used ? "已使用" : "未使用"}</strong></div>
      <div class="stat-card"><span>草案文件</span><strong>${escapeHtml(data.draft_file || "-")}</strong></div>
      <div class="chart-card stat-wide"><h4>草案风险分布</h4><div class="chart-pie" data-high="${currentDrafts.filter((r) => r.risk_level === 'high').length}" data-medium="${currentDrafts.filter((r) => r.risk_level === 'medium').length}" data-low="${currentDrafts.filter((r) => r.risk_level === 'low').length}"></div></div>
      <div class="report-box stat-wide"><h4>规则解析报文</h4><p>系统已生成 <strong>${data.rule_count ?? 0}</strong> 条待确认规则草案。</p><ul><li>最终建议：确认前请检查触发实体、适用场景和处置动作；确认后才会写入动态规则库。</li></ul></div>
    `;
    window.PiiInsights?.renderAllPies(els.summary);
    window.PiiInsights?.addHistory({
      task: '规则解析',
      title: data.analysis_id,
      risk: currentDrafts.some((r) => r.risk_level === 'high') ? 'high' : currentDrafts.some((r) => r.risk_level === 'medium') ? 'medium' : 'low',
      decision: 'draft',
      summary: `生成 ${data.rule_count ?? 0} 条规则草案，解析器 ${data.parser_used || '-'}。`,
      recommendation: '确认前请检查触发实体、适用场景和处置动作；确认后才会写入动态规则库。',
    });

    const warnings = data.warnings || [];
    els.warnings.innerHTML = warnings.length
      ? warnings.map((item) => `<li>${escapeHtml(item)}</li>`).join("")
      : '<li class="muted empty-state">没有解析警告。</li>';

    if (!currentDrafts.length) {
      els.drafts.innerHTML = '<p class="muted empty-state">没有生成规则草案，请补充更明确的规则话术。</p>';
      els.approveBtn.disabled = true;
      return;
    }

    els.drafts.innerHTML = currentDrafts.map((rule) => `
      <article class="resource-card">
        <div class="resource-top">
          <strong>${escapeHtml(rule.title)}</strong>
          <span>${escapeHtml(rule.risk_level)} / ${escapeHtml(rule.recommended_action)}</span>
        </div>
        <p class="resource-id">${escapeHtml(rule.rule_id)}</p>
        <div class="resource-meta">
          <span class="resource-pill">类别：${escapeHtml(rule.category)}</span>
          <span class="resource-pill">置信度：${escapeHtml(rule.confidence)}</span>
          <span class="resource-pill">场景：${escapeHtml((rule.scenes || []).join("、") || "-")}</span>
        </div>
        <p class="muted">${escapeHtml(rule.content)}</p>
        <ul class="finding-list compact-list">
          <li><strong>触发实体：</strong>${escapeHtml((rule.trigger_entities || []).join("、") || "-")}</li>
          <li><strong>触发关键词：</strong>${escapeHtml((rule.trigger_keywords || []).join("、") || "-")}</li>
          <li><strong>依据：</strong>${escapeHtml(rule.basis)}</li>
        </ul>
      </article>
    `).join("");
    els.approveBtn.disabled = false;
  }

  function renderActiveRules(rules) {
    if (!els.activeList) return;
    if (!rules.length) {
      els.activeList.innerHTML = '<p class="muted empty-state">暂无自定义规则。</p>';
      return;
    }
    els.activeList.innerHTML = rules.map((rule) => {
      const enabled = rule.enabled !== false;
      return `
        <article class="resource-card" data-rule-id="${escapeHtml(rule.rule_id)}">
          <div class="resource-top">
            <strong>${escapeHtml(rule.title || rule.rule_id)}</strong>
            <span>${enabled ? "启用" : "禁用"} / ${escapeHtml(rule.risk_level || "-")}</span>
          </div>
          <p class="resource-id">${escapeHtml(rule.rule_id)}</p>
          <div class="resource-meta">
            <span class="resource-pill">动作：${escapeHtml(rule.recommended_action || "-")}</span>
            <span class="resource-pill">类别：${escapeHtml(rule.category || "-")}</span>
            <span class="resource-pill">场景：${escapeHtml((rule.scenes || []).join("、") || "-")}</span>
          </div>
          <p class="muted">${escapeHtml(rule.content || "")}</p>
          <div class="button-row compact-row">
            <button type="button" class="secondary-button rule-toggle-btn" data-rule-id="${escapeHtml(rule.rule_id)}" data-enabled="${enabled ? "false" : "true"}">${enabled ? "禁用" : "启用"}</button>
            <button type="button" class="secondary-button rule-delete-btn" data-rule-id="${escapeHtml(rule.rule_id)}">删除</button>
          </div>
        </article>
      `;
    }).join("");
  }

  function renderVersions(versions) {
    if (!els.versionList) return;
    if (!versions.length) {
      els.versionList.innerHTML = '<p class="muted empty-state">暂无版本快照。</p>';
      return;
    }
    els.versionList.innerHTML = versions.map((version) => `
      <article class="resource-card">
        <div class="resource-top">
          <strong>${escapeHtml(version.operation)}</strong>
          <span>${escapeHtml(version.rule_count)} 条规则</span>
        </div>
        <p class="resource-id">${escapeHtml(version.version_id)}</p>
        <div class="resource-meta">
          <span class="resource-pill">时间：${escapeHtml(version.created_at)}</span>
          <span class="resource-pill">操作人：${escapeHtml(version.operator || "-")}</span>
        </div>
        <p class="muted">${escapeHtml(version.version_file)}</p>
        <button type="button" class="secondary-button rule-rollback-btn" data-version-id="${escapeHtml(version.version_id)}">回滚到此版本</button>
      </article>
    `).join("");
  }

  els.analyzeBtn.addEventListener("click", async () => {
    try {
      await analyzeRules();
    } catch (err) {
      setStatus(err.message || String(err), "error");
    }
  });

  els.approveBtn.addEventListener("click", async () => {
    try {
      await approveRules();
    } catch (err) {
      setStatus(err.message || String(err), "error");
    }
  });

  els.refreshBtn?.addEventListener("click", async () => {
    try {
      await loadRuleManagement();
      setStatus("规则列表已刷新。", "success");
    } catch (err) {
      setStatus(err.message || String(err), "error");
    }
  });

  els.refreshVersionBtn?.addEventListener("click", async () => {
    try {
      await loadRuleManagement();
      setStatus("版本列表已刷新。", "success");
    } catch (err) {
      setStatus(err.message || String(err), "error");
    }
  });

  els.activeList?.addEventListener("click", async (event) => {
    const toggleBtn = event.target.closest(".rule-toggle-btn");
    const deleteBtn = event.target.closest(".rule-delete-btn");
    try {
      if (toggleBtn) {
        await setRuleEnabled(toggleBtn.dataset.ruleId, toggleBtn.dataset.enabled === "true");
      } else if (deleteBtn) {
        await deleteRule(deleteBtn.dataset.ruleId);
      }
    } catch (err) {
      setStatus(err.message || String(err), "error");
    }
  });

  els.versionList?.addEventListener("click", async (event) => {
    const rollbackBtn = event.target.closest(".rule-rollback-btn");
    if (!rollbackBtn) return;
    try {
      await rollbackRules(rollbackBtn.dataset.versionId);
    } catch (err) {
      setStatus(err.message || String(err), "error");
    }
  });

  loadRuleManagement().catch(() => {});
})();
