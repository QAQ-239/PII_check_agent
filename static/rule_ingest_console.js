(() => {
  const $ = (id) => document.getElementById(id);
  const els = {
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

  if (!els.activeList && !els.versionList && !els.drafts) return;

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

  async function requestJson(url, options = {}) {
    const resp = await fetch(url, options);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || data.error || "Request failed");
    }
    return data;
  }

  async function setRuleEnabled(ruleId, enabled) {
    const data = await requestJson(`/api/rule-ingest/rules/${encodeURIComponent(ruleId)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled, operator: "web_user" }),
    });
    setStatus(enabled ? `已启用规则：${ruleId}` : `已禁用规则：${ruleId}`, "success");
    window.PiiInsights?.syncBackendHistory?.();
    await loadRuleManagement();
    return data;
  }

  async function loadRuleManagement() {
    const data = await requestJson("/api/rule-ingest/rules");
    renderRuleOverview(data);
    renderActiveRules(data.rules || []);
    renderVersions(data.versions || []);
    return data;
  }

  async function approveRules() {
    if (!currentDrafts.length) {
      throw new Error("没有可写入的规则草案");
    }
    const data = await requestJson("/api/rule-ingest/approve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        analysis_id: currentAnalysisId,
        drafts: currentDrafts,
        operator: "web_user",
      }),
    });
    currentDrafts = [];
    currentAnalysisId = null;
    if (els.approveBtn) els.approveBtn.disabled = true;
    if (els.drafts) els.drafts.innerHTML = '<p class="muted empty-state">草案已确认写入动态规则库。</p>';
    window.PiiInsights?.syncBackendHistory?.();
    setStatus(`已写入 ${data.approved_count ?? 0} 条动态规则。`, "success");
    await loadRuleManagement();
  }

  async function deleteRule(ruleId) {
    await requestJson(`/api/rule-ingest/rules/${encodeURIComponent(ruleId)}`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ operator: "web_user" }),
    });
    setStatus(`已删除规则：${ruleId}`, "success");
    window.PiiInsights?.syncBackendHistory?.();
    await loadRuleManagement();
  }

  async function rollbackRules(versionId) {
    await requestJson("/api/rule-ingest/rollback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ version_id: versionId, operator: "web_user" }),
    });
    setStatus(`已回滚到版本：${versionId}`, "success");
    window.PiiInsights?.syncBackendHistory?.();
    await loadRuleManagement();
  }


  function renderDrafts(data) {
    currentAnalysisId = data.analysis_id;
    currentDrafts = data.drafts || [];
    if (els.warnings) {
      const warnings = data.warnings || [];
      els.warnings.innerHTML = warnings.length
        ? warnings.map((item) => `<li>${escapeHtml(item)}</li>`).join("")
        : '<li class="muted empty-state">没有解析警告。</li>';
    }
    if (!els.drafts) return;
    if (!currentDrafts.length) {
      els.drafts.innerHTML = '<p class="muted empty-state">没有生成规则草案，请补充更明确的规则话术。</p>';
      if (els.approveBtn) els.approveBtn.disabled = true;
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
    if (els.approveBtn) els.approveBtn.disabled = false;
    setStatus(`已生成 ${currentDrafts.length} 条待确认草案：${data.analysis_id}`, "success");
  }

  function renderRuleOverview(data) {
    if (!els.summary) return;
    const rules = data.rules || [];
    const versions = data.versions || [];
    const enabled = rules.filter((rule) => rule.enabled !== false).length;
    const disabled = Math.max(0, rules.length - enabled);
    const latest = versions[0];
    const rollbackCount = versions.filter((version) => String(version.operation || "").includes("rollback")).length;
    els.summary.innerHTML = `
      <div class="stat-card"><span>动态规则</span><strong>${rules.length}</strong></div>
      <div class="stat-card"><span>启用 / 禁用</span><strong>${enabled} / ${disabled}</strong></div>
      <div class="stat-card"><span>版本快照</span><strong>${versions.length}</strong></div>
      <div class="stat-card"><span>回滚记录</span><strong>${rollbackCount}</strong></div>
      <div class="chart-card stat-wide"><h4>动态库状态</h4><div class="bar-list"><div class="bar-row ok"><span>启用</span><i style="--bar:${rules.length ? Math.round((enabled / rules.length) * 100) : 0}%"></i><em>${enabled}</em></div><div class="bar-row warn"><span>禁用</span><i style="--bar:${rules.length ? Math.round((disabled / rules.length) * 100) : 0}%"></i><em>${disabled}</em></div></div></div>
      <div class="report-box stat-wide"><h4>动态库更新状态</h4><p>${latest ? `最近版本：${escapeHtml(latest.version_id)}，操作：${escapeHtml(latest.operation)}，规则数：${escapeHtml(latest.rule_count)}。` : "暂无版本快照。"}</p><ul><li>规则草案由“新建规则任务”生成，确认入库、启停、删除和回滚均在本页留痕。</li></ul></div>
    `;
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

  els.approveBtn?.addEventListener("click", async () => {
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

  window.RuleIngestConsole = {
    setDrafts(data) {
      renderDrafts(data || {});
      loadRuleManagement().catch(() => {});
    },
  };

  loadRuleManagement().catch(() => {});
})();
