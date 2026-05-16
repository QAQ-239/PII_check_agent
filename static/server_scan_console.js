(() => {
  const $ = (id) => document.getElementById(id);
  const els = {
    mode: $("scan-mode"),
    localPanel: $("scan-local-panel"),
    remotePanel: $("scan-remote-panel"),
    rootPath: $("scan-root-path"),
    host: $("scan-host"),
    port: $("scan-port"),
    username: $("scan-username"),
    password: $("scan-password"),
    remoteRootPath: $("scan-remote-root-path"),
    strictLevel: $("scan-strict-level"),
    engine: $("scan-engine"),
    maxFiles: $("scan-max-files"),
    recursive: $("scan-recursive"),
    useLlm: $("scan-use-llm"),
    enableOcr: $("scan-enable-ocr"),
    writeReport: $("scan-write-report"),
    dimensionsWrap: $("scan-dimensions"),
    runBtn: $("scan-run-btn"),
    status: $("scan-status"),
    summary: $("scan-summary"),
    dimensionsEcho: $("scan-dimensions-echo"),
    resources: $("scan-resources"),
    errors: $("scan-errors"),
  };
  const dimensionLabelMap = {
    identity: "身份类",
    contact: "联系类",
    financial: "金融类",
    credentials: "凭证类",
    transaction: "交易类",
  };

  if (!els.mode) return;

  function selectedDimensions() {
    return [...els.dimensionsWrap.querySelectorAll('input[type="checkbox"]:checked')].map((node) => node.value);
  }

  function setStatus(message, tone = "info") {
    els.status.textContent = message;
    els.status.dataset.tone = tone;
  }

  function refreshMode() {
    const isRemote = els.mode.value === "remote";
    els.remotePanel.classList.toggle("hidden", !isRemote);
    els.localPanel.classList.toggle("hidden", isRemote);
  }

  function buildPayload() {
    const payload = {
      recursive: !!els.recursive.checked,
      max_files: Number(els.maxFiles.value || 200),
      strict_level: els.strictLevel.value,
      detection_engine: els.engine.value,
      structured_use_llm: !!els.useLlm.checked,
      enable_ocr: !!els.enableOcr.checked,
      write_report: !!els.writeReport.checked,
      dimensions: selectedDimensions(),
    };

    if (els.mode.value === "remote") {
      payload.remote_server = {
        host: els.host.value.trim(),
        port: Number(els.port.value || 22),
        username: els.username.value.trim(),
        password: els.password.value,
        root_path: els.remoteRootPath.value.trim(),
      };
    } else {
      payload.root_path = els.rootPath.value.trim();
    }
    return payload;
  }

  async function post(url, payload) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || data.error || "Request failed");
    }
    return data;
  }

  function renderSummary(data) {
    const summary = data.summary || {};
    els.summary.innerHTML = `
      <div class="stat-card"><span>资源数</span><strong>${summary.scanned_resources ?? 0}</strong></div>
      <div class="stat-card"><span>高 / 中 / 低</span><strong>${summary.high_risk ?? 0} / ${summary.medium_risk ?? 0} / ${summary.low_risk ?? 0}</strong></div>
      <div class="stat-card"><span>处置统计</span><strong>阻断:${summary.block_count ?? 0} / 复核:${summary.review_count ?? 0} / 通过:${summary.pass_count ?? 0}</strong></div>
      <div class="chart-card stat-wide"><h4>资源风险分布</h4><div class="chart-pie" data-high="${summary.high_risk ?? 0}" data-medium="${summary.medium_risk ?? 0}" data-low="${summary.low_risk ?? 0}"></div></div>
      <div class="report-box stat-wide"><h4>服务器扫描报文</h4><p>本次共扫描 <strong>${summary.scanned_resources ?? 0}</strong> 个资源，发现高风险 <strong>${summary.high_risk ?? 0}</strong> 个。</p><ul><li>最终建议：${(summary.high_risk ?? 0) > 0 ? '优先过滤或隔离高风险资源，输出前进行脱敏和审批。' : (summary.medium_risk ?? 0) > 0 ? '复核中风险资源，确认业务必要性后放行。' : '未发现高风险资源，可保留报告后放行。'}</li></ul></div>
    `;
    window.PiiInsights?.renderAllPies(els.summary);
    els.dimensionsEcho.textContent = (data.requested_dimensions || [])
      .map((item) => dimensionLabelMap[item] || item)
      .join("、") || "全部";
  }

  function renderResources(data) {
    const resources = data.resources || [];
    if (!resources.length) {
      els.resources.innerHTML = '<p class="muted empty-state">没有扫描到任何资源。</p>';
      return;
    }
    els.resources.innerHTML = resources.map((item) => `
      <article class="resource-card">
        <div class="resource-top">
          <strong>${item.resource_type}</strong>
          <span>${item.risk_level} / ${item.decision}</span>
        </div>
        <p class="resource-id">${item.resource_id}</p>
        <p class="muted">${item.summary}</p>
        <ul class="finding-list compact-list">
          ${(item.reasons || []).map((reason) => `<li>${reason}</li>`).join("")}
        </ul>
      </article>
    `).join("");
  }

  function renderErrors(data) {
    const errors = data.errors || [];
    if (!errors.length) {
      els.errors.innerHTML = '<li class="muted empty-state">没有错误。</li>';
      return;
    }
    els.errors.innerHTML = errors.map((item) => `
      <li><strong>${item.source_kind}</strong> ${item.resource_id}<br><span class="muted">${item.error}</span></li>
    `).join("");
  }

  async function runScan() {
    setStatus("正在执行服务器扫描...");
    const data = await post("/api/server-scan/run", buildPayload());
    renderSummary(data);
    renderResources(data);
    renderErrors(data);
    const s = data.summary || {};
    const reportText = (s.high_risk || 0) > 0
      ? '优先过滤或隔离高风险资源，输出前进行脱敏和审批。'
      : (s.medium_risk || 0) > 0
        ? '复核中风险资源，确认业务必要性后放行。'
        : '未发现高风险资源，可保留报告后放行。';
    window.PiiInsights?.addHistory({
      task: '服务器扫描',
      title: data.report_id,
      risk: (s.high_risk || 0) > 0 ? 'high' : (s.medium_risk || 0) > 0 ? 'medium' : 'low',
      decision: (s.high_risk || 0) > 0 ? 'review' : 'pass',
      summary: `扫描资源 ${s.scanned_resources || 0}，高/中/低 ${s.high_risk || 0}/${s.medium_risk || 0}/${s.low_risk || 0}`,
      recommendation: reportText,
      persist: false,
      detail: {
        report: reportText,
        metrics: [
          { label: '报告ID', value: data.report_id },
          { label: '扫描资源', value: s.scanned_resources || 0 },
          { label: '高/中/低', value: `${s.high_risk || 0}/${s.medium_risk || 0}/${s.low_risk || 0}` },
          { label: '错误数', value: s.error_count || 0 },
        ],
        items: (data.resources || []).slice(0, 20).map((item) => `${item.resource_type}：${item.risk_level} / ${item.decision} / ${item.resource_id}`),
        raw: data,
      },
    });
    setStatus(`扫描完成：${data.report_id}`, "success");
  }

  els.mode.addEventListener("change", refreshMode);
  els.runBtn.addEventListener("click", async () => {
    try {
      await runScan();
    } catch (err) {
      setStatus(err.message || String(err), "error");
    }
  });

  refreshMode();
})();
