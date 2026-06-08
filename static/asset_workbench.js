(() => {
  const $ = (id) => document.getElementById(id);
  const state = {
    mode: sessionStorage.getItem("asset_workbench_mode") || "database",
    section: "task-center",
    assetType: "",
    assetCenterOpen: true,
    payload: null,
    selectedTaskId: "",
    selectedDetailIndex: 0,
    previewDetail: null,
    animateCounts: false,
  };

  const riskText = { high: "高风险", medium: "中风险", low: "低风险" };
  const assetTypeLabel = { data_table: "数据表", document: "文档", image: "图片", review_item: "单条/多条检测" };
  const sectionMeta = {
    "task-center": ["Review Tasks", "审查任务", "任务中心展示当前资产类型的审查任务；点击任务名称后，下方审查结果明细会同步更新。"],
    "review-rules": ["Rule Library", "审查规则", "展示系统当前内置的静态审查规则库。"],
    "risk-disposal": ["Risk Queue", "风险处置", "展示系统审查后仍未人工确认的高、中风险命中内容。"],
    "report-center": ["Reports", "报告中心", "按任务汇总已完成审查的报告、风险数量和处置建议。"],
    "system-admin": ["System", "系统管理", "查看当前工作台连接、目标路径和运行统计。"],
  };
  const modeMeta = {
    database: { subtitle: "数据库检测", defaultNewTask: ["database_asset", "mysql_table"] },
    server: { subtitle: "服务器检测", defaultNewTask: ["server_asset", "server_path"] },
  };
  const newTaskByAsset = {
    data_table: ["database_asset", "mysql_table"],
    document: ["server_asset", "server_path"],
    image: ["server_asset", "server_path"],
    review_item: ["server_asset", "single_review"],
  };

  function esc(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#039;");
  }

  function fmt(value) {
    const n = Number(value || 0);
    return Number.isFinite(n) ? n.toLocaleString("zh-CN") : "0";
  }

  function riskLabel(risk) {
    return riskText[risk] || risk || "-";
  }

  function typeLabel(type) {
    return assetTypeLabel[type] || type || "-";
  }

  function highlightText(text, matches = []) {
    const source = String(text || "");
    const terms = [...new Set(matches.map((item) => String(item?.text || "").trim()).filter(Boolean))]
      .sort((a, b) => b.length - a.length);
    if (!source || !terms.length) return esc(source || "暂无可展示上下文");
    const ranges = [];
    terms.forEach((term) => {
      let start = source.indexOf(term);
      while (start !== -1) {
        const end = start + term.length;
        if (!ranges.some((range) => start < range.end && end > range.start)) ranges.push({ start, end });
        start = source.indexOf(term, end);
      }
    });
    if (!ranges.length) return esc(source);
    ranges.sort((a, b) => a.start - b.start);
    let cursor = 0;
    let html = "";
    ranges.forEach((range) => {
      html += esc(source.slice(cursor, range.start));
      html += `<mark>${esc(source.slice(range.start, range.end))}</mark>`;
      cursor = range.end;
    });
    return html + esc(source.slice(cursor));
  }

  async function fetchWorkbench({ animate = false } = {}) {
    const resp = await fetch(`/api/asset-workbench?mode=${encodeURIComponent(state.mode)}&_=${Date.now()}`, { cache: "no-store" });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.detail || "资产工作台加载失败");
    state.payload = data;
    state.animateCounts = animate;
    if (!state.selectedTaskId || !filteredTasks(data.tasks || [], false).some((row) => row.id === state.selectedTaskId)) {
      const first = filteredTasks(data.tasks || [], false)[0] || data.latest_task || data.tasks?.[0];
      state.selectedTaskId = first?.id || "";
      state.selectedDetailIndex = 0;
    }
    state.previewDetail = null;
    render();
  }

  function selectedTask() {
    return (state.payload?.tasks || []).find((row) => row.id === state.selectedTaskId) || filteredTasks()[0] || null;
  }

  function selectedDetailRow() {
    const rows = selectedTask()?.detail_rows || [];
    return rows[Math.max(0, Math.min(state.selectedDetailIndex, rows.length - 1))] || null;
  }

  function syncModeControls() {
    document.querySelectorAll("[data-mode-choice]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.modeChoice === state.mode);
    });
    const subtitle = $("asset-mode-subtitle");
    if (subtitle) subtitle.textContent = modeMeta[state.mode].subtitle;
  }

  function syncNewTaskButton() {
    const btn = $("new-asset-task-btn");
    if (!btn) return;
    const reviewTask = state.mode === "database"
      ? ["database_asset", "single_review"]
      : ["server_asset", "single_review"];
    const [moduleName, taskType] = state.assetType === "review_item"
      ? reviewTask
      : newTaskByAsset[state.assetType] || modeMeta[state.mode].defaultNewTask;
    btn.dataset.newTaskModule = moduleName;
    btn.dataset.newTaskType = taskType;
  }

  function statItems() {
    const p = state.payload || {};
    if (state.mode === "database") {
      const s = p.stats || {};
      return [["数据库", s.database_count], ["数据表", s.table_count], ["字段数", s.field_count], ["记录数", s.row_count]];
    }
    const s = p.stats || {};
    return [["资源数", s.resource_count], ["文档", p.asset_types?.document?.count], ["图片", p.asset_types?.image?.count], ["风险", (s.high_count || 0) + (s.medium_count || 0)]];
  }

  function setCount(element, value, animate) {
    if (!element) return;
    const target = Math.max(0, Number(value || 0));
    if (element._countFrame) cancelAnimationFrame(element._countFrame);
    if (!animate || !Number.isFinite(target) || target === 0) {
      element.textContent = fmt(target);
      return;
    }
    const startedAt = performance.now();
    const duration = 700;
    const tick = (now) => {
      const progress = Math.min(1, (now - startedAt) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      element.textContent = fmt(Math.round(target * eased));
      if (progress < 1) element._countFrame = requestAnimationFrame(tick);
    };
    element.textContent = "0";
    element._countFrame = requestAnimationFrame(tick);
  }

  function renderStats(animate) {
    const grid = $("asset-stat-grid");
    if (grid) {
      grid.innerHTML = statItems().map(([label, value]) => `<article><strong data-count-value="${Number(value || 0)}">0</strong><span>${esc(label)}</span></article>`).join("");
      grid.querySelectorAll("[data-count-value]").forEach((node) => setCount(node, node.dataset.countValue, animate));
    }
    const status = $("asset-connection-status");
    const conn = state.payload?.connection;
    if (status) {
      status.textContent = conn ? conn.message : `目标路径：${state.payload?.file_asset_root || "/data1/BigPlatform/person_check"}`;
      status.dataset.tone = conn?.status === "error" ? "error" : "success";
    }
  }

  function renderSidebar(animate = false) {
    const assetTypes = state.payload?.asset_types || {};
    const total = Object.values(assetTypes).reduce((sum, item) => sum + Number(item.count || 0), 0);
    const centerCount = $("asset-center-count");
    setCount(centerCount, total, animate);
    const typePanel = $("asset-type-buttons");
    if (typePanel) typePanel.hidden = !state.assetCenterOpen;
    document.querySelectorAll("#asset-type-buttons [data-asset-type]").forEach((btn) => {
      const type = btn.dataset.assetType;
      const count = assetTypes[type]?.count || 0;
      btn.classList.toggle("is-active", state.assetType === type);
      const em = btn.querySelector("em");
      setCount(em, count, animate);
    });
    const navCounts = Object.fromEntries((state.payload?.nav_items || []).map((item) => [item.id, item.count]));
    document.querySelectorAll("[data-left-nav]").forEach((btn) => {
      const id = btn.dataset.leftNav;
      btn.classList.toggle("is-active", id === state.section);
      const em = btn.querySelector("em");
      setCount(em, navCounts[id] || 0, animate);
    });
  }

  function filteredTasks(rows = state.payload?.tasks || [], useControls = true) {
    const status = useControls && state.section === "task-center" ? $("asset-task-status-filter")?.value || "" : "";
    const type = useControls ? $("asset-type-filter")?.value || state.assetType : state.assetType;
    const keyword = useControls ? ($("asset-history-search")?.value || "").trim().toLowerCase() : "";
    return rows.filter((row) => {
      if (status && row.display_status !== status) return false;
      if (type && row.asset_type !== type) return false;
      if (!keyword) return true;
      return [row.title, row.task, row.summary, row.recommendation, row.asset_type_label, row.display_status, row.created_at, row.updated_at]
        .some((value) => String(value || "").toLowerCase().includes(keyword));
    });
  }

  function renderChrome() {
    const meta = sectionMeta[state.section] || sectionMeta["task-center"];
    const eyebrow = document.querySelector(".asset-topbar .eyebrow");
    if (eyebrow) eyebrow.textContent = meta[0];
    const title = $("workbench-title");
    if (title) title.textContent = meta[1];
    const desc = $("workbench-desc");
    if (desc) desc.textContent = meta[2];
    const filters = document.querySelector(".asset-filter-card");
    if (filters) filters.hidden = state.section !== "task-center";
  }

  function renderTasks() {
    const target = $("asset-history-list");
    const rows = filteredTasks();
    const count = $("asset-task-count");
    if (count) count.textContent = `${rows.length} 条`;
    if (!target) return;
    if (!rows.length) {
      target.innerHTML = '<p class="muted empty-state">暂无当前筛选下的审查任务。</p>';
      return;
    }
    target.innerHTML = `
      <table>
        <thead><tr><th>任务名称</th><th>资产类型</th><th>资产数量</th><th>命中数</th><th>状态</th><th>创建时间</th></tr></thead>
        <tbody>
          ${rows.map((row) => `<tr class="${row.id === state.selectedTaskId ? "is-selected" : ""}">
            <td><button type="button" class="task-name-button" data-task-id="${esc(row.id)}">${esc(row.title || row.task)}</button></td>
            <td>${esc(row.asset_type_label || "-")}</td>
            <td>${fmt(row.asset_count || 0)}</td>
            <td class="danger-text">${fmt(row.hit_count || 0)}</td>
            <td>${esc(row.display_status || "-")}</td>
            <td>${esc(String(row.created_at || row.updated_at || "").slice(0, 16))}</td>
          </tr>`).join("")}
        </tbody>
      </table>
    `;
  }

  function renderTaskDetail() {
    const box = $("asset-result-detail");
    const subtitle = $("result-detail-subtitle");
    const task = selectedTask();
    const rows = task?.detail_rows || [];
    if (subtitle) subtitle.textContent = task ? `当前任务：${task.title || task.task}` : "默认展示最新一条审查结果。";
    if (!box) return;
    if (!rows.length) {
      box.innerHTML = '<p class="muted empty-state">暂无审查结果明细。</p>';
      renderHitPanel(null);
      return;
    }
    const current = Math.max(0, Math.min(state.selectedDetailIndex, rows.length - 1));
    state.selectedDetailIndex = current;
    const hasDownloads = rows.some((item) => (item.downloads || []).length) || (task.downloads || []).length;
    box.innerHTML = `
      <table>
        <thead><tr><th>序号</th><th>资产名称</th><th>命中字段/内容</th><th>敏感类型</th><th>风险等级</th><th>命中规则</th><th>处理状态</th>${hasDownloads ? "<th>下载</th>" : ""}</tr></thead>
        <tbody>
          ${rows.slice(0, 30).map((item, index) => {
            const downloads = item.downloads?.length ? item.downloads : task.downloads || [];
            return `<tr class="${index === current ? "is-selected" : ""}" data-detail-index="${index}">
            <td>${index + 1}</td>
            <td>${esc(item.asset_name)}</td>
            <td>${esc(item.hit_value || item.hit_field)}</td>
            <td>${esc(item.sensitive_type)}</td>
            <td><span class="risk-badge ${esc(item.risk || "low")}">${esc(item.risk_label || riskLabel(item.risk))}</span></td>
            <td>${esc(item.rule)}</td>
            <td>${esc(item.status)}</td>
            ${hasDownloads ? `<td>${downloads.map((download) => `<a class="table-download-link" href="${esc(download.url)}" download>${esc(download.label || "下载掩码文件")}</a>`).join("") || "-"}</td>` : ""}
          </tr>`;
          }).join("")}
        </tbody>
      </table>
    `;
    renderHitPanel(rows[current]);
  }

  function renderRules() {
    const target = $("asset-history-list");
    const detail = $("asset-result-detail");
    const count = $("asset-task-count");
    const rules = state.payload?.rules || [];
    if (count) count.textContent = `${rules.length} 条`;
    if (target) {
      target.innerHTML = rules.length ? `
        <div class="workbench-card-list">
          ${rules.map((rule) => `<article class="workbench-info-card">
            <header><strong>${esc(rule.title || rule.rule_id)}</strong><span>${esc(rule.risk_level || "-")}</span></header>
            <p>${esc(rule.content || rule.basis || "暂无规则说明")}</p>
            <small>${esc(rule.category || "通用规则")} / ${esc((rule.trigger_entities || []).join("、") || "实体识别")}</small>
          </article>`).join("")}
        </div>
      ` : '<p class="muted empty-state">暂无静态审查规则。</p>';
    }
    if (detail) {
      detail.innerHTML = `
        <div class="workbench-summary-panel">
          <h3>静态规则库</h3>
          <p>当前展示系统内置审查规则，动态规则和自定义规则仍由规则管理模块维护。</p>
          <div class="mini-metric-grid">
            <article><strong>${fmt(rules.length)}</strong><span>规则数</span></article>
            <article><strong>${fmt(new Set(rules.map((rule) => rule.category || "通用")).size)}</strong><span>规则分类</span></article>
          </div>
        </div>
      `;
    }
    renderHitPanel(null);
  }

  function renderRisks() {
    const target = $("asset-history-list");
    const detail = $("asset-result-detail");
    const count = $("asset-task-count");
    const riskTasks = (state.payload?.tasks || []).filter((task) => (task.detail_rows || []).some((row) => ["high", "medium"].includes(row.risk)));
    if (riskTasks.length && !riskTasks.some((task) => task.id === state.selectedTaskId)) {
      state.selectedTaskId = riskTasks[0].id;
      state.selectedDetailIndex = 0;
    }
    const task = riskTasks.find((row) => row.id === state.selectedTaskId) || riskTasks[0] || null;
    const rows = (task?.detail_rows || []).filter((row) => ["high", "medium"].includes(row.risk));
    if (count) count.textContent = `${riskTasks.length} 个任务 / ${rows.length} 条明细`;
    if (target) {
      target.innerHTML = riskTasks.length ? `
        <table>
          <thead><tr><th>任务名称</th><th>资产类型</th><th>资产数量</th><th>命中数</th><th>状态</th><th>创建时间</th></tr></thead>
          <tbody>
            ${riskTasks.map((row) => `<tr class="${row.id === state.selectedTaskId ? "is-selected" : ""}">
              <td><button type="button" class="task-name-button" data-task-id="${esc(row.id)}">${esc(row.title || row.task)}</button></td>
              <td>${esc(row.asset_type_label || "-")}</td>
              <td>${fmt(row.asset_count || 0)}</td>
              <td class="danger-text">${fmt(row.hit_count || 0)}</td>
              <td>${esc(row.display_status || "-")}</td>
              <td>${esc(String(row.created_at || row.updated_at || "").slice(0, 16))}</td>
            </tr>`).join("")}
          </tbody>
        </table>
      ` : '<p class="muted empty-state">暂无包含高/中风险的任务。</p>';
    }
    if (detail) {
      const current = Math.max(0, Math.min(state.selectedDetailIndex, rows.length - 1));
      state.selectedDetailIndex = current;
      detail.innerHTML = rows.length ? `
        <table>
          <thead><tr><th>序号</th><th>资产名称</th><th>命中字段</th><th>敏感类型</th><th>风险等级</th><th>命中规则</th><th>处理状态</th><th>审查</th></tr></thead>
          <tbody>
            ${rows.slice(0, 40).map((item, index) => `<tr class="${index === current ? "is-selected" : ""}" data-risk-detail-index="${index}">
              <td>${index + 1}</td>
              <td>${esc(item.asset_name)}</td>
              <td>${esc(item.hit_field || item.hit_value)}</td>
              <td>${esc(item.sensitive_type)}</td>
              <td><span class="risk-badge ${esc(item.risk || "low")}">${esc(item.risk_label || riskLabel(item.risk))}</span></td>
              <td>${esc(item.rule)}</td>
              <td>${esc(item.status)}</td>
              <td><button type="button" class="risk-review-button" data-risk-review-id="${esc(item.id)}" ${item.reviewed || item.status === "已处理" ? "disabled" : ""}>${item.reviewed || item.status === "已处理" ? "已处理" : "审查"}</button></td>
            </tr>`).join("")}
          </tbody>
        </table>
      ` : '<p class="muted empty-state">当前任务暂无待处置风险明细。</p>';
      renderHitPanel(rows[current] || null);
    }
  }

  function renderReports() {
    const target = $("asset-history-list");
    const detail = $("asset-result-detail");
    const count = $("asset-task-count");
    const reports = state.payload?.reports || [];
    if (count) count.textContent = `${reports.length} 份`;
    if (target) {
      target.innerHTML = reports.length ? `
        <table>
          <thead><tr><th>报告任务</th><th>资产类型</th><th>资产数</th><th>命中数</th><th>高风险</th><th>中风险</th><th>更新时间</th><th>下载</th></tr></thead>
          <tbody>
            ${reports.map((report) => `<tr data-report-id="${esc(report.id)}">
              <td><button type="button" class="task-name-button" data-report-id="${esc(report.id)}">${esc(report.title)}</button></td>
              <td>${esc(report.asset_type_label || "-")}</td>
              <td>${fmt(report.asset_count)}</td>
              <td class="danger-text">${fmt(report.hit_count)}</td>
              <td>${fmt(report.high_count)}</td>
              <td>${fmt(report.medium_count)}</td>
              <td>${esc(String(report.updated_at || report.created_at || "").slice(0, 16))}</td>
              <td><a class="table-download-link" href="${esc(report.download_url)}" download>下载报告</a></td>
            </tr>`).join("")}
          </tbody>
        </table>
      ` : '<p class="muted empty-state">暂无已完成报告。</p>';
    }
    if (detail) detail.innerHTML = reports[0] ? reportDetail(reports[0]) : '<p class="muted empty-state">选择报告后查看摘要。</p>';
    renderHitPanel(null);
  }

  function renderSystem() {
    const target = $("asset-history-list");
    const detail = $("asset-result-detail");
    const stats = state.payload?.stats || {};
    const assetTypes = state.payload?.asset_types || {};
    if ($("asset-task-count")) $("asset-task-count").textContent = "运行信息";
    if (target) {
      target.innerHTML = `
        <div class="workbench-summary-panel">
          <h3>当前运行配置</h3>
          <dl class="system-info-list">
            <dt>检测模式</dt><dd>${esc(state.payload?.mode_label || "-")}</dd>
            <dt>数据库连接</dt><dd>${esc(state.payload?.connection?.message || "未连接数据库")}</dd>
            <dt>服务器路径</dt><dd>${esc(state.payload?.file_asset_root || "-")}</dd>
          </dl>
        </div>
      `;
    }
    if (detail) {
      detail.innerHTML = `
        <div class="mini-metric-grid">
          <article><strong>${fmt(stats.table_count || stats.resource_count || 0)}</strong><span>目标资产</span></article>
          <article><strong>${fmt(assetTypes.document?.count || 0)}</strong><span>文档</span></article>
          <article><strong>${fmt(assetTypes.image?.count || 0)}</strong><span>图片</span></article>
          <article><strong>${fmt(assetTypes.review_item?.count || 0)}</strong><span>单条/多条检测</span></article>
        </div>
      `;
    }
    renderHitPanel(null);
  }

  function detailDefinition(detailRow) {
    const sample = detailRow?.sample || detailRow || {};
    return `
      <dl class="hit-detail-box standalone-detail">
        <dt>命中字段</dt><dd>${esc(detailRow.hit_field || sample.field || "-")}</dd>
        <dt>所属资产</dt><dd>${esc(detailRow.asset_name || sample.asset || "-")}</dd>
        <dt>敏感类型</dt><dd>${esc(detailRow.sensitive_type || sample.sensitive_type || "-")}</dd>
        <dt>风险等级</dt><dd><span class="risk-badge ${esc(detailRow.risk || sample.risk || "low")}">${riskLabel(detailRow.risk || sample.risk)}</span></dd>
        <dt>命中规则</dt><dd>${esc(detailRow.rule || sample.rule || "-")}</dd>
        <dt>处理建议</dt><dd>${esc(detailRow.recommendation || "人工复核后处置。")}</dd>
        <dt>上下文</dt><dd>${esc(detailRow.context || sample.context || "-")}</dd>
        <dt>处理状态</dt><dd>${esc(detailRow.status || "待复核")}</dd>
      </dl>
    `;
  }

  function reportDetail(report) {
    return `
      <div class="workbench-summary-panel">
        <h3>${esc(report.title)}</h3>
        <p>${esc(report.summary || "该任务已完成审查。")}</p>
        <div class="mini-metric-grid">
          <article><strong>${fmt(report.asset_count)}</strong><span>资产数</span></article>
          <article><strong>${fmt(report.hit_count)}</strong><span>命中数</span></article>
          <article><strong>${fmt(report.high_count)}</strong><span>高风险</span></article>
          <article><strong>${fmt(report.medium_count)}</strong><span>中风险</span></article>
        </div>
        <p class="report-advice">${esc(report.recommendation || "按命中明细完成处置。")}</p>
        <a class="report-download-button" href="${esc(report.download_url)}" download>下载完整任务报告</a>
      </div>
    `;
  }

  function renderHitPanel(detailRow) {
    const list = $("hit-example-list");
    const box = $("hit-detail-box");
    const sample = detailRow?.sample || null;
    if (!sample) {
      if (list) list.innerHTML = '<p class="muted empty-state">点击审查结果明细后显示命中样例。</p>';
      if (box) box.innerHTML = '<p class="muted empty-state">暂无命中详情。</p>';
      return;
    }
    if (list) {
      list.innerHTML = `
        <article class="hit-example-document">
          <p>资产：<strong>${esc(sample.asset)}</strong></p>
          <p class="context-line">${highlightText(sample.source_text || sample.context || sample.value, sample.matches || [])}</p>
        </article>
      `;
    }
    if (box) box.innerHTML = detailDefinition({ ...detailRow, ...sample, sample });
  }

  function renderMainSection() {
    const title = document.querySelector(".asset-task-table-card .section-title-row h2");
    const hint = document.querySelector(".asset-task-table-card .section-title-row .muted");
    const detailTitle = document.querySelector(".asset-result-card .section-title-row h2");
    if (title) title.textContent = sectionMeta[state.section]?.[1] || "任务中心";
    if (hint) hint.textContent = state.section === "task-center" ? "点击任务名称查看最新一条审查结果明细。" : sectionMeta[state.section]?.[2] || "";
    if (detailTitle) detailTitle.textContent = state.section === "task-center" ? "审查结果明细" : "详情";
    renderChrome();
    if (state.section === "review-rules") return renderRules();
    if (state.section === "risk-disposal") return renderRisks();
    if (state.section === "report-center") return renderReports();
    if (state.section === "system-admin") return renderSystem();
    renderTasks();
    renderTaskDetail();
  }

  function render() {
    const animate = state.animateCounts;
    state.animateCounts = false;
    syncModeControls();
    syncNewTaskButton();
    renderStats(animate);
    renderSidebar(animate);
    renderMainSection();
  }

  function openWorkbench(mode) {
    state.mode = mode;
    state.section = "task-center";
    state.assetType = "";
    state.selectedTaskId = "";
    state.selectedDetailIndex = 0;
    state.previewDetail = null;
    const filter = $("asset-type-filter");
    if (filter) filter.value = "";
    sessionStorage.setItem("asset_workbench_mode", mode);
    if (location.hash !== "#asset-workbench") location.hash = "asset-workbench";
    fetchWorkbench({ animate: true }).catch(showLoadError);
  }

  function showLoadError(err) {
    const status = $("asset-connection-status");
    if (status) {
      status.textContent = err.message || String(err);
      status.dataset.tone = "error";
    }
  }

  async function refreshUpdatedTask(event) {
    const detail = event?.detail || {};
    if (detail.mode && detail.mode !== state.mode) return;
    if (location.hash !== "#asset-workbench") return;
    state.section = "task-center";
    state.assetType = "";
    state.selectedTaskId = detail.taskId || state.selectedTaskId;
    state.selectedDetailIndex = 0;
    const statusFilter = $("asset-task-status-filter");
    const typeFilter = $("asset-type-filter");
    if (statusFilter) statusFilter.value = "";
    if (typeFilter) typeFilter.value = "";
    await fetchWorkbench();
  }

  async function reviewRisk(riskId) {
    if (!riskId) return;
    const resp = await fetch(`/api/asset-workbench/risks/${encodeURIComponent(riskId)}/review`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "人工审查", note: "前端风险处置确认" }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.detail || "风险审查失败");
    state.section = "risk-disposal";
    await fetchWorkbench();
    render();
  }

  function bind() {
    document.querySelectorAll("[data-mode-choice]").forEach((btn) => btn.addEventListener("click", () => openWorkbench(btn.dataset.modeChoice || "database")));
    $("back-to-mode-btn")?.addEventListener("click", () => { location.hash = "home"; });
    $("asset-refresh-btn")?.addEventListener("click", () => fetchWorkbench({ animate: true }).catch(showLoadError));
    $("asset-task-status-filter")?.addEventListener("change", render);
    $("asset-type-filter")?.addEventListener("change", (event) => {
      state.assetType = event.target.value || "";
      state.selectedTaskId = filteredTasks()[0]?.id || "";
      state.selectedDetailIndex = 0;
      state.section = "task-center";
      render();
    });
    $("asset-history-search")?.addEventListener("input", render);
    document.querySelectorAll("[data-history-refresh]").forEach((btn) => btn.addEventListener("click", () => fetchWorkbench().catch(showLoadError)));
    $("asset-history-list")?.addEventListener("click", (event) => {
      const taskBtn = event.target.closest("[data-task-id]");
      if (taskBtn) {
        state.selectedTaskId = taskBtn.dataset.taskId || "";
        state.selectedDetailIndex = 0;
        state.previewDetail = null;
        render();
        return;
      }
      const reviewBtn = event.target.closest("[data-review-risk]");
      if (reviewBtn) reviewRisk(reviewBtn.dataset.reviewRisk).catch(showLoadError);
      const reportBtn = event.target.closest("[data-report-id]");
      if (reportBtn) {
        const report = (state.payload?.reports || []).find((item) => item.id === reportBtn.dataset.reportId);
        const detail = $("asset-result-detail");
        if (report && detail) detail.innerHTML = reportDetail(report);
      }
    });
    $("asset-result-detail")?.addEventListener("click", (event) => {
      const reviewBtn = event.target.closest("[data-risk-review-id]");
      if (reviewBtn) {
        event.stopPropagation();
        reviewRisk(reviewBtn.dataset.riskReviewId).catch(showLoadError);
        return;
      }
      const riskRow = event.target.closest("[data-risk-detail-index]");
      if (riskRow) {
        state.selectedDetailIndex = Number(riskRow.dataset.riskDetailIndex || 0);
        renderRisks();
        return;
      }
      const row = event.target.closest("[data-detail-index]");
      if (!row) return;
      state.selectedDetailIndex = Number(row.dataset.detailIndex || 0);
      renderTaskDetail();
    });
    $("asset-type-buttons")?.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-asset-type]");
      if (!btn) return;
      state.assetType = btn.dataset.assetType || "";
      state.section = "task-center";
      const filter = $("asset-type-filter");
      if (filter) filter.value = state.assetType;
      state.selectedTaskId = filteredTasks()[0]?.id || "";
      state.selectedDetailIndex = 0;
      state.previewDetail = null;
      render();
    });
    document.querySelector("[data-left-nav='asset-center']")?.addEventListener("click", () => {
      state.assetCenterOpen = !state.assetCenterOpen;
      renderSidebar();
    });
    document.querySelectorAll("[data-left-nav]").forEach((btn) => {
      if (btn.dataset.leftNav === "asset-center") return;
      btn.addEventListener("click", () => {
        state.section = btn.dataset.leftNav || "task-center";
        state.previewDetail = null;
        render();
      });
    });
    document.querySelectorAll("[data-asset-drawer-close]").forEach((node) => node.addEventListener("click", () => { const drawer = $("asset-drawer"); if (drawer) drawer.hidden = true; }));
    window.addEventListener("person-check:task-updated", (event) => {
      refreshUpdatedTask(event).catch(showLoadError);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bind();
    syncModeControls();
    if (location.hash === "#asset-workbench") fetchWorkbench({ animate: true }).catch(showLoadError);
    window.setInterval(() => {
      if (location.hash === "#asset-workbench") fetchWorkbench().catch(() => {});
    }, 6000);
  });
})();
