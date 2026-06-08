(() => {
  const HISTORY_KEY = 'pii_security_check_history_v1';
  const MAX_HISTORY = 120;
  const riskText = { high: '高风险', medium: '中风险', low: '低风险' };
  let reportOverlay = null;
  const riskClass = { high: 'danger', medium: 'warn', low: 'ok' };
  const moduleTargets = [
    { tasks: ['单条审核', '文档审核', '多条审核', '批量审核', '结构化审核'], containerId: 'review-history-list', searchId: 'review-history-search', label: '审核检测' },
    { tasks: ['数据库扫描', '服务器扫描', '传输监控'], containerId: 'asset-history-list-legacy', searchId: 'asset-history-search', label: '资产扫描' },
    { tasks: ['规则解析', '规则入库'], containerId: 'rule-history-list', searchId: 'rule-history-search', label: '规则导入' },
  ];

  function escapeHtml(value) {
    return String(value ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#039;');
  }

  function readHistory() {
    try {
      const rows = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
      return Array.isArray(rows) ? rows : [];
    } catch (_) {
      return [];
    }
  }

  function writeHistory(rows) {
    const trimmed = rows.slice(0, MAX_HISTORY);
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(trimmed));
    } catch (_) {
      const compact = trimmed.slice(0, 40).map((row) => ({
        ...row,
        detail: row.detail ? { ...row.detail, raw: undefined } : null,
      }));
      localStorage.setItem(HISTORY_KEY, JSON.stringify(compact));
    }
  }

  function postBackendHistory(row) {
    fetch('/api/history', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(row),
    }).catch(() => {});
  }

  function historySortTime(row) {
    return String(row.updated_at || row.created_at || '');
  }

  function mergeHistoryRows(serverRows, localRows) {
    const byId = new Map();
    [...localRows, ...serverRows].forEach((row) => {
      const id = row.id || [row.task, row.title, row.created_at].join('|');
      const prev = byId.get(id) || {};
      byId.set(id, { ...prev, ...row, id });
    });
    return [...byId.values()].sort((a, b) => historySortTime(b).localeCompare(historySortTime(a)));
  }

  async function syncBackendHistory() {
    const localRows = readHistory();
    try {
      const resp = await fetch(`/api/history?limit=200&_=${Date.now()}`, { cache: 'no-store' });
      const data = await resp.json();
      if (!resp.ok || !Array.isArray(data.rows)) {
        renderHistory();
        renderModuleHistories();
        return;
      }
      if (!data.rows.length && localRows.length) {
        renderHistory();
        renderModuleHistories();
        return;
      }
      writeHistory(mergeHistoryRows(data.rows, localRows));
      renderHistory();
      renderModuleHistories();
      renderAllPies();
    } catch (_) {
      renderHistory();
      renderModuleHistories();
    }
  }

  function recommendationFor(risk, decision) {
    if (risk === 'high' || decision === 'block') return '建议过滤或阻断原始输出，先完成脱敏、最小化和审批。';
    if (risk === 'medium' || decision === 'review') return '建议进入人工复核，确认业务必要性和接收范围后再放行。';
    return '未发现明显高风险内容，可放行并保留审计记录。';
  }

  function addHistory(item) {
    if (!item) return;
    const now = new Date();
    const row = {
      id: item.id || `${now.toISOString()}_${Math.random().toString(16).slice(2)}`,
      created_at: item.created_at || now.toLocaleString('zh-CN', { hour12: false }),
      task: item.task || '运行任务',
      title: item.title || '未命名任务',
      risk: item.risk || 'low',
      decision: item.decision || 'pass',
      summary: item.summary || '',
      recommendation: item.recommendation || recommendationFor(item.risk, item.decision),
      detail: item.detail || null,
    };
    const rows = readHistory().filter((old) => old.id !== row.id);
    rows.unshift(row);
    writeHistory(rows);
    if (item.persist !== false) postBackendHistory(row);
    renderHistory();
    renderModuleHistories();
  }

  function collectSeeds() {
    // History is owned by backend task endpoints. Frontend no longer creates
    // report rows from DOM seeds, because report data must come from backend.
  }

  function renderPieElement(el, counts) {
    if (!el) return;
    const high = Number(counts?.high ?? el.dataset.high ?? 0);
    const medium = Number(counts?.medium ?? el.dataset.medium ?? 0);
    const low = Number(counts?.low ?? el.dataset.low ?? 0);
    const rawTotal = high + medium + low;
    const total = Math.max(rawTotal, 1);
    const highPct = (high / total) * 100;
    const medPct = (medium / total) * 100;
    el.style.setProperty('--high', `${highPct}%`);
    el.style.setProperty('--medium', `${highPct + medPct}%`);
    el.classList.toggle('is-empty', rawTotal === 0);
    el.innerHTML = `<strong>${rawTotal}</strong><span>总量</span><small><b class="danger-dot"></b>高 ${high} <b class="warn-dot"></b>中 ${medium} <b class="ok-dot"></b>低 ${low}</small>`;
  }

  function renderAllPies(root = document) {
    root.querySelectorAll('.chart-pie').forEach((el) => renderPieElement(el));
  }

  function backendScore(row) {
    const value = row.score ?? row.detail?.score ?? row.detail?.report_score;
    const score = Number(value);
    return Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : null;
  }

  function backendEnvironment(row) {
    const env = row.environment ?? row.detail?.environment;
    return env && typeof env === 'object' ? env : null;
  }

  function backendRiskCounts(row) {
    const counts = row.risk_counts ?? row.detail?.risk_counts;
    if (!counts || typeof counts !== 'object') return null;
    const high = Number(counts.high ?? 0);
    const medium = Number(counts.medium ?? 0);
    const low = Number(counts.low ?? 0);
    if (![high, medium, low].every(Number.isFinite)) return null;
    return { high, medium, low };
  }

  function downloadLinksHtml(downloads) {
    const rows = (Array.isArray(downloads) ? downloads : []).filter((item) => item && item.url);
    if (!rows.length) return '';
    return `<div class="report-downloads"><strong>掩码/脱敏结果：</strong>${rows.map((item) => `<a href="${escapeHtml(item.url)}" download>${escapeHtml(item.label || '下载文件')}</a>`).join('')}</div>`;
  }

  function dimensionRadarHtml(items) {
    const rows = (Array.isArray(items) ? items : []).filter((item) => item && item.label).slice(0, 6);
    if (!rows.length) return '<p class="muted empty-state">后端未返回检测维度命中次数，无法绘制。</p>';
    const size = 230;
    const center = 115;
    const maxRadius = 74;
    const maxCount = Math.max(...rows.map((item) => Number(item.count || 0)), 1);
    const pointFor = (index, count = maxCount) => {
      const angle = -Math.PI / 2 + (Math.PI * 2 * index) / rows.length;
      const radius = maxRadius * (Number(count || 0) / maxCount);
      return [center + Math.cos(angle) * radius, center + Math.sin(angle) * radius];
    };
    const ringFor = (ratio) => rows.map((_, index) => {
      const angle = -Math.PI / 2 + (Math.PI * 2 * index) / rows.length;
      const radius = maxRadius * ratio;
      return [center + Math.cos(angle) * radius, center + Math.sin(angle) * radius];
    });
    const poly = (pts, cls) => `<polygon class="${cls}" points="${pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ')}"></polygon>`;
    const outer = ringFor(1);
    const data = rows.map((item, index) => pointFor(index, item.count));
    const axes = outer.map(([x, y]) => `<line x1="${center}" y1="${center}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}"></line>`).join('');
    const labels = rows.map((item, index) => {
      const [x, y] = ringFor(1.2)[index];
      return `<span style="--x:${x}px;--y:${y}px"><b>${escapeHtml(item.label)}</b><em>${escapeHtml(item.count || 0)}次</em></span>`;
    }).join('');
    return `
      <div class="dimension-radar-wrap">
        <svg class="dimension-radar" viewBox="0 0 ${size} ${size}" role="img" aria-label="检测维度命中次数雷达图">
          <g class="dimension-radar-grid">${poly(outer, 'dimension-radar-ring')}${poly(ringFor(0.66), 'dimension-radar-ring')}${poly(ringFor(0.33), 'dimension-radar-ring')}${axes}</g>
          ${poly(data, 'dimension-radar-data')}
          <polyline class="dimension-radar-stroke" points="${data.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ')} ${data.length ? `${data[0][0].toFixed(1)},${data[0][1].toFixed(1)}` : ''}"></polyline>
          ${data.map(([x, y]) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.5"></circle>`).join('')}
        </svg>
        <div class="dimension-radar-labels">${labels}</div>
      </div>
      <p class="muted mini-note">雷达半径按本次各检测维度的真实命中次数归一化，标签保留原始次数。</p>
    `;
  }

  function missingBackendFieldsHtml(fields) {
    return `
      <div class="report-box compact-report missing-data-box">
        <strong>后端未返回以下报告字段：</strong>
        <ul>${fields.map((field) => `<li>${escapeHtml(field)}</li>`).join('')}</ul>
      </div>
    `;
  }

  function riskCounts(rows) {
    return rows.reduce((acc, row) => {
      acc[row.risk] = (acc[row.risk] || 0) + 1;
      return acc;
    }, { high: 0, medium: 0, low: 0 });
  }

  function normalizeBasisName(value) {
    const text = String(value || '').trim();
    if (!text) return '';
    const bracket = text.match(/《[^》]+》/);
    if (bracket) return bracket[0];
    const known = ['个人信息保护法', '网络安全法', '数据安全法', '民法典'];
    const hit = known.find((name) => text.includes(name));
    return hit ? `《${hit}》` : text.split(/[：:｜|;；,，]/)[0].trim();
  }

  function basisLines(ruleCounts, fallbackText = '') {
    const bases = Object.keys(ruleCounts || {}).map(normalizeBasisName).filter(Boolean);
    if (!bases.length && fallbackText) {
      const matches = String(fallbackText).match(/《[^》]+》|个人信息保护法|网络安全法|数据安全法|民法典/g) || [];
      bases.push(...matches.map(normalizeBasisName));
    }
    return [...new Set(bases)].slice(0, 10);
  }

  function riskBadgeHtml(level) {
    const normalized = level || 'low';
    return `<span class="risk-badge ${riskClass[normalized] || ''}">${escapeHtml(riskText[normalized] || normalized || '通过')}</span>`;
  }

  function sampleText(sample) {
    return sample?.text_fragment || sample?.value_preview || sample?.reason || '命中内容未返回';
  }

  function updateHistoryBoard(containerId, rows) {
    const board = document.querySelector(`[data-history-board="${containerId}"]`);
    if (!board) return;
    const counts = riskCounts(rows);
    const latest = rows[0]?.created_at || '-';
    const set = (selector, value) => {
      const node = board.querySelector(selector);
      if (node) node.textContent = value;
    };
    set('[data-history-total]', rows.length);
    set('[data-history-high]', counts.high || 0);
    set('[data-history-medium]', counts.medium || 0);
    set('[data-history-latest]', latest === '-' ? '-' : String(latest).slice(0, 16));
  }

  function reportDetailHtml(row) {
    const detail = row.detail || {};
    const report = detail.report || row.recommendation || '暂无建议。';
    const reason = detail.reason || detail.filter_reason || detail.report || row.summary || '后端未返回过滤依据。';
    const metrics = detail.metrics || [];
    const items = detail.items || [];
    const ruleCounts = detail.rule_hit_counts || {};
    const samples = detail.finding_samples || [];
    const resourceDetails = detail.resource_details || [];
    const raw = null;
    const downloads = detail.downloads || [];
    const visuals = detail.visuals || {};
    const score = backendScore(row);
    const env = backendEnvironment(row);
    const counts = backendRiskCounts(row);
    const missingFields = [];
    if (score === null) missingFields.push('score / detail.score：真实综合评分');
    if (!env) missingFields.push('environment / detail.environment：操作系统、CPU、GPU、内存、硬盘等环境信息');
    if (!counts) missingFields.push('risk_counts / detail.risk_counts：高/中/低风险数量，用于图表展示');
    const envEntries = env ? Object.entries(env).filter(([, value]) => value !== undefined && value !== null && value !== '') : [];
    const totalCount = counts ? counts.high + counts.medium + counts.low : 0;
    const highPct = counts && totalCount ? Math.round((counts.high / totalCount) * 100) : 0;
    const medPct = counts && totalCount ? Math.round((counts.medium / totalCount) * 100) : 0;
    const isReviewTask = ['单条审核', '文档审核', '批量审核'].includes(row.task);
    const isAssetTask = ['数据库扫描', '服务器扫描'].includes(row.task);
    return `
      <div class="history-detail report-detail" hidden>
        <div class="report-title-row">
          <div class="report-score-ring ${score === null ? 'is-missing' : ''}" style="--score:${score ?? 0}%"><strong>${score === null ? '--' : score}</strong><span>${score === null ? '未返回' : '分'}</span></div>
          <div>
            <p class="eyebrow">检测报告</p>
            <h3>${escapeHtml(row.title)}</h3>
            <p class="muted">任务名称：${escapeHtml(row.title)} · 检测时间：${escapeHtml(row.created_at || '-')}</p>
          </div>
        </div>
        ${envEntries.length ? `<div class="report-env-grid">${envEntries.map(([k, v]) => `<span><b>${escapeHtml(k)}</b>${escapeHtml(v)}</span>`).join('')}</div>` : ''}
        <div class="report-stat-grid">
          <article><span>任务状态</span><strong>${escapeHtml(row.status || detail.status || '后端未返回')}</strong></article>
          <article><span>综合风险评分</span><strong>${score === null ? '后端未返回' : `${score}/100`}</strong></article>
          <article><span>处置建议</span><strong>${escapeHtml(row.decision || '-')}</strong></article>
          <article><span>摘要</span><strong>${escapeHtml(row.summary || '-')}</strong></article>
        </div>
        <div class="report-visual-grid">
          <div class="chart-card">
            <h4>命中字段风险分布</h4>
            ${counts ? `<div class="bar-list"><div class="bar-row danger"><span>高风险字段命中</span><i style="--bar:${highPct}%"></i><em>${counts.high}</em></div><div class="bar-row warn"><span>中风险字段命中</span><i style="--bar:${medPct}%"></i><em>${counts.medium}</em></div><div class="bar-row ok"><span>低风险字段命中</span><i style="--bar:${Math.max(0, 100 - highPct - medPct)}%"></i><em>${counts.low}</em></div></div><p class="muted mini-note">高风险：身份证号、银行卡号；中风险：手机号、邮箱、地址、密码；低风险：姓名等弱标识。</p>` : '<p class="muted empty-state">后端未返回 risk_counts，无法绘制真实风险分布。</p>'}
          </div>
          ${isAssetTask ? `<div class="chart-card dimension-radar-card"><h4>检测维度命中次数</h4>${dimensionRadarHtml(visuals.dimension_hits)}</div>` : ''}
        </div>
        ${missingFields.length ? missingBackendFieldsHtml(missingFields) : ''}
        ${isReviewTask ? downloadLinksHtml(downloads) : ''}
        <div class="report-box compact-report"><strong>最终建议：</strong>${escapeHtml(row.recommendation || report || recommendationFor(row.risk, row.decision))}</div>
        <div class="report-box compact-report basis-only"><strong>过滤依据：</strong>${basisLines(ruleCounts, reason).length ? basisLines(ruleCounts, reason).map((basis) => `<span>${escapeHtml(basis)}</span>`).join('') : '后端未返回命中法规依据'}</div>
        ${Object.keys(ruleCounts).length ? `<div class="report-box compact-report"><strong>命中规则统计：</strong><ul>${Object.entries(ruleCounts).map(([basis, count]) => `<li>命中${escapeHtml(basis)} ${escapeHtml(count)} 次</li>`).join('')}</ul></div>` : ''}
        ${metrics.length ? `<div class="resource-meta">${metrics.map((m) => `<span class="resource-pill">${escapeHtml(m.label)}：${escapeHtml(m.value)}</span>`).join('')}</div>` : ''}
        ${resourceDetails.length ? `<div class="resource-evidence-list">${resourceDetails.slice(0, 20).map((item) => `<details><summary><span class="resource-path">${escapeHtml(item.resource_id)}</span>${riskBadgeHtml(item.risk_level || (item.decision === 'pass' ? 'low' : 'medium'))}</summary><ul>${(item.finding_samples || []).slice(0, 10).map((sample) => `<li><span>${escapeHtml(sampleText(sample))}</span><small>${escapeHtml(item.resource_id)}</small>${riskBadgeHtml(sample.risk_level || item.risk_level)}</li>`).join('') || '<li><span>未命中敏感字段</span><small>${escapeHtml(item.resource_id)}</small><span class="risk-badge ok">通过</span></li>'}</ul></details>`).join('')}</div>` : (samples.length ? `<div class="resource-evidence-list"><details open><summary><span class="resource-path">${escapeHtml(row.title)}</span>${riskBadgeHtml(row.risk)}</summary><ul>${samples.slice(0, 10).map((sample) => `<li><span>${escapeHtml(sampleText(sample))}</span><small>${escapeHtml(row.title)}</small>${riskBadgeHtml(sample.risk_level || row.risk)}</li>`).join('')}</ul></details></div>` : '')}
        ${items.length && !resourceDetails.length && !samples.length ? `<ul class="finding-list compact-list">${items.slice(0, 12).map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ul>` : ''}
      </div>
    `;
  }

  function historyCard(row, compact = false) {
    return `
      <article class="resource-card history-card" data-history-card>
        <button type="button" class="history-card-toggle" aria-label="展开历史明细"></button>
        <div class="resource-top">
          <strong>${escapeHtml(row.task)} · ${escapeHtml(row.title)}</strong>
          <span class="risk-badge ${riskClass[row.risk] || ''}">${riskText[row.risk] || row.risk} / ${escapeHtml(row.decision)}</span>
        </div>
        <p class="resource-id">${escapeHtml(row.created_at)}</p>
        <p class="muted">${escapeHtml(row.summary)}</p>
        ${compact ? '' : `<div class="report-box compact-report"><strong>最终建议：</strong>${escapeHtml(row.recommendation)}</div>`}
        ${reportDetailHtml(row)}
      </article>
    `;
  }

  function taskTable(rows, label) {
    return `
      <div class="task-table-head">
        <span>序号</span><span>任务名称</span><span>检测类型</span><span>状态</span><span>创建时间</span><span>风险/得分</span><span>操作</span>
      </div>
      ${rows.map((row, index) => `
        <article class="task-row history-card" data-history-card>
          <span>${index + 1}</span>
          <strong>${escapeHtml(row.title)}</strong>
          <span>${escapeHtml(row.task || label)}</span>
          <span>${row.status || row.detail?.status ? `<b class="task-status-dot"></b>${escapeHtml(row.status || row.detail?.status)}` : '后端未返回'}</span>
          <span>${escapeHtml(row.created_at || '-')}</span>
          <span><em class="risk-badge ${riskClass[row.risk] || ''}">${riskText[row.risk] || row.risk} / ${backendScore(row) === null ? '未返回分数' : `${backendScore(row)}分`}</em></span>
          <button type="button" class="secondary-button compact-action" data-open-report="${escapeHtml(row.id)}">查看报告</button>
        </article>
      `).join('')}
    `;
  }

  function ensureReportOverlay() {
    if (reportOverlay) return reportOverlay;
    reportOverlay = document.createElement('div');
    reportOverlay.className = 'report-page-overlay';
    reportOverlay.hidden = true;
    reportOverlay.innerHTML = '<div class="report-page-backdrop" data-close-report></div><section class="report-page-panel"><button type="button" class="report-page-close" data-close-report>返回</button><div class="report-page-body"></div></section>';
    document.body.appendChild(reportOverlay);
    reportOverlay.addEventListener('click', (event) => {
      if (event.target.closest('[data-close-report]')) closeReportPage();
    });
    return reportOverlay;
  }

  function closeReportPage() {
    const overlay = ensureReportOverlay();
    overlay.hidden = true;
    document.body.classList.remove('report-page-open');
  }

  function openReportPage(rowId) {
    const row = readHistory().find((item) => String(item.id) === String(rowId));
    if (!row) return;
    const overlay = ensureReportOverlay();
    overlay.querySelector('.report-page-body').innerHTML = reportDetailHtml(row).replace(' hidden', '');
    overlay.hidden = false;
    document.body.classList.add('report-page-open');
  }

  function bindHistoryToggle(root) {
    if (!root || root.dataset.boundHistoryToggle === '1') return;
    root.dataset.boundHistoryToggle = '1';
    root.addEventListener('click', (event) => {
      const reportButton = event.target.closest('[data-open-report]');
      if (reportButton) {
        event.preventDefault();
        event.stopPropagation();
        openReportPage(reportButton.dataset.openReport);
        return;
      }
      if (event.target.closest('.history-detail')) return;
      const card = event.target.closest('[data-history-card]');
      if (!card) return;
      const detail = card.querySelector('.history-detail');
      if (!detail) return;
      detail.hidden = !detail.hidden;
      card.classList.toggle('is-open', !detail.hidden);
    });
  }

  function renderHistory() {
    const rows = readHistory();
    const list = document.getElementById('history-list');
    if (!list) return;
    if (!rows.length) {
      list.innerHTML = '<p class="muted empty-state">暂无历史记录。</p>';
      return;
    }
    list.innerHTML = rows.map((row) => historyCard(row)).join('');
    bindHistoryToggle(list);
  }

  function renderModuleHistory(target, containerId, label, searchId) {
    const list = document.getElementById(containerId);
    if (!list) return;
    const tasks = Array.isArray(target) ? target : [target];
    const allRows = readHistory().filter((row) => tasks.includes(row.task));
    updateHistoryBoard(containerId, allRows);
    const keyword = (document.getElementById(searchId)?.value || '').trim().toLowerCase();
    const rows = keyword
      ? allRows.filter((row) => [row.title, row.task, row.status, row.summary, row.created_at, row.updated_at].some((value) => String(value || '').toLowerCase().includes(keyword)))
      : allRows;
    const displayLabel = label || tasks.join(' / ');
    if (!rows.length) {
      list.innerHTML = `<p class="muted empty-state">暂无${escapeHtml(displayLabel)}历史任务。</p>`;
      return;
    }
    if (list.dataset.historyTable === '1') {
      list.innerHTML = taskTable(rows.slice(0, 12), displayLabel);
    } else {
      list.innerHTML = rows.slice(0, 8).map((row) => historyCard(row, true)).join('');
    }
    bindHistoryToggle(list);
  }

  function renderModuleHistories() {
    moduleTargets.forEach((item) => renderModuleHistory(item.tasks, item.containerId, item.label, item.searchId));
  }


  const taskModal = {
    root: document.getElementById('task-modal'),
    form: document.getElementById('quick-task-form'),
    title: document.getElementById('task-modal-title'),
    desc: document.getElementById('task-modal-desc'),
    name: document.getElementById('quick-task-name'),
    dimensions: document.getElementById('quick-task-dimensions'),
    fields: document.getElementById('quick-task-fields'),
    status: document.getElementById('quick-task-status'),
    currentModule: 'review',
    currentType: 'single_text',
  };

  let quickDbCatalog = { databases: [], tables: [] };

  const quickTaskModules = {
    review: {
      title: '新增审核检测任务',
      desc: '选择审核检测维度并提交，系统会调用后端检测接口并写入历史记录。',
      dimensions: [
        { value: 'single_text', title: '单条审核', desc: '输入一段文本，直接检测个人信息。' },
        { value: 'document', title: '文档审核', desc: '上传 PDF、DOCX、图片或 TXT。' },
        { value: 'batch', title: '多条 / 批量审核', desc: '上传 TXT、CSV、JSON、JSONL 批量检测。' },
      ],
    },
    database_asset: {
      title: '新增数据库检测任务',
      desc: '可扫描数据库，也可创建单条或多条内容检测任务。',
      dimensions: [
        { value: 'mysql_table', title: '数据库扫描', desc: '连接 MySQL 并扫描指定表。' },
        { value: 'single_review', title: '单条检测', desc: '输入一段文本，或上传 PDF、DOCX、图片、TXT 文件。' },
        { value: 'batch', title: '多条检测', desc: '上传 TXT、CSV、JSON、JSONL 文件批量检测。' },
      ],
    },
    server_asset: {
      title: '新增服务器检测任务',
      desc: '可扫描服务器路径，也可创建单条或多条内容检测任务。',
      dimensions: [
        { value: 'server_path', title: '服务器扫描', desc: '扫描本地或远程服务器路径。' },
        { value: 'single_review', title: '单条检测', desc: '输入一段文本，或上传 PDF、DOCX、图片、TXT 文件。' },
        { value: 'batch', title: '多条检测', desc: '上传 TXT、CSV、JSON、JSONL 文件批量检测。' },
      ],
    },
    rule: {
      title: '新增规则任务',
      desc: '上传规则材料或输入规则话术，提交后调用后端生成规则草案；知识库浏览请在规则知识库下拉页进入。',
      dimensions: [
        { value: 'rule_analysis', title: '规则导入', desc: '仅创建规则解析 / 导入任务，不包含知识库浏览。' }
      ],
    },
  };

  function setQuickTaskStatus(message, tone = 'info') {
    if (!taskModal.status) return;
    taskModal.status.textContent = message;
    taskModal.status.dataset.tone = tone;
  }

  function fieldValue(id, fallback = '') {
    return document.getElementById(id)?.value ?? fallback;
  }

  function checkboxValue(id, fallback = false) {
    return document.getElementById(id)?.checked ?? fallback;
  }

  function renderQuickTaskFields(type) {
    if (!taskModal.fields) return;
    const commonSelects = `
      <div class="quick-field-grid">
        <label>严格级别<select name="strict_level"><option value="low">low</option><option value="medium" selected>medium</option><option value="high">high</option></select></label>
        <label>检测引擎<select name="detection_engine"><option value="auto" selected>auto</option><option value="rule">rule</option><option value="presidio">presidio</option><option value="llm">llm</option></select></label>
        <label>处理动作<select name="action"><option value="detect_and_mask" selected>detect_and_mask</option><option value="detect_only">detect_only</option></select></label>
      </div>
      <fieldset class="dimension-option-field"><legend>检测维度</legend><label><input name="entity_types" type="checkbox" value="CN_ID" checked> 身份证号</label><label><input name="entity_types" type="checkbox" value="NAME_HINT" checked> 姓名</label><label><input name="entity_types" type="checkbox" value="PHONE" checked> 手机号</label><label><input name="entity_types" type="checkbox" value="EMAIL" checked> 邮箱</label><label><input name="entity_types" type="checkbox" value="BANK_CARD" checked> 银行卡</label><label><input name="entity_types" type="checkbox" value="PASSWORD_HINT" checked> 凭证</label></fieldset>`;
    const templates = {
      single_text: `${commonSelects}<label>检测文本<textarea name="text" rows="6" required placeholder="请输入需要检测的文本"></textarea></label>`,
      single_review: `${commonSelects}
        <label>输入方式<select name="single_input_mode" data-single-input-mode><option value="text" selected>输入文本</option><option value="file">上传文件</option></select></label>
        <div data-single-text-input><label>检测文本<textarea name="text" rows="6" required placeholder="请输入需要检测的文本"></textarea></label></div>
        <div data-single-file-input hidden>
          <label>上传文件<input name="file" type="file" accept=".pdf,.docx,.txt,.png,.jpg,.jpeg,.tif,.tiff"></label>
          <label class="inline-check"><input name="enable_ocr" type="checkbox" checked> 启用 OCR</label>
          <label class="inline-check"><input name="generate_redacted_file" type="checkbox" checked> 生成掩码文件</label>
        </div>`,
      document: `${commonSelects}<label>上传文档<input name="file" type="file" accept=".pdf,.docx,.txt,.png,.jpg,.jpeg,.tif,.tiff" required></label><label class="inline-check"><input name="enable_ocr" type="checkbox" checked> 启用 OCR</label><label class="inline-check"><input name="generate_redacted_file" type="checkbox" checked> 生成脱敏文件</label>`,
      batch: `${commonSelects}<label>上传批量文件<input name="file" type="file" accept=".txt,.csv,.json,.jsonl,.ndjson" required></label>`,
      mysql_table: `
        <div class="quick-subsection">
          <strong>连接信息</strong>
          <div class="quick-field-grid">
            <label>主机<input name="host" value="${escapeHtml(fieldValue('db-host', '127.0.0.1'))}" required></label>
            <label>端口<input name="port" type="number" value="${escapeHtml(fieldValue('db-port', '3306'))}" required></label>
            <label>用户名<input name="user" value="${escapeHtml(fieldValue('db-user'))}" required></label>
            <label>密码<input name="password" type="password" value="${escapeHtml(fieldValue('db-password'))}"></label>
          </div>
          <div class="button-row compact-row">
            <button type="button" class="secondary-button" data-quick-db-action="test">测试连接</button>
            <button type="button" class="secondary-button" data-quick-db-action="load-dbs">加载数据库</button>
          </div>
        </div>
        <div class="quick-subsection">
          <strong>库表选择</strong>
          <div class="quick-field-grid">
            <label>数据库<select name="database" data-quick-db-database required><option value="${escapeHtml(fieldValue('db-database'))}">${escapeHtml(fieldValue('db-database') || '请先加载数据库')}</option></select></label>
            <label>检测表范围<select name="table_scope" data-quick-db-table-scope><option value="all" selected>全部表</option><option value="selected">选择指定表</option></select></label>
            <label>扫描行数<input name="limit" type="number" value="${escapeHtml(fieldValue('db-limit', '20'))}" min="1" max="500"></label>
            <label>场景<input name="scene" value="${escapeHtml(fieldValue('db-scene', 'database_export'))}"></label>
          </div>
          <div class="button-row compact-row">
            <button type="button" class="secondary-button" data-quick-db-action="load-tables">加载表列表</button>
            <button type="button" class="secondary-button" data-quick-db-action="preview">预览表数据</button>
          </div>
          <div class="quick-table-select" data-quick-db-table-picker><p class="muted empty-state">加载表列表后，可选择一个或多个表；默认检测全部表。</p></div>
          <div class="quick-chip-list" data-quick-db-list></div>
          <div class="quick-preview-box" data-quick-db-preview><p class="muted empty-state">加载数据库或预览表后在这里显示结果。</p></div>
        </div>
        <label class="inline-check"><input name="use_llm" type="checkbox" ${checkboxValue('db-use-llm', true) ? 'checked' : ''}> 启用 LLM 合规推理</label>
        <fieldset class="dimension-option-field"><legend>扫描维度</legend><label><input name="dimensions" type="checkbox" value="identity" checked> 身份类</label><label><input name="dimensions" type="checkbox" value="contact" checked> 联系类</label><label><input name="dimensions" type="checkbox" value="financial" checked> 金融类</label><label><input name="dimensions" type="checkbox" value="credentials" checked> 凭证类</label><label><input name="dimensions" type="checkbox" value="transaction" checked> 交易类</label></fieldset>`,
      server_path: `
        <div class="quick-field-grid">
          <label>扫描方式<select name="scan_mode" data-server-scan-mode><option value="local" selected>本地路径</option><option value="remote">远程服务器</option></select></label>
          <label>最大文件数<input name="max_files" type="number" value="${escapeHtml(fieldValue('scan-max-files', '200'))}" min="1" max="5000"></label>
          <label>严格级别<select name="strict_level"><option value="low">low</option><option value="medium">medium</option><option value="high" selected>high</option></select></label>
          <label>检测引擎<select name="detection_engine"><option value="auto" selected>auto</option><option value="rule">rule</option><option value="presidio">presidio</option><option value="llm">llm</option></select></label>
        </div>
        <div class="quick-server-local" data-server-local>
          <label>本地根路径<input name="root_path" value="${escapeHtml(fieldValue('scan-root-path'))}" placeholder="/data/audit" required></label>
        </div>
        <div class="quick-server-remote" data-server-remote hidden>
          <div class="quick-field-grid">
            <label>远程主机<input name="remote_host" value="${escapeHtml(fieldValue('scan-host'))}" placeholder="10.0.0.12"></label>
            <label>SSH 端口<input name="remote_port" type="number" value="${escapeHtml(fieldValue('scan-port', '22'))}"></label>
            <label>用户名<input name="remote_username" value="${escapeHtml(fieldValue('scan-username'))}"></label>
            <label>密码<input name="remote_password" type="password" value="${escapeHtml(fieldValue('scan-password'))}"></label>
            <label>远程根路径<input name="remote_root_path" value="${escapeHtml(fieldValue('scan-remote-root-path'))}" placeholder="/srv/data"></label>
          </div>
        </div>
        <label class="inline-check"><input name="recursive" type="checkbox" checked> 递归扫描</label>
        <label class="inline-check"><input name="structured_use_llm" type="checkbox" ${checkboxValue('scan-use-llm', false) ? 'checked' : ''}> 结构化文件启用 LLM 合规推理（检测引擎选 llm 时自动启用）</label>
        <label class="inline-check"><input name="write_report" type="checkbox" checked> 写入报告</label>
        <fieldset class="dimension-option-field"><legend>扫描维度</legend><label><input name="dimensions" type="checkbox" value="identity" checked> 身份类</label><label><input name="dimensions" type="checkbox" value="contact" checked> 联系类</label><label><input name="dimensions" type="checkbox" value="financial" checked> 金融类</label><label><input name="dimensions" type="checkbox" value="credentials" checked> 凭证类</label><label><input name="dimensions" type="checkbox" value="transaction" checked> 交易类</label></fieldset>`,
      rule_analysis: `
        <label>上传规则文档<input name="file" type="file" accept=".pdf,.docx,.txt,.csv,.json,.png,.jpg,.jpeg,.tif,.tiff"></label>
        <div class="quick-field-grid">
          <label>来源名称<input name="source_name" value="人工上传规则"></label>
          <label>解析模式<select name="parser_mode"><option value="auto" selected>auto</option><option value="llm">llm</option><option value="heuristic">heuristic</option></select></label>
        </div>
        <label>规则话术<textarea name="text" rows="5" placeholder="请输入规则话术，或上传规则文档"></textarea></label>
        <label class="inline-check"><input name="enable_ocr" type="checkbox"> 启用 OCR</label>`,
    };
    taskModal.fields.innerHTML = templates[type] || '';
  }

  function renderQuickTaskDimensions(moduleName, preferredType = '') {
    const config = quickTaskModules[moduleName] || quickTaskModules.review;
    const selectedIndex = Math.max(0, config.dimensions.findIndex((item) => item.value === preferredType));
    taskModal.currentModule = moduleName;
    taskModal.currentType = config.dimensions[selectedIndex].value;
    if (taskModal.title) taskModal.title.textContent = config.title;
    if (taskModal.desc) taskModal.desc.textContent = config.desc;
    if (taskModal.dimensions) {
      taskModal.dimensions.innerHTML = config.dimensions.map((item, index) => `
        <label class="dimension-card ${index === selectedIndex ? 'is-selected' : ''}">
          <input type="radio" name="task_type" value="${escapeHtml(item.value)}" ${index === selectedIndex ? 'checked' : ''}>
          <strong>${escapeHtml(item.title)}</strong>
          <span>${escapeHtml(item.desc)}</span>
        </label>
      `).join('');
    }
    renderQuickTaskFields(taskModal.currentType);
  }

  function openQuickTaskModal(moduleName, preferredType = '') {
    if (!taskModal.root) return;
    renderQuickTaskDimensions(moduleName || 'review', preferredType);
    if (taskModal.name) taskModal.name.value = `${taskModal.title?.textContent || '检测任务'}_${new Date().toLocaleString('zh-CN', { hour12: false })}`;
    setQuickTaskStatus('等待创建任务。');
    taskModal.root.hidden = false;
    taskModal.name?.focus();
  }

  function closeQuickTaskModal() {
    if (taskModal.root) taskModal.root.hidden = true;
  }

  function formObject(form) {
    return Object.fromEntries(new FormData(form).entries());
  }

  function checkedValues(form, name) {
    return [...form.querySelectorAll(`input[name="${name}"]:checked`)].map((node) => node.value);
  }

  async function postJson(url, payload) {
    const resp = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.detail || data.error || '任务创建失败');
    return data;
  }


  function quickDbConfig(form) {
    return {
      host: form.elements.host?.value?.trim() || '127.0.0.1',
      port: Number(form.elements.port?.value || 3306),
      user: form.elements.user?.value?.trim() || '',
      password: form.elements.password?.value || '',
      database: form.elements.database?.value?.trim() || null,
    };
  }

  function setQuickDbPreview(html) {
    const box = taskModal.fields?.querySelector('[data-quick-db-preview]');
    if (box) box.innerHTML = html;
  }

  function fillSelect(select, values, placeholder) {
    if (!select) return;
    select.innerHTML = '';
    if (!values.length) {
      select.innerHTML = `<option value="">${escapeHtml(placeholder)}</option>`;
      return;
    }
    values.forEach((value, index) => {
      const option = document.createElement('option');
      const raw = typeof value === 'string' ? value : value.table_name;
      option.value = raw;
      option.textContent = typeof value === 'string' ? value : `${value.table_name} (${value.table_rows || 0})`;
      if (index === 0) option.selected = true;
      select.appendChild(option);
    });
  }


  function selectedQuickDbTables(form) {
    return [...form.querySelectorAll('input[name="db_tables"]:checked')].map((node) => node.value);
  }

  function renderQuickDbTablePicker(tables) {
    const picker = taskModal.fields?.querySelector('[data-quick-db-table-picker]');
    if (!picker) return;
    if (!tables.length) {
      picker.innerHTML = '<p class="muted empty-state">未加载到表。</p>';
      return;
    }
    picker.innerHTML = `
      <div class="quick-picker-head"><strong>选择检测表</strong><span>默认已全选；切换为“选择指定表”后按勾选表扫描。</span></div>
      <div class="quick-table-options">
        ${tables.map((item) => `<label><input type="checkbox" name="db_tables" value="${escapeHtml(item.table_name)}" checked> ${escapeHtml(item.table_name)} <small>${escapeHtml(item.table_rows || 0)} 行</small></label>`).join('')}
      </div>
    `;
  }
  async function handleQuickDbAction(action) {
    const form = taskModal.form;
    const config = quickDbConfig(form);
    if (action === 'test') {
      const data = await postJson('/api/db/mysql/test', config);
      setQuickDbPreview(`<div class="report-box compact-report"><strong>连接成功：</strong>${escapeHtml(data.host)}:${escapeHtml(data.port)} / ${escapeHtml(data.version || '')}</div>`);
      return;
    }
    if (action === 'load-dbs') {
      const data = await postJson('/api/db/mysql/catalog', { ...config, include_system: false });
      quickDbCatalog.databases = data.databases || [];
      fillSelect(form.elements.database, quickDbCatalog.databases, '未加载到数据库');
      const list = taskModal.fields.querySelector('[data-quick-db-list]');
      if (list) list.innerHTML = quickDbCatalog.databases.map((name) => `<button type="button" class="mini-chip" data-quick-db-name="${escapeHtml(name)}">${escapeHtml(name)}</button>`).join('');
      setQuickDbPreview(`<p class="muted">已加载 ${quickDbCatalog.databases.length} 个数据库。选择数据库后点击“加载表列表”。</p>`);
      return;
    }
    if (action === 'load-tables') {
      if (!config.database) throw new Error('请先选择数据库');
      const data = await postJson('/api/db/mysql/catalog', { ...config, include_system: false });
      quickDbCatalog.tables = data.tables || [];
      renderQuickDbTablePicker(quickDbCatalog.tables);
      const list = taskModal.fields.querySelector('[data-quick-db-list]');
      if (list) list.innerHTML = quickDbCatalog.tables.map((item) => `<button type="button" class="mini-chip" data-quick-table-name="${escapeHtml(item.table_name)}">${escapeHtml(item.table_name)} (${escapeHtml(item.table_rows || 0)})</button>`).join('');
      setQuickDbPreview(`<p class="muted">${escapeHtml(config.database)} 已加载 ${quickDbCatalog.tables.length} 张表。默认将检测全部表，也可以切换为指定表。</p>`);
      return;
    }
    if (action === 'preview') {
      const table = selectedQuickDbTables(form)[0] || quickDbCatalog.tables[0]?.table_name;
      if (!config.database || !table) throw new Error('请先选择数据库并加载表');
      const data = await postJson('/api/db/mysql/preview', { ...config, table, limit: Number(form.elements.limit?.value || 20) });
      const columns = data.columns || [];
      const rows = data.rows || [];
      const head = columns.map((col) => `<th>${escapeHtml(col)}</th>`).join('');
      const body = rows.slice(0, 5).map((row) => `<tr>${columns.map((col) => `<td>${escapeHtml(row[col] ?? '')}</td>`).join('')}</tr>`).join('');
      setQuickDbPreview(`<p class="muted">预览 ${escapeHtml(data.database)}.${escapeHtml(data.table)}，总行数 ${escapeHtml(data.row_count)}。</p><div class="quick-table-wrap"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`);
    }
  }

  function bindQuickDynamicFields() {
    taskModal.fields?.addEventListener('click', (event) => {
      const dbAction = event.target.closest('[data-quick-db-action]');
      if (dbAction) {
        event.preventDefault();
        handleQuickDbAction(dbAction.dataset.quickDbAction).catch((err) => setQuickTaskStatus(err.message, 'error'));
        return;
      }
      const dbName = event.target.closest('[data-quick-db-name]');
      if (dbName && taskModal.form?.elements.database) {
        taskModal.form.elements.database.value = dbName.dataset.quickDbName;
      }
      const tableName = event.target.closest('[data-quick-table-name]');
      if (tableName) {
        const scope = taskModal.form?.elements.table_scope;
        if (scope) scope.value = 'selected';
        taskModal.form?.querySelectorAll('input[name="db_tables"]').forEach((node) => { node.checked = node.value === tableName.dataset.quickTableName; });
      }
    });
    taskModal.fields?.addEventListener('change', (event) => {
      const singleMode = event.target.closest('[data-single-input-mode]');
      if (singleMode) {
        const isFile = singleMode.value === 'file';
        const textBox = taskModal.fields.querySelector('[data-single-text-input]');
        const fileBox = taskModal.fields.querySelector('[data-single-file-input]');
        if (textBox) textBox.hidden = isFile;
        if (fileBox) fileBox.hidden = !isFile;
        const text = taskModal.form?.elements.text;
        const file = taskModal.form?.elements.file;
        if (text) text.required = !isFile;
        if (file) file.required = isFile;
        return;
      }
      const mode = event.target.closest('[data-server-scan-mode]');
      if (!mode) return;
      const isRemote = mode.value === 'remote';
      const local = taskModal.fields.querySelector('[data-server-local]');
      const remote = taskModal.fields.querySelector('[data-server-remote]');
      if (local) local.hidden = isRemote;
      if (remote) remote.hidden = !isRemote;
      const root = taskModal.form?.elements.root_path;
      const remoteRoot = taskModal.form?.elements.remote_root_path;
      if (root) root.required = !isRemote;
      if (remoteRoot) remoteRoot.required = isRemote;
    });
  }

  function makeHistoryId(prefix) {
    return `${prefix}_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`;
  }

  function currentWorkbenchMode() {
    return taskModal.currentModule === 'database_asset' ? 'database' : 'server';
  }

  async function createRunningHistory(id, task, title, workbenchMode) {
    const row = {
      id,
      task,
      title: title || task,
      workbench_mode: workbenchMode,
      status: '评测中',
      risk: 'low',
      decision: 'running',
      summary: '任务已提交，等待后端返回结果。',
      recommendation: '评测中，等待后端输出最终建议。',
      detail: { reason: '任务已提交，后端正在执行。', report: '评测中。' },
      persist: false,
    };
    addHistory(row);
    await postJson('/api/history', row);
    await syncBackendHistory();
  }

  function notifyWorkbenchTask(taskId, phase, mode) {
    window.dispatchEvent(new CustomEvent('person-check:task-updated', {
      detail: { taskId, phase, mode },
    }));
  }

  function errorMessage(err) {
    return String(err?.message || err || '后端任务失败').slice(0, 500);
  }
  async function runQuickTask(event) {
    event.preventDefault();
    const form = taskModal.form;
    const type = taskModal.currentType;
    const values = formObject(form);
    const baseTitle = values.task_name || taskModal.title?.textContent || '检测任务';
    const workbenchMode = currentWorkbenchMode();
    setQuickTaskStatus('正在提交后端任务...');
    const runWithHistory = async (id, task, title, runner) => {
      await createRunningHistory(id, task, title, workbenchMode);
      notifyWorkbenchTask(id, 'started', workbenchMode);
      if (['单条审核', '文档审核', '批量审核', '多条审核'].includes(task)) {
        closeQuickTaskModal();
      }
      try {
        await runner(id);
        await syncBackendHistory();
        notifyWorkbenchTask(id, 'completed', workbenchMode);
      } catch (err) {
        await postJson('/api/history', {
          id,
          workbench_mode: workbenchMode,
          status: '评测失败',
          risk: 'high',
          decision: 'failed',
          summary: errorMessage(err),
          recommendation: '任务执行失败，请根据过滤理由检查输入参数、连接信息或后端日志。',
          detail: { reason: errorMessage(err), report: '评测失败。' },
          risk_counts: { high: 1, medium: 0, low: 0 },
        }).catch(() => {});
        await syncBackendHistory();
        notifyWorkbenchTask(id, 'failed', workbenchMode);
        throw err;
      }
    };

    if (type === 'single_review') {
      if (values.single_input_mode === 'file') {
        const file = form.elements.file?.files?.[0];
        if (!file) throw new Error('请选择需要检测的文件');
        const hid = makeHistoryId('document_review');
        await runWithHistory(hid, '文档审核', baseTitle, async (historyId) => {
          const fd = new FormData();
          fd.append('file', file);
          fd.append('history_id', historyId);
          fd.append('task_name', values.task_name || file.name);
          fd.append('strict_level', values.strict_level);
          fd.append('action', values.action);
          fd.append('detection_engine', values.detection_engine);
          checkedValues(form, 'entity_types').forEach((item) => fd.append('entity_types', item));
          fd.append('enable_ocr', form.elements.enable_ocr.checked ? 'true' : 'false');
          fd.append('generate_redacted_file', form.elements.generate_redacted_file.checked ? 'true' : 'false');
          const resp = await fetch('/api/review/document', { method: 'POST', body: fd });
          if (!resp.ok) throw new Error((await resp.json().catch(() => ({}))).detail || '单条文件检测任务创建失败');
        });
      } else {
        const hid = makeHistoryId('single_review');
        await runWithHistory(hid, '单条审核', baseTitle, async (historyId) => {
          await postJson('/api/review', { doc_id: values.task_name, text: values.text, strict_level: values.strict_level, action: values.action, detection_engine: values.detection_engine, entity_types: checkedValues(form, 'entity_types'), language: 'zh-CN', source_system: historyId });
        });
      }
    } else if (type === 'single_text') {
      const hid = makeHistoryId('single_review');
      await runWithHistory(hid, '单条审核', baseTitle, async (historyId) => {
        await postJson('/api/review', { doc_id: values.task_name, text: values.text, strict_level: values.strict_level, action: values.action, detection_engine: values.detection_engine, entity_types: checkedValues(form, 'entity_types'), language: 'zh-CN', source_system: historyId });
      });
    } else if (type === 'document') {
      const hid = makeHistoryId('document_review');
      await runWithHistory(hid, '文档审核', baseTitle, async (historyId) => {
        const fd = new FormData();
        fd.append('file', form.elements.file.files[0]);
        fd.append('history_id', historyId);
        fd.append('task_name', values.task_name || '');
        fd.append('strict_level', values.strict_level);
        fd.append('action', values.action);
        fd.append('detection_engine', values.detection_engine);
        checkedValues(form, 'entity_types').forEach((item) => fd.append('entity_types', item));
        fd.append('enable_ocr', form.elements.enable_ocr.checked ? 'true' : 'false');
        fd.append('generate_redacted_file', form.elements.generate_redacted_file.checked ? 'true' : 'false');
        const resp = await fetch('/api/review/document', { method: 'POST', body: fd });
        if (!resp.ok) throw new Error((await resp.json().catch(() => ({}))).detail || '文档任务创建失败');
      });
    } else if (type === 'batch') {
      const hid = makeHistoryId('batch_review');
      await runWithHistory(hid, '批量审核', baseTitle, async (historyId) => {
        const fd = new FormData();
        fd.append('file', form.elements.file.files[0]);
        fd.append('history_id', historyId);
        fd.append('task_name', values.task_name || '');
        fd.append('strict_level', values.strict_level);
        fd.append('action', values.action);
        fd.append('detection_engine', values.detection_engine);
        checkedValues(form, 'entity_types').forEach((item) => fd.append('entity_types', item));
        fd.append('scene', 'quick_task');
        fd.append('operator', 'web_user');
        const resp = await fetch('/api/review/batch', { method: 'POST', body: fd });
        if (!resp.ok) throw new Error((await resp.json().catch(() => ({}))).detail || '多条任务创建失败');
      });
    } else if (type === 'mysql_table') {
      let loadedTables = quickDbCatalog.tables.map((item) => item.table_name);
      if (!loadedTables.length && values.table) loadedTables = [values.table];
      const chosenTables = values.table_scope === 'selected' ? selectedQuickDbTables(form) : loadedTables;
      const tables = chosenTables.length ? chosenTables : loadedTables;
      if (!values.database) throw new Error('请先选择数据库');
      if (!tables.length) throw new Error('请先加载表列表或选择检测表');
      for (const table of tables) {
        const hid = makeHistoryId('mysql_scan');
        const title = tables.length > 1 ? `${values.task_name || '数据库扫描'}_${table}` : values.task_name || `${values.database}.${table}`;
        await runWithHistory(hid, '数据库扫描', title, async (historyId) => {
          await postJson('/api/db/mysql/scan', { history_id: historyId, task_name: title, host: values.host, port: Number(values.port || 3306), user: values.user, password: values.password || '', database: values.database, table, limit: Number(values.limit || 20), scene: values.scene || 'database_export', use_llm: !!values.use_llm, dimensions: checkedValues(form, 'dimensions') });
        });
      }
    } else if (type === 'server_path') {
      const hid = makeHistoryId('server_scan');
      await runWithHistory(hid, '服务器扫描', baseTitle, async (historyId) => {
        const payload = { history_id: historyId, task_name: values.task_name || '', max_files: Number(values.max_files || 200), strict_level: values.strict_level, detection_engine: values.detection_engine, recursive: !!values.recursive, structured_use_llm: !!values.structured_use_llm || values.detection_engine === 'llm', write_report: !!values.write_report, dimensions: checkedValues(form, 'dimensions') };
        if (values.scan_mode === 'remote') {
          payload.remote_server = { host: values.remote_host, port: Number(values.remote_port || 22), username: values.remote_username, password: values.remote_password || '', root_path: values.remote_root_path };
        } else {
          payload.root_path = values.root_path;
        }
        await postJson('/api/server-scan/run', payload);
      });
    } else if (type === 'rule_analysis') {
      const hid = makeHistoryId('rule_analyze');
      await runWithHistory(hid, '规则解析', baseTitle, async (historyId) => {
        const fd = new FormData();
        if (form.elements.file.files[0]) fd.append('file', form.elements.file.files[0]);
        fd.append('history_id', historyId);
        fd.append('text', values.text || '');
        fd.append('source_name', values.source_name || values.task_name || '快速规则任务');
        fd.append('parser_mode', values.parser_mode || 'auto');
        fd.append('enable_ocr', form.elements.enable_ocr.checked ? 'true' : 'false');
        const resp = await fetch('/api/rule-ingest/analyze', { method: 'POST', body: fd });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(data.detail || '规则解析任务创建失败');
        window.RuleIngestConsole?.setDrafts?.(data);
      });
    }
    setQuickTaskStatus('任务完成，正在刷新历史记录。', 'success');
    await syncBackendHistory();
    window.setTimeout(closeQuickTaskModal, 700);
  }

  function bindQuickTaskModal() {
    if (!taskModal.root || !taskModal.form) return;
    taskModal.root.querySelectorAll('[data-task-modal-close]').forEach((node) => node.addEventListener('click', closeQuickTaskModal));
    taskModal.dimensions?.addEventListener('change', (event) => {
      const radio = event.target.closest('input[name="task_type"]');
      if (!radio) return;
      taskModal.currentType = radio.value;
      taskModal.dimensions.querySelectorAll('.dimension-card').forEach((card) => card.classList.toggle('is-selected', card.contains(radio)));
      renderQuickTaskFields(taskModal.currentType);
    });
    bindQuickDynamicFields();
    taskModal.form.addEventListener('submit', (event) => {
      runQuickTask(event).catch((err) => setQuickTaskStatus(err.message, 'error'));
    });
  }

  function bindModuleTaskControls() {
    document.querySelectorAll('[data-history-search]').forEach((input) => {
      input.addEventListener('input', renderModuleHistories);
    });
    document.querySelectorAll('[data-history-refresh]').forEach((btn) => {
      btn.addEventListener('click', () => {
        renderModuleHistories();
        syncBackendHistory();
      });
    });
    document.querySelectorAll('[data-new-task]').forEach((btn) => {
      btn.addEventListener('click', () => openQuickTaskModal(btn.dataset.newTaskModule || 'review', btn.dataset.newTaskType || ''));
    });
    document.querySelectorAll('[data-knowledge-open]').forEach((btn) => {
      btn.addEventListener('click', () => {
        loadKnowledge().catch((err) => setKnowledgeStatus(err.message, 'error'));
        history.pushState(null, '', '#knowledge-browser');
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      });
    });
  }

  function setKnowledgeStatus(message, tone = 'info') {
    const node = document.getElementById('knowledge-status');
    if (!node) return;
    node.textContent = message;
    node.dataset.tone = tone;
  }

  let knowledgeRules = [];
  let knowledgeListExpanded = false;

  function filteredKnowledgeRules() {
    const type = document.getElementById('knowledge-library-filter')?.value || 'all';
    const keyword = (document.getElementById('knowledge-keyword')?.value || '').trim().toLowerCase();
    return knowledgeRules.filter((rule) => {
      if (type !== 'all' && rule.library !== type) return false;
      if (!keyword) return true;
      return [rule.rule_id, rule.title, rule.basis, rule.content, rule.category, (rule.trigger_entities || []).join(',')]
        .some((value) => String(value || '').toLowerCase().includes(keyword));
    });
  }

  function renderKnowledge() {
    const list = document.getElementById('knowledge-rule-list');
    const summary = document.getElementById('knowledge-summary');
    const overview = document.getElementById('knowledge-overview-stats');
    const panel = document.getElementById('knowledge-list-panel');
    const toggleBtn = document.getElementById('knowledge-toggle-list-btn');
    if (!list || !summary) return;
    const rows = filteredKnowledgeRules();
    const staticCount = knowledgeRules.filter((r) => r.library === 'static').length;
    const dynamicCount = knowledgeRules.filter((r) => r.library === 'dynamic').length;
    const deletableCount = rows.filter((r) => r.library === 'dynamic').length;
    const staticPct = knowledgeRules.length ? Math.round((staticCount / knowledgeRules.length) * 100) : 0;
    const dynamicPct = knowledgeRules.length ? Math.round((dynamicCount / knowledgeRules.length) * 100) : 0;
    summary.innerHTML = `
      <div class="stat-card"><span>静态规则</span><strong>${staticCount}</strong></div>
      <div class="stat-card"><span>动态规则</span><strong>${dynamicCount}</strong></div>
      <div class="stat-card"><span>当前筛选</span><strong>${rows.length}</strong></div>
      <div class="stat-card"><span>可删除</span><strong>${deletableCount}</strong></div>
      <div class="chart-card stat-wide"><h4>规则库构成</h4><div class="bar-list"><div class="bar-row ok"><span>静态</span><i style="--bar:${staticPct}%"></i><em>${staticCount}</em></div><div class="bar-row warn"><span>动态</span><i style="--bar:${dynamicPct}%"></i><em>${dynamicCount}</em></div></div></div>
      <div class="report-box stat-wide"><strong>权限说明：</strong>静态规则库为系统内置只读；动态规则库允许客户删除，删除动作会写入知识库操作历史。</div>
    `;
    if (overview) {
      overview.innerHTML = `<article><strong>${staticCount}</strong><span>静态规则</span></article><article><strong>${dynamicCount}</strong><span>动态规则</span></article><article><strong>${rows.length}</strong><span>当前筛选</span></article><article><strong>${knowledgeListExpanded ? '已展开' : '已收起'}</strong><span>规则列表</span></article>`;
    }
    if (toggleBtn) {
      toggleBtn.textContent = knowledgeListExpanded ? '收起规则列表' : `展开规则列表（${rows.length}）`;
      toggleBtn.dataset.expanded = knowledgeListExpanded ? 'true' : 'false';
    }
    if (panel) panel.hidden = !knowledgeListExpanded;
    if (!knowledgeListExpanded) {
      list.innerHTML = '<p class="muted empty-state">规则列表已收起。需要查看或删除动态规则时，请点击“展开规则列表”。</p>';
      return;
    }
    if (!rows.length) {
      list.innerHTML = '<p class="muted empty-state">没有匹配的规则。</p>';
      return;
    }
    list.innerHTML = rows.map((rule) => {
      const isDynamic = rule.library === 'dynamic';
      const disabledText = isDynamic ? '' : ' disabled title="静态规则库无删除权限"';
      return `
        <article class="resource-card knowledge-card" data-rule-id="${escapeHtml(rule.rule_id)}" data-library="${escapeHtml(rule.library)}">
          <div class="resource-top">
            <strong>${escapeHtml(rule.title || rule.rule_id)}</strong>
            <span class="risk-badge ${riskClass[rule.risk_level] || ''}">${escapeHtml(rule.library_label)} · ${riskText[rule.risk_level] || rule.risk_level}</span>
          </div>
          <p class="resource-id">${escapeHtml(rule.rule_id)} · ${escapeHtml(rule.basis || rule.source || '')}</p>
          <div class="resource-meta">
            <span class="resource-pill">类别：${escapeHtml(rule.category || '-')}</span>
            <span class="resource-pill">动作：${escapeHtml(rule.recommended_action || '-')}</span>
            <span class="resource-pill">实体：${escapeHtml((rule.trigger_entities || []).join('、') || '-')}</span>
          </div>
          <p class="muted">${escapeHtml(rule.content || '')}</p>
          <div class="report-box compact-report"><strong>权限说明：</strong>${isDynamic ? '动态规则可由客户删除；删除后不再参与后续扫描。' : '静态规则为系统内置合规基线，只读展示，无删除权限。'}</div>
          <button type="button" class="secondary-button knowledge-delete-btn" data-rule-id="${escapeHtml(rule.rule_id)}"${disabledText}>${isDynamic ? '删除动态规则' : '静态规则不可删除'}</button>
        </article>
      `;
    }).join('');
  }

  async function loadKnowledge() {
    const list = document.getElementById('knowledge-rule-list');
    if (!list) return;
    setKnowledgeStatus('正在加载知识库...');
    const resp = await fetch('/api/knowledge/rules');
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.detail || data.error || '知识库加载失败');
    knowledgeRules = data.rules || [];
    renderKnowledge();
    setKnowledgeStatus(`已加载 ${knowledgeRules.length} 条规则`, 'success');
  }

  async function deleteDynamicRule(ruleId) {
    setKnowledgeStatus(`正在删除动态规则：${ruleId}`);
    const resp = await fetch(`/api/rule-ingest/rules/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operator: 'web_user' }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.detail || '删除失败');
    await loadKnowledge();
    await syncBackendHistory();
  }

  function bindKnowledge() {
    document.getElementById('knowledge-refresh-btn')?.addEventListener('click', () => loadKnowledge().catch((err) => setKnowledgeStatus(err.message, 'error')));
    document.getElementById('knowledge-toggle-list-btn')?.addEventListener('click', () => { knowledgeListExpanded = !knowledgeListExpanded; renderKnowledge(); });
    document.getElementById('knowledge-library-filter')?.addEventListener('change', renderKnowledge);
    document.getElementById('knowledge-keyword')?.addEventListener('input', renderKnowledge);
    document.getElementById('knowledge-rule-list')?.addEventListener('click', (event) => {
      const btn = event.target.closest('.knowledge-delete-btn');
      if (!btn || btn.disabled) return;
      deleteDynamicRule(btn.dataset.ruleId).catch((err) => setKnowledgeStatus(err.message, 'error'));
    });
    loadKnowledge().catch((err) => setKnowledgeStatus(err.message, 'error'));
  }

  function bindHistory() {
    document.getElementById('history-clear-btn')?.addEventListener('click', () => {
      writeHistory([]);
      fetch('/api/history', { method: 'DELETE' }).catch(() => {});
      renderHistory();
      renderModuleHistories();
    });
  }

  window.PiiInsights = {
    addHistory,
    renderAllPies,
    renderPieElement,
    recommendationFor,
    renderHistory,
    renderModuleHistory,
    renderModuleHistories,
    syncBackendHistory,
  };

  document.addEventListener('DOMContentLoaded', () => {
    renderAllPies();
    collectSeeds();
    bindHistory();
    bindQuickTaskModal();
    bindModuleTaskControls();
    bindKnowledge();
    renderHistory();
    renderModuleHistories();
    syncBackendHistory();
  });
})();
