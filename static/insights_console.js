(() => {
  const HISTORY_KEY = 'pii_security_check_history_v1';
  const MAX_HISTORY = 120;
  const riskText = { high: '高风险', medium: '中风险', low: '低风险' };
  const riskClass = { high: 'danger', medium: 'warn', low: 'ok' };
  const moduleTargets = [
    { task: '数据库扫描', containerId: 'db-history-list' },
    { task: '服务器扫描', containerId: 'server-history-list' },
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

  async function syncBackendHistory() {
    try {
      const resp = await fetch('/api/history?limit=200');
      const data = await resp.json();
      if (!resp.ok || !Array.isArray(data.rows)) return;
      const localRows = readHistory();
      const merged = [...data.rows, ...localRows];
      const seen = new Set();
      const nextRows = [];
      for (const row of merged) {
        const id = row.id || [row.task, row.title, row.created_at].join('|');
        if (seen.has(id)) continue;
        seen.add(id);
        nextRows.push(row);
      }
      writeHistory(nextRows.sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || ''))));
      renderHistory();
      renderModuleHistories();
    } catch (_) {}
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
    document.querySelectorAll('[data-history-seed]').forEach((node) => {
      const seedId = [node.dataset.task, node.dataset.title, node.dataset.summary].join('|');
      const sessionKey = `pii_seed_${seedId}`;
      if (sessionStorage.getItem(sessionKey)) return;
      sessionStorage.setItem(sessionKey, '1');
      addHistory({
        id: seedId,
        task: node.dataset.task,
        title: node.dataset.title,
        risk: node.dataset.risk,
        decision: node.dataset.decision,
        summary: node.dataset.summary,
        recommendation: node.dataset.recommendation,
        detail: { report: node.dataset.recommendation || '' },
      });
    });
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

  function detailHtml(row) {
    const detail = row.detail || {};
    const report = detail.report || row.recommendation;
    const metrics = detail.metrics || [];
    const items = detail.items || [];
    const raw = detail.raw;
    return `
      <div class="history-detail" hidden>
        <div class="report-box compact-report"><strong>扫描报文：</strong>${escapeHtml(report)}</div>
        ${metrics.length ? `<div class="resource-meta">${metrics.map((m) => `<span class="resource-pill">${escapeHtml(m.label)}：${escapeHtml(m.value)}</span>`).join('')}</div>` : ''}
        ${items.length ? `<ul class="finding-list compact-list">${items.slice(0, 12).map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ul>` : ''}
        ${raw ? `<details class="raw-detail"><summary>查看结构化明细</summary><pre>${escapeHtml(typeof raw === 'string' ? raw : JSON.stringify(raw, null, 2))}</pre></details>` : ''}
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
        ${detailHtml(row)}
      </article>
    `;
  }

  function bindHistoryToggle(root) {
    if (!root || root.dataset.boundHistoryToggle === '1') return;
    root.dataset.boundHistoryToggle = '1';
    root.addEventListener('click', (event) => {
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

  function renderModuleHistory(task, containerId) {
    const list = document.getElementById(containerId);
    if (!list) return;
    const rows = readHistory().filter((row) => row.task === task);
    if (!rows.length) {
      list.innerHTML = `<p class="muted empty-state">暂无${escapeHtml(task)}历史。</p>`;
      return;
    }
    list.innerHTML = rows.slice(0, 8).map((row) => historyCard(row, true)).join('');
    bindHistoryToggle(list);
  }

  function renderModuleHistories() {
    moduleTargets.forEach((item) => renderModuleHistory(item.task, item.containerId));
  }

  function setKnowledgeStatus(message, tone = 'info') {
    const node = document.getElementById('knowledge-status');
    if (!node) return;
    node.textContent = message;
    node.dataset.tone = tone;
  }

  let knowledgeRules = [];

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
    if (!list || !summary) return;
    const rows = filteredKnowledgeRules();
    const staticCount = knowledgeRules.filter((r) => r.library === 'static').length;
    const dynamicCount = knowledgeRules.filter((r) => r.library === 'dynamic').length;
    summary.innerHTML = `
      <div class="stat-card"><span>静态规则</span><strong>${staticCount}</strong></div>
      <div class="stat-card"><span>动态规则</span><strong>${dynamicCount}</strong></div>
      <div class="stat-card"><span>当前显示</span><strong>${rows.length}</strong></div>
    `;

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
    addHistory({ task: '知识库管理', title: ruleId, risk: 'low', decision: 'deleted', summary: '已删除动态规则', recommendation: '该动态规则已从客户自定义规则库移除，后续扫描不再引用。', detail: { report: '该动态规则已从客户自定义规则库移除，后续扫描不再引用。' } });
    await loadKnowledge();
  }

  function bindKnowledge() {
    document.getElementById('knowledge-refresh-btn')?.addEventListener('click', () => loadKnowledge().catch((err) => setKnowledgeStatus(err.message, 'error')));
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
  };

  document.addEventListener('DOMContentLoaded', () => {
    renderAllPies();
    collectSeeds();
    bindHistory();
    bindKnowledge();
    renderHistory();
    renderModuleHistories();
    syncBackendHistory();
  });
})();
