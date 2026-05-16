(() => {
  const $ = (id) => document.getElementById(id);
  const els = {
    host: $('db-host'),
    port: $('db-port'),
    user: $('db-user'),
    password: $('db-password'),
    database: $('db-database'),
    table: $('db-table'),
    limit: $('db-limit'),
    scene: $('db-scene'),
    useLlm: $('db-use-llm'),
    status: $('db-status'),
    dbList: $('db-list'),
    tableList: $('db-table-list'),
    previewMeta: $('db-preview-meta'),
    previewHead: $('db-preview-head'),
    previewBody: $('db-preview-body'),
    maskedMeta: $('db-masked-meta'),
    maskedHead: $('db-masked-head'),
    maskedBody: $('db-masked-body'),
    scanSummary: $('db-scan-summary'),
    scanColumns: $('db-scan-columns'),
    scanPolicy: $('db-scan-policy'),
  };

  if (!els.host) return;

  function config() {
    return {
      host: els.host.value.trim() || '127.0.0.1',
      port: Number(els.port.value || 3306),
      user: els.user.value.trim(),
      password: els.password.value,
      database: els.database.value.trim() || null,
    };
  }

  async function post(url, payload) {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || data.error || 'Request failed');
    }
    return data;
  }

  function setStatus(message, tone = 'info') {
    els.status.textContent = message;
    els.status.dataset.tone = tone;
  }

  function renderDatabases(names) {
    els.dbList.innerHTML = '';
    names.forEach((name) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'mini-chip';
      btn.textContent = name;
      btn.addEventListener('click', async () => {
        els.database.value = name;
        await loadTables();
      });
      els.dbList.appendChild(btn);
    });
  }

  function renderTables(items) {
    els.tableList.innerHTML = '';
    els.table.innerHTML = '';
    items.forEach((item, idx) => {
      const option = document.createElement('option');
      option.value = item.table_name;
      option.textContent = `${item.table_name} (${item.table_rows || 0})`;
      if (idx === 0) option.selected = true;
      els.table.appendChild(option);

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'mini-chip';
      btn.textContent = item.table_name;
      btn.addEventListener('click', async () => {
        els.table.value = item.table_name;
        await previewTable();
      });
      els.tableList.appendChild(btn);
    });
  }

  function renderPreview(data) {
    els.previewMeta.textContent = `\u6570\u636e\u5e93 ${data.database} / \u8868 ${data.table} / \u603b\u884c\u6570 ${data.row_count} / \u9884\u89c8\u884c\u6570 ${data.rows.length}`;
    els.previewHead.innerHTML = '';
    els.previewBody.innerHTML = '';
    const headRow = document.createElement('tr');
    data.columns.forEach((name) => {
      const th = document.createElement('th');
      th.textContent = name;
      headRow.appendChild(th);
    });
    els.previewHead.appendChild(headRow);
    data.rows.forEach((row) => {
      const tr = document.createElement('tr');
      data.columns.forEach((col) => {
        const td = document.createElement('td');
        td.textContent = row[col] == null ? '' : String(row[col]);
        tr.appendChild(td);
      });
      els.previewBody.appendChild(tr);
    });
  }

  function renderMaskedPreview(data) {
    els.maskedMeta.textContent = `数据库 ${data.database} / 表 ${data.table} / 总行数 ${data.row_count} / 脱敏预览 ${data.rows.length}`;
    els.maskedHead.innerHTML = '';
    els.maskedBody.innerHTML = '';
    const headRow = document.createElement('tr');
    data.columns.forEach((name) => {
      const th = document.createElement('th');
      th.textContent = name;
      headRow.appendChild(th);
    });
    els.maskedHead.appendChild(headRow);
    data.rows.forEach((row) => {
      const tr = document.createElement('tr');
      data.columns.forEach((col) => {
        const td = document.createElement('td');
        td.textContent = row[col] == null ? '' : String(row[col]);
        tr.appendChild(td);
      });
      els.maskedBody.appendChild(tr);
    });
  }

  function renderScan(data) {
    const table = data.tables && data.tables[0];
    if (!table) {
      els.scanSummary.textContent = '\u6ca1\u6709\u626b\u63cf\u7ed3\u679c';
      els.scanColumns.innerHTML = '';
      els.scanPolicy.innerHTML = '';
      return;
    }
    const highCols = table.columns.filter((col) => col.risk_level === 'high').length;
    const mediumCols = table.columns.filter((col) => col.risk_level === 'medium').length;
    const lowCols = table.columns.filter((col) => col.risk_level === 'low').length;
    const reportText = table.overall_risk_level === 'high'
      ? '数据库表存在高风险字段，建议过滤高风险字段，导出前必须脱敏并审批。'
      : table.overall_risk_level === 'medium'
        ? '数据库表存在中风险字段，建议复核字段用途并确认最小必要范围。'
        : '数据库表未发现明显高风险字段，可放行并保留扫描记录。';
    els.scanSummary.innerHTML = `
      <div class="stat-card"><span>Decision</span><strong>${table.decision}</strong></div>
      <div class="stat-card"><span>Risk</span><strong>${table.overall_risk_level}</strong></div>
      <div class="stat-card"><span>LLM</span><strong>${table.llm_used ? 'used' : 'fallback'}</strong></div>
      <div class="chart-card stat-wide"><h4>字段风险分布</h4><div class="chart-pie" data-high="${highCols}" data-medium="${mediumCols}" data-low="${lowCols}"></div></div>
      <div class="report-box stat-wide"><h4>数据库扫描报文</h4><p>${reportText}</p><ul><li>表名：${table.table_name}</li><li>字段风险：高 ${highCols} / 中 ${mediumCols} / 低 ${lowCols}</li></ul></div>
    `;
    window.PiiInsights?.renderAllPies(els.scanSummary);
    window.PiiInsights?.addHistory({
      task: '数据库扫描',
      title: table.table_name || 'MySQL 表扫描',
      risk: table.overall_risk_level,
      decision: table.decision,
      summary: `字段数 ${table.columns.length}，高/中/低 ${highCols}/${mediumCols}/${lowCols}`,
      recommendation: reportText,
      persist: false,
      detail: {
        report: reportText,
        metrics: [
          { label: '表名', value: table.table_name || '-' },
          { label: '字段数', value: table.columns.length },
          { label: '高/中/低', value: `${highCols}/${mediumCols}/${lowCols}` },
          { label: 'LLM', value: table.llm_used ? 'used' : 'fallback' },
        ],
        items: table.columns.map((col) => `${col.column_name}：${col.risk_level} / ${(col.detected_entities || []).join(', ') || '-'}`),
        raw: table,
      },
    });
    els.scanColumns.innerHTML = table.columns.map((col) => `
      <tr>
        <td>${col.column_name}</td>
        <td>${col.asset_type}</td>
        <td>${col.sensitivity_level}</td>
        <td>${col.risk_level}</td>
        <td>${(col.detected_entities || []).join(', ') || '-'}</td>
      </tr>
    `).join('');
    els.scanPolicy.innerHTML = (table.policy_hits || []).map((hit) => `
      <li><strong>${hit.title}</strong><span>${hit.basis}</span><small>${hit.recommended_action} / score=${hit.score}</small></li>
    `).join('');
  }

  async function testConnection() {
    setStatus('\u6b63\u5728\u6d4b\u8bd5 MySQL \u8fde\u63a5...');
    const data = await post('/api/db/mysql/test', config());
    setStatus(`\u8fde\u63a5\u6210\u529f\uff1a${data.host}:${data.port} / ${data.version}`, 'success');
  }

  async function setupDemo() {
    setStatus('\u6b63\u5728\u521b\u5efa\u6f14\u793a\u5e93...');
    const payload = { ...config(), database_name: (els.database.value.trim() || 'privacy_demo') };
    const data = await post('/api/db/mysql/setup-demo', payload);
    els.database.value = data.database;
    setStatus(`\u6f14\u793a\u5e93\u5df2\u521b\u5efa\uff1a${data.database}`, 'success');
    await loadCatalog();
    await loadTables();
  }

  async function loadCatalog() {
    setStatus('\u6b63\u5728\u52a0\u8f7d\u6570\u636e\u5e93\u76ee\u5f55...');
    const data = await post('/api/db/mysql/catalog', { ...config(), include_system: false });
    renderDatabases(data.databases || []);
    setStatus(`\u5df2\u52a0\u8f7d ${data.databases.length} \u4e2a\u6570\u636e\u5e93`, 'success');
  }

  async function loadTables() {
    const db = els.database.value.trim();
    if (!db) throw new Error('\u8bf7\u5148\u586b\u5199\u6570\u636e\u5e93\u540d');
    setStatus(`\u6b63\u5728\u52a0\u8f7d ${db} \u7684\u8868...`);
    const data = await post('/api/db/mysql/catalog', { ...config(), database: db, include_system: false });
    renderTables(data.tables || []);
    setStatus(`\u5df2\u52a0\u8f7d ${data.tables.length} \u5f20\u8868`, 'success');
  }

  async function previewTable() {
    const db = els.database.value.trim();
    const table = els.table.value;
    if (!db || !table) throw new Error('\u8bf7\u5148\u9009\u62e9\u6570\u636e\u5e93\u548c\u8868');
    setStatus(`\u6b63\u5728\u9884\u89c8 ${db}.${table}...`);
    const data = await post('/api/db/mysql/preview', { ...config(), database: db, table, limit: Number(els.limit.value || 20) });
    renderPreview(data);
    setStatus(`\u9884\u89c8\u5b8c\u6210\uff1a${db}.${table}`, 'success');
  }

  async function previewMaskedTable() {
    const db = els.database.value.trim();
    const table = els.table.value;
    if (!db || !table) throw new Error('请先选择数据库和表');
    setStatus(`正在生成 ${db}.${table} 的脱敏预览...`);
    const data = await post('/api/db/mysql/masked-preview', { ...config(), database: db, table, limit: Number(els.limit.value || 20) });
    renderMaskedPreview(data);
    setStatus(`脱敏预览完成：${db}.${table}`, 'success');
  }

  async function scanTable() {
    const db = els.database.value.trim();
    const table = els.table.value;
    if (!db || !table) throw new Error('\u8bf7\u5148\u9009\u62e9\u6570\u636e\u5e93\u548c\u8868');
    setStatus(`\u6b63\u5728\u626b\u63cf ${db}.${table}...`);
    const data = await post('/api/db/mysql/scan', {
      ...config(),
      database: db,
      table,
      limit: Number(els.limit.value || 100),
      use_llm: !!els.useLlm.checked,
      scene: els.scene.value,
    });
    renderScan(data);
    setStatus(`\u626b\u63cf\u5b8c\u6210\uff1a${db}.${table}`, 'success');
  }

  async function run(task) {
    try {
      await task();
    } catch (err) {
      setStatus(err.message || String(err), 'error');
    }
  }

  $('db-test-btn')?.addEventListener('click', () => run(testConnection));
  $('db-setup-btn')?.addEventListener('click', () => run(setupDemo));
  $('db-load-btn')?.addEventListener('click', () => run(loadCatalog));
  $('db-tables-btn')?.addEventListener('click', () => run(loadTables));
  $('db-preview-btn')?.addEventListener('click', () => run(previewTable));
  $('db-masked-btn')?.addEventListener('click', () => run(previewMaskedTable));
  $('db-scan-btn')?.addEventListener('click', () => run(scanTable));
})();
