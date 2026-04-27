(() => {
  const setText = (selector, text, all = false) => {
    const nodes = all ? document.querySelectorAll(selector) : [document.querySelector(selector)];
    nodes.forEach((node) => {
      if (node) node.textContent = text;
    });
  };

  const setHtmlLang = () => {
    document.documentElement.lang = 'zh-CN';
    document.title = '\u4e2a\u4eba\u4fe1\u606f\u5ba1\u6838 Demo';
  };

  const navCards = document.querySelectorAll('.nav-card');
  const stageHeads = document.querySelectorAll('.stage-head');
  const panels = document.querySelectorAll('.form-panel h3, .result-panel h3');
  const stageResultHeaders = document.querySelectorAll('.result-panel h4');

  setHtmlLang();
  setText('.brand-block h1', '\u4e2a\u4eba\u4fe1\u606f\u5ba1\u6838\u63a7\u5236\u53f0');
  setText('.brand-block .muted', '\u7edf\u4e00\u5904\u7406\u5355\u6761\u6587\u672c\u3001\u6587\u6863\u3001\u6279\u91cf\u6570\u636e\u548c\u6570\u636e\u5e93\u8868\u7684\u9690\u79c1\u98ce\u9669\u5ba1\u67e5\u3002');
  setText('.sidebar-note p', '\u63a8\u8350\u6d41\u7a0b\uff1a\u5148\u5728\u5355\u6761\u5ba1\u6838\u9a8c\u8bc1\u89c4\u5219\uff0c\u518d\u5207\u5230\u6587\u6863\u3001\u6279\u91cf\u6216\u6570\u636e\u5e93\u68c0\u6d4b\u505a\u5b8c\u6574\u6f14\u793a\u3002');

  if (navCards.length >= 4) {
    navCards[0].querySelector('strong').textContent = '\u5355\u6761\u5ba1\u6838';
    navCards[0].querySelector('small').textContent = '\u68c0\u6d4b\u4e00\u6bb5\u6587\u672c\uff0c\u67e5\u770b\u547d\u4e2d\u5b9e\u4f53\u4e0e\u8131\u654f\u7ed3\u679c\u3002';
    navCards[1].querySelector('strong').textContent = '\u6587\u6863\u5ba1\u6838';
    navCards[1].querySelector('small').textContent = '\u5904\u7406 PDF\u3001\u56fe\u7247\u548c DOCX\uff0c\u5e76\u5bfc\u51fa\u63a9\u7801\u7ed3\u679c\u3002';
    navCards[2].querySelector('strong').textContent = '\u6279\u91cf\u5ba1\u6838';
    navCards[2].querySelector('small').textContent = '\u4e00\u6b21\u4e0a\u4f20\u591a\u6761\u6570\u636e\uff0c\u5e76\u5bfc\u51fa JSON \u6216 CSV \u7ed3\u679c\u3002';
    navCards[3].querySelector('strong').textContent = '\u6570\u636e\u5e93\u7ba1\u7406';
    navCards[3].querySelector('small').textContent = '\u8fde\u63a5 MySQL\u3001\u6d4f\u89c8\u8868\u6570\u636e\uff0c\u5e76\u76f4\u63a5\u89e6\u53d1\u7ed3\u6784\u5316\u68c0\u6d4b\u3002';
  }

  if (stageHeads.length >= 4) {
    stageHeads[0].querySelector('h2').textContent = '\u5355\u6761\u5ba1\u6838';
    stageHeads[0].querySelector('.muted').textContent = '\u652f\u6301 rule\u3001presidio\u3001llm \u4e09\u79cd\u5f15\u64ce\uff0c\u9ed8\u8ba4\u4f7f\u7528 auto \u81ea\u52a8\u9009\u62e9\u3002';
    stageHeads[1].querySelector('h2').textContent = '\u6587\u6863\u5ba1\u6838';
    stageHeads[1].querySelector('.muted').textContent = '\u4e0a\u4f20 PDF\u3001\u56fe\u7247\u6216 DOCX\uff0c\u652f\u6301 OCR \u548c\u63a9\u7801\u6587\u4ef6\u5bfc\u51fa\u3002';
    stageHeads[2].querySelector('h2').textContent = '\u6279\u91cf\u5ba1\u6838';
    stageHeads[2].querySelector('.muted').textContent = '\u4e0a\u4f20 .txt\u3001.csv\u3001.json \u6216 .jsonl \u6587\u4ef6\uff0c\u5bfc\u51fa JSON \u6216 CSV \u7ed3\u679c\u3002';
    stageHeads[3].querySelector('h2').textContent = '\u6570\u636e\u5e93\u7ba1\u7406';
    stageHeads[3].querySelector('.muted').textContent = '\u8fde\u63a5 MySQL\uff0c\u521b\u5efa\u6f14\u793a\u5e93\uff0c\u9884\u89c8\u8868\u6570\u636e\uff0c\u5e76\u76f4\u63a5\u89e6\u53d1\u7ed3\u6784\u5316\u68c0\u6d4b\u6d41\u7a0b\u3002';
  }

  const labels = Array.from(document.querySelectorAll('label'));
  const replaceLabel = (index, text) => { if (labels[index]) labels[index].childNodes[0].nodeValue = text; };
  replaceLabel(0, '\u6587\u6863 ID');
  replaceLabel(1, '\u4e25\u683c\u7ea7\u522b');
  replaceLabel(2, '\u68c0\u6d4b\u5f15\u64ce');
  replaceLabel(3, '\u5904\u7406\u52a8\u4f5c');
  replaceLabel(4, '\u5ba1\u6838\u6587\u672c');
  replaceLabel(5, '\u4e0a\u4f20\u6587\u4ef6');
  replaceLabel(6, '\u4e25\u683c\u7ea7\u522b');
  replaceLabel(7, '\u68c0\u6d4b\u5f15\u64ce');
  replaceLabel(8, '\u5904\u7406\u52a8\u4f5c');
  replaceLabel(9, 'OCR \u5f15\u64ce');
  replaceLabel(12, '\u4e0a\u4f20\u6587\u4ef6');
  replaceLabel(13, '\u4e25\u683c\u7ea7\u522b');
  replaceLabel(14, '\u68c0\u6d4b\u5f15\u64ce');
  replaceLabel(15, '\u5904\u7406\u52a8\u4f5c');
  replaceLabel(16, 'Host');
  replaceLabel(17, 'Port');
  replaceLabel(18, 'User');
  replaceLabel(19, 'Password');
  replaceLabel(20, 'Database');
  replaceLabel(21, 'Table');
  replaceLabel(22, '\u9884\u89c8 / \u626b\u63cf\u884c\u6570');
  replaceLabel(23, '\u573a\u666f');

  const inlineChecks = document.querySelectorAll('.inline-check');
  if (inlineChecks.length >= 3) {
    inlineChecks[0].lastChild.nodeValue = ' \u542f\u7528 OCR';
    inlineChecks[1].lastChild.nodeValue = ' \u751f\u6210\u63a9\u7801\u6587\u4ef6';
    inlineChecks[2].lastChild.nodeValue = ' \u626b\u63cf\u65f6\u542f\u7528 LLM \u5408\u89c4\u63a8\u7406';
  }

  document.querySelector('textarea[name="text"]').value ||= '\u59d3\u540d\uff1a\u5f20\u4e09\uff0c\u8eab\u4efd\u8bc1\u53f7\uff1a11010519491231002X\uff0c\u624b\u673a\u53f7\uff1a13800138000';
  setText('.form-panel h3', '\u5ba1\u6838\u8f93\u5165');
  if (panels.length >= 8) {
    panels[0].textContent = '\u5ba1\u6838\u8f93\u5165';
    panels[1].textContent = '\u5ba1\u6838\u7ed3\u679c';
    panels[2].textContent = '\u6587\u6863\u8f93\u5165';
    panels[3].textContent = '\u6587\u6863\u7ed3\u679c';
    panels[4].textContent = '\u6279\u91cf\u8f93\u5165';
    panels[5].textContent = '\u6279\u91cf\u7ed3\u679c';
    panels[6].textContent = '\u8fde\u63a5\u4e0e\u6f14\u793a\u5e93';
    panels[7].textContent = '\u9884\u89c8\u4e0e\u626b\u63cf';
  }

  const buttons = Array.from(document.querySelectorAll('button'));
  const buttonTexts = [
    '\u5f00\u59cb\u5355\u6761\u5ba1\u6838',
    '\u5f00\u59cb\u6587\u6863\u5ba1\u6838',
    '\u5f00\u59cb\u6279\u91cf\u5ba1\u6838',
    '\u6d4b\u8bd5\u8fde\u63a5',
    '\u521b\u5efa\u6f14\u793a\u5e93',
    '\u52a0\u8f7d\u6570\u636e\u5e93',
    '\u52a0\u8f7d\u8868\u5217\u8868',
    '\u9884\u89c8\u8868\u6570\u636e',
    '\u8131\u654f\u9884\u89c8',
    '\u626b\u63cf\u5f53\u524d\u8868',
  ];
  buttonTexts.forEach((text, idx) => { if (buttons[idx]) buttons[idx].textContent = text; });

  const h4s = Array.from(document.querySelectorAll('h4'));
  const h4Texts = [
    '\u547d\u4e2d\u9879', '\u8131\u654f\u7ed3\u679c', '\u8131\u654f\u9884\u89c8', '\u5206\u9875\u6458\u8981',
    '\u8bb0\u5f55\u6458\u8981', '\u6570\u636e\u5e93\u5217\u8868', '\u8868\u5217\u8868', '\u539f\u59cb\u9884\u89c8', '\u8131\u654f\u9884\u89c8', '\u626b\u63cf\u7ed3\u679c', '\u547d\u4e2d\u89c4\u5219'
  ];
  h4Texts.forEach((text, idx) => { if (h4s[idx]) h4s[idx].textContent = text; });

  const emptyStates = document.querySelectorAll('.empty-state');
  if (emptyStates.length >= 3) {
    emptyStates[0].textContent = '\u63d0\u4ea4\u4e00\u6bb5\u6587\u672c\u540e\uff0c\u8fd9\u91cc\u4f1a\u663e\u793a\u5ba1\u6838\u7ed3\u679c\u3002';
    emptyStates[1].textContent = '\u4e0a\u4f20\u6587\u6863\u540e\uff0c\u8fd9\u91cc\u4f1a\u663e\u793a OCR \u5ba1\u6838\u7ed3\u679c\u3002';
    emptyStates[2].textContent = '\u4e0a\u4f20\u6279\u91cf\u6587\u4ef6\u540e\uff0c\u8fd9\u91cc\u4f1a\u663e\u793a\u7ed3\u679c\u3002';
  }

  const actionLinks = document.querySelectorAll('.action-link');
  if (actionLinks.length >= 1) actionLinks[0].childNodes[0].nodeValue = '\u4e0b\u8f7d\u63a9\u7801\u7ed3\u679c';
  if (actionLinks.length >= 2) actionLinks[1].textContent = '\u4e0b\u8f7d JSON';
  if (actionLinks.length >= 3) actionLinks[2].textContent = '\u4e0b\u8f7d CSV';

  const inputs = document.querySelectorAll('input');
  if (inputs[6]) inputs[6].placeholder = '\u8f93\u5165 MySQL \u5bc6\u7801';
  if (inputs[7]) inputs[7].placeholder = '\u4f8b\u5982\uff1aprivacy_demo';
  const previewMeta = document.getElementById('db-preview-meta');
  const maskedMeta = document.getElementById('db-masked-meta');
  if (previewMeta) previewMeta.textContent = '\u5c1a\u672a\u9884\u89c8\u4efb\u4f55\u8868\u3002';
  if (maskedMeta) maskedMeta.textContent = '\u5c1a\u672a\u751f\u6210\u8131\u654f\u9884\u89c8\u3002';
})();
