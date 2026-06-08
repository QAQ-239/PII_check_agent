(() => {
  const loginScreen = document.getElementById('login-screen');
  const appShell = document.getElementById('app-shell');
  const loginForm = document.getElementById('login-form');
  const loginStatus = document.getElementById('login-status');
  const logoutButton = document.getElementById('logout-button');
  const AUTH_KEY = 'pii_security_check_auth';
  const LOGIN_USER = 'admin';
  const LOGIN_PASSWORD_SHA256 = '8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92';

  function sha256HexFallback(value) {
    const bytes = new TextEncoder().encode(value);
    const words = [];
    for (let i = 0; i < bytes.length; i += 1) words[i >> 2] |= bytes[i] << (24 - (i % 4) * 8);
    const bitLength = bytes.length * 8;
    words[bitLength >> 5] |= 0x80 << (24 - bitLength % 32);
    words[(((bitLength + 64) >> 9) << 4) + 15] = bitLength;
    const k = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const rotr = (n, x) => (x >>> n) | (x << (32 - n));
    for (let i = 0; i < words.length; i += 16) {
      const w = new Array(64);
      for (let j = 0; j < 16; j += 1) w[j] = words[i + j] | 0;
      for (let j = 16; j < 64; j += 1) {
        const s0 = rotr(7, w[j - 15]) ^ rotr(18, w[j - 15]) ^ (w[j - 15] >>> 3);
        const s1 = rotr(17, w[j - 2]) ^ rotr(19, w[j - 2]) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let j = 0; j < 64; j += 1) {
        const s1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + s1 + ch + k[j] + w[j]) | 0;
        const s0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (s0 + maj) | 0;
        h = g; g = f; f = e; e = (d + temp1) | 0; d = c; c = b; b = a; a = (temp1 + temp2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    return [h0,h1,h2,h3,h4,h5,h6,h7].map((h) => (h >>> 0).toString(16).padStart(8, '0')).join('');
  }

  async function sha256Hex(value) {
    if (window.crypto?.subtle) {
      const encoder = new TextEncoder();
      const digest = await window.crypto.subtle.digest('SHA-256', encoder.encode(value));
      return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
    }
    return sha256HexFallback(value);
  }

  function setAuthed(isAuthed) {
    if (appShell) appShell.hidden = !isAuthed;
    if (loginScreen) loginScreen.hidden = isAuthed;
  }

  function isAuthed() {
    return sessionStorage.getItem(AUTH_KEY) === 'ok';
  }

  loginForm?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const username = (document.getElementById('login-username')?.value || '').trim();
    const password = document.getElementById('login-password')?.value || '';
    const passwordHash = await sha256Hex(password);
    if (username === LOGIN_USER && passwordHash === LOGIN_PASSWORD_SHA256) {
      sessionStorage.setItem(AUTH_KEY, 'ok');
      if (loginStatus) {
        loginStatus.hidden = true;
        loginStatus.textContent = '';
        loginStatus.dataset.tone = '';
      }
      setAuthed(true);
      setActivePage(normalizeHash(), false);
    } else if (loginStatus) {
      loginStatus.hidden = false;
      loginStatus.textContent = '用户名或密码错误。';
      loginStatus.dataset.tone = 'error';
    }
  });

  logoutButton?.addEventListener('click', () => {
    sessionStorage.removeItem(AUTH_KEY);
    setAuthed(false);
  });

  const pages = Array.from(document.querySelectorAll('.workspace-page'));
  const navLinks = Array.from(document.querySelectorAll('a[href^="#"]'));
  const moduleSelects = Array.from(document.querySelectorAll('[data-module-select]'));
  const validIds = new Set(pages.map((page) => page.id));
  const navGroupTarget = {
    'knowledge-browser': 'rule-ingest',
  };

  function normalizeHash() {
    const id = decodeURIComponent(window.location.hash.replace(/^#/, ''));
    return validIds.has(id) ? id : 'home';
  }

  function syncModuleSelects(activeId) {
    const value = `#${activeId}`;
    moduleSelects.forEach((select) => {
      const hasOption = Array.from(select.options || []).some((option) => option.value === value);
      if (hasOption) select.value = value;
    });
  }

  function setActivePage(id, shouldScroll = true) {
    if (!pages.length || !isAuthed()) return;
    const activeId = validIds.has(id) ? id : 'home';
    const groupedActiveId = navGroupTarget[activeId] || activeId;
    pages.forEach((page) => {
      page.classList.toggle('is-active', page.id === activeId);
    });
    navLinks.forEach((link) => {
      const target = link.getAttribute('href')?.replace(/^#/, '');
      link.classList.toggle('is-active', target === groupedActiveId);
    });
    syncModuleSelects(activeId);
    if (shouldScroll) {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  }

  function navigateTo(target) {
    if (!target || !validIds.has(target) || !isAuthed()) return;
    if (normalizeHash() !== target) {
      history.pushState(null, '', `#${target}`);
    }
    setActivePage(target);
  }

  navLinks.forEach((link) => {
    const target = link.getAttribute('href')?.replace(/^#/, '');
    if (!target || !validIds.has(target)) return;
    link.addEventListener('click', (event) => {
      event.preventDefault();
      navigateTo(target);
    });
  });

  moduleSelects.forEach((select) => {
    select.addEventListener('change', () => {
      const target = select.value.replace(/^#/, '');
      navigateTo(target);
    });
  });

  window.addEventListener('popstate', () => setActivePage(normalizeHash(), false));
  window.addEventListener('hashchange', () => setActivePage(normalizeHash(), false));
  setAuthed(isAuthed());
  setActivePage(normalizeHash(), false);
})();
