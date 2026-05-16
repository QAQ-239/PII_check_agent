(() => {
  const pages = Array.from(document.querySelectorAll('.workspace-page'));
  const navLinks = Array.from(document.querySelectorAll('a[href^="#"]'));
  const validIds = new Set(pages.map((page) => page.id));

  if (!pages.length) return;

  function normalizeHash() {
    const id = decodeURIComponent(window.location.hash.replace(/^#/, ''));
    return validIds.has(id) ? id : 'home';
  }

  function setActivePage(id, shouldScroll = true) {
    const activeId = validIds.has(id) ? id : 'home';
    pages.forEach((page) => {
      page.classList.toggle('is-active', page.id === activeId);
    });
    navLinks.forEach((link) => {
      const target = link.getAttribute('href')?.replace(/^#/, '');
      link.classList.toggle('is-active', target === activeId);
    });
    if (shouldScroll) {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  }

  navLinks.forEach((link) => {
    const target = link.getAttribute('href')?.replace(/^#/, '');
    if (!target || !validIds.has(target)) return;
    link.addEventListener('click', (event) => {
      event.preventDefault();
      if (normalizeHash() !== target) {
        history.pushState(null, '', `#${target}`);
      }
      setActivePage(target);
    });
  });

  window.addEventListener('popstate', () => setActivePage(normalizeHash(), false));
  window.addEventListener('hashchange', () => setActivePage(normalizeHash(), false));
  setActivePage(normalizeHash(), false);
})();
