// Runs before the page is drawn, so that it never flashes in the wrong colours. "auto" follows the computer.
(() => {
  const dark = matchMedia('(prefers-color-scheme: dark)');
  const apply = () => {
    let choice = 'auto';
    try { choice = localStorage.getItem('theme') || 'auto'; } catch { /* storage is switched off */ }
    document.documentElement.dataset.theme = choice === 'dark' || (choice === 'auto' && dark.matches) ? 'dark' : 'light';
  };
  apply();
  dark.addEventListener('change', apply);
  addEventListener('storage', apply);
  addEventListener('theme', apply);
})();
