/* Runs before the page paints so the saved theme is applied without a flash. */
(function () {
  'use strict';
  var stored = null;
  try { stored = localStorage.getItem('keyvault.theme'); } catch (e) { /* storage disabled */ }
  var pref = stored === 'light' || stored === 'dark' ? stored : 'system';
  var dark = true;
  if (pref === 'system') {
    dark = !(window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches);
  } else {
    dark = pref === 'dark';
  }
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  var meta = document.getElementById('themeColor');
  if (meta) meta.setAttribute('content', dark ? '#0d1015' : '#f5f6f8');
})();
