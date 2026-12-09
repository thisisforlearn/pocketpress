(function () {
  'use strict';

  // No JS animation toggles; CSS removes them under reduced motion.
  var reduceMotion = false;
  try { reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches; } catch (e) {}
  void reduceMotion;
  function each(list, fn) { for (var i = 0; i < list.length; i++) fn(list[i], i); }
  function closestForm(el) {
    if (!el) return null;
    if (el.form) return el.form;
    var node = el.parentElement;
    while (node && node.tagName !== 'FORM') node = node.parentElement;
    return node;
  }
  // Theme toggle (#theme-toggle). Label names the NEXT action.
  var themeButton = null;
  var themeWired = false;
  function effectiveTheme() {
    var t = null;
    try { t = document.documentElement && document.documentElement.dataset ? document.documentElement.dataset.theme : null; } catch (e) {}
    if (t === 'dark' || t === 'light') return t;
    try { return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'; } catch (e) { return 'light'; }
  }
  function hasStoredTheme() {
    try {
      var v = window.localStorage ? window.localStorage.getItem('pocketpress-theme') : null;
      return v === 'dark' || v === 'light';
    } catch (e) { return false; }
  }
  function syncTheme() {
    var btn = themeButton;
    if (!btn) { try { btn = document.getElementById('theme-toggle'); } catch (e) {} }
    if (!btn) return;
    themeButton = btn;
    var eff = effectiveTheme();
    btn.setAttribute('aria-pressed', eff === 'dark' ? 'true' : 'false');
    btn.textContent = eff === 'dark' ? 'Light mode' : 'Dark mode';
  }
  function setupTheme() {
    var btn = null;
    try { btn = document.getElementById('theme-toggle'); } catch (e) {}
    if (!btn) return;
    themeButton = btn;
    syncTheme();
    if (themeWired) return;
    themeWired = true;
    btn.addEventListener('click', function () {
      var next = effectiveTheme() === 'dark' ? 'light' : 'dark';
      try { document.documentElement.dataset.theme = next; } catch (e) {}
      try { window.localStorage.setItem('pocketpress-theme', next); } catch (e) {}
      syncTheme();
    });
    try {
      var mq = window.matchMedia('(prefers-color-scheme: dark)');
      var onChange = function () { if (!hasStoredTheme()) syncTheme(); };
      if (mq.addEventListener) mq.addEventListener('change', onChange);
      else if (mq.addListener) mq.addListener(onChange);
    } catch (e) {}
  }
  try { setupTheme(); } catch (e) {}
  function setup() {
    // 1. Index filter via form[data-filter-index].
    try {
      var filterForm = document.querySelector('form[data-filter-index]');
      if (filterForm) {
        var filterInput = filterForm.querySelector('input[name="q"], input[type="search"], input[type="text"]');
        if (filterInput) {
          var scope = document.querySelector('[data-search-results]') || document;
          filterInput.addEventListener('input', function () {
            var q = (filterInput.value || '').trim().toLowerCase();
            each(scope.querySelectorAll('.index-row'), function (row) {
              var text = (row.textContent || '').toLowerCase();
              row.hidden = q === '' || text.indexOf(q) !== -1;
            });
          });
        }
      }
    } catch (e) {}
    // 2. Copy-link buttons.
    try {
      each(document.querySelectorAll('[data-copy-link]'), function (button) {
        var original = button.textContent;
        var timer = null;
        button.addEventListener('click', function (event) {
          if (event && event.preventDefault) event.preventDefault();
          var target = (button.getAttribute('data-copy-link') || '').trim() || window.location.href;
          function done() {
            button.textContent = 'Copied';
            if (timer) window.clearTimeout(timer);
            timer = window.setTimeout(function () { button.textContent = original; }, 1600);
          }
          function fallbackCopy() {
            try {
              var ta = document.createElement('textarea');
              ta.value = target;
              ta.setAttribute('readonly', '');
              ta.style.cssText = 'position:fixed;opacity:0';
              document.body.appendChild(ta);
              ta.select();
              var ok = document.execCommand('copy');
              document.body.removeChild(ta);
              if (ok) done();
            } catch (err) { /* silent */ }
          }
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(target).then(done, fallbackCopy);
          } else {
            fallbackCopy();
          }
        });
      });
    } catch (e) {}
    // 3. Editor preview via POST /api/preview (server sanitizes).
    try {
      if (typeof window.fetch === 'function') {
        each(document.querySelectorAll('textarea[data-preview-input], textarea[data-preview]'), function (field) {
          var form = closestForm(field);
          var byId = field.getAttribute('data-preview');
          var target = (form && form.querySelector('[data-preview-target]')) ||
            document.querySelector('[data-preview-target]') ||
            (byId ? document.getElementById(byId) : null) ||
            document.querySelector('[data-preview-for]');
          if (!target) return;
          var timer = null;
          var latest = 0;
          field.addEventListener('input', function () {
            if (timer) window.clearTimeout(timer);
            timer = window.setTimeout(function () {
              var token = '';
              var csrf = (form && form.querySelector('input[name="csrf"]')) ||
                document.querySelector('input[name="csrf"]');
              if (csrf) token = csrf.value || '';
              var mine = ++latest;
              window.fetch('/api/preview', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: 'body=' + encodeURIComponent(field.value || '') +
                  '&csrf=' + encodeURIComponent(token)
              }).then(function (res) {
                if (!res.ok) throw new Error('preview failed');
                return res.text();
              }).then(function (html) {
                if (mine === latest) target.innerHTML = html;
              }).catch(function () { /* keep the last preview */ });
            }, 350);
          });
        });
      }
    } catch (e) {}
    // 4. Character counters for textarea[data-count].
    try {
      each(document.querySelectorAll('textarea[data-count]'), function (field) {
        var parsed = parseInt(field.getAttribute('data-count'), 10);
        var fromAttr = parseInt(field.getAttribute('maxlength'), 10);
        var max = parsed > 0 ? parsed : (fromAttr > 0 ? fromAttr : 4000);

        var counter = null;
        var box = field.closest ? field.closest('.field') : null;
        if (box) counter = box.querySelector('[data-count-for]');
        if (!counter && field.parentElement) {
          counter = field.parentElement.querySelector('[data-count-for]');
        }
        if (!counter) {
          var next = field.nextElementSibling;
          while (next && !counter) {
            if (next.getAttribute && next.getAttribute('data-count-for') !== null) counter = next;
            else if (next.querySelector) counter = next.querySelector('[data-count-for]');
            next = next.nextElementSibling;
          }
        }
        if (!counter) {
          var all = document.querySelectorAll('[data-count-for]');
          if (all.length === 1) counter = all[0];
        }
        if (!counter) return;

        function update() { counter.textContent = (field.value || '').length + ' / ' + max; }
        field.addEventListener('input', update);
        update();
      });
    } catch (e) {}
    // 5. Theme toggle (also synced immediately above; re-synced here on DOMContentLoaded).
    try { setupTheme(); } catch (e) {}
  }
  // Defer-safe bootstrap.
  try {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', setup);
    else setup();
  } catch (e) {}
})();
