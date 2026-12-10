/* standy.best loading screen. An ASCII picture over the home page until the mods have loaded
   (never longer than maxMs). The picture and timings are set by the owner in Staff > Tools > Loading screen.
   The last settings are remembered in this browser so the screen shows instantly. */
(function () {
    'use strict';
    if (location.pathname !== '/' && location.pathname !== '/index.html') return;
    var DEFAULT = {
        enabled: true, once: true, minMs: 1200, maxMs: 5000, text: 'loading',
        art: [
            '      _                 _       _                _   ',
            '  ___| |_ __ _ _ __   __| |_   _| |__   ___  ___| |_ ',
            ' / __| __/ _` | \'_ \\ / _` | | | | \'_ \\ / _ \\/ __| __|',
            ' \\__ \\ || (_| | | | | (_| | |_| | |_) |  __/\\__ \\ |_ ',
            ' |___/\\__\\__,_|_| |_|\\__,_|\\__, |_.__/ \\___||___/\\__|',
            '                           |___/                     '
        ].join('\n')
    };
    var KEY = 'stby_loader_cfg', SEEN = 'stby_loader_seen';
    var preview = /[?&]loaderpreview=1\b/.test(location.search);
    var cfg = DEFAULT;
    try { cfg = Object.assign({}, DEFAULT, JSON.parse(localStorage.getItem(KEY) || '{}')); } catch (e) { /* storage blocked: defaults */ }
    // keep next visit's copy fresh
    function refresh() { try { fetch('/api/loader', { cache: 'no-cache' }).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) { if (d && typeof d.art === 'string') localStorage.setItem(KEY, JSON.stringify(d)); }).catch(function () {}); } catch (e) { /* ignore */ } }
    refresh();
    try { if (!preview && cfg.once && sessionStorage.getItem(SEEN)) return; } catch (e) { /* ignore */ }
    if (!cfg.enabled && !preview) return;
    try { sessionStorage.setItem(SEEN, '1'); } catch (e) { /* ignore */ }

    var min = Math.max(0, Math.min(10000, +cfg.minMs || 0)), max = Math.max(min, Math.min(15000, +cfg.maxMs || 5000));
    var st = document.createElement('style');
    st.textContent = '#stbyLoad{position:fixed;inset:0;z-index:2147483600;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:22px;padding:20px;background:radial-gradient(circle at 50% 40%,#17171a,#050506 70%);color:#e4e4e7;transition:opacity .45s ease;font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace}' +
        '#stbyLoad.out{opacity:0;pointer-events:none}' +
        '#stbyLoad pre{margin:0;max-width:100%;overflow:hidden;font-size:clamp(7px,1.9vw,15px);line-height:1.2;white-space:pre;text-align:left;text-shadow:0 0 14px rgba(228,228,231,.45)}' +
        '#stbyLoad .t{font-size:12px;letter-spacing:.3em;text-transform:uppercase;opacity:.7}' +
        '#stbyLoad .b{width:min(260px,70vw);height:3px;border-radius:3px;background:rgba(255,255,255,.12);overflow:hidden}' +
        '#stbyLoad .b i{display:block;height:100%;width:35%;border-radius:3px;background:linear-gradient(90deg,transparent,#e4e4e7,transparent);animation:stbyL 1.4s ease-in-out infinite}' +
        '@keyframes stbyL{from{transform:translateX(-100%)}to{transform:translateX(300%)}}' +
        '@media (prefers-reduced-motion:reduce){#stbyLoad .b i{animation:none;width:100%;opacity:.4}}';
    var box = document.createElement('div'); box.id = 'stbyLoad'; box.setAttribute('role', 'status'); box.setAttribute('aria-label', 'Loading');
    var pre = document.createElement('pre'); pre.setAttribute('aria-hidden', 'true'); pre.textContent = String(cfg.art || DEFAULT.art).slice(0, 4000);
    var t = document.createElement('div'); t.className = 't'; t.textContent = String(cfg.text || '').slice(0, 40);
    var bar = document.createElement('div'); bar.className = 'b'; bar.appendChild(document.createElement('i'));
    box.appendChild(pre); if (t.textContent) box.appendChild(t); box.appendChild(bar);
    document.documentElement.appendChild(st); document.documentElement.appendChild(box);
    document.documentElement.style.overflow = 'hidden';

    var start = Date.now(), gone = false, dots = 0;
    function loaded() {
        if (preview) return false;                                  // preview always runs the full time
        try { return document.readyState === 'complete' && postsLoaded === true; } catch (e) { return false; }
    }
    function hide() {
        if (gone) return; gone = true; clearInterval(timer);
        box.classList.add('out'); document.documentElement.style.overflow = '';
        setTimeout(function () { box.remove(); st.remove(); }, 600);
    }
    var timer = setInterval(function () {
        var el = Date.now() - start;
        if (t.textContent) t.textContent = String(cfg.text).slice(0, 40) + '.'.repeat(dots++ % 4);
        if (el >= max || (el >= min && loaded())) hide();
    }, 150);
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') hide(); });
    box.addEventListener('click', function () { if (Date.now() - start > 800) hide(); });
})();
