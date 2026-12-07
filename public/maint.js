/* standy.best maintenance check. Loaded first on every page.
   When maintenance mode is on, visitors are sent to /maintenance/. Staff (with the maintenance
   permission) keep using the site and see a small bar. If anything goes wrong the page just shows. */
(function () {
    var p = location.pathname;
    if (/^\/(maintenance|api)(\/|$)/.test(p)) return;
    var h = document.documentElement, shown = false, KEY = 'stby_maint';
    function show() { if (!shown) { shown = true; h.style.visibility = ''; } }
    function cached() { try { var c = JSON.parse(sessionStorage.getItem(KEY) || 'null'); return c && Date.now() - c.t < 20000 ? c : null; } catch (e) { return null; } }
    function save(on) { try { sessionStorage.setItem(KEY, JSON.stringify({ on: on, t: Date.now() })); } catch (e) { /* storage blocked */ } }
    var c = cached();
    if (!c || c.on) { h.style.visibility = 'hidden'; setTimeout(show, 1500); }   // only hide while we don't know
    function bar(d) {
        function add() {
            if (!document.body || document.getElementById('maintBar')) return;
            var b = document.createElement('a');
            b.id = 'maintBar'; b.href = '/manage/'; b.textContent = 'Maintenance mode is ON. Only staff can see the site. Click to manage.';
            b.style.cssText = 'position:fixed;left:50%;bottom:12px;transform:translateX(-50%);z-index:2147483000;padding:8px 14px;border-radius:999px;background:#f59e0b;color:#000;font:700 12px system-ui,sans-serif;text-decoration:none;box-shadow:0 4px 20px rgba(0,0,0,.5)';
            document.body.appendChild(b);
        }
        if (document.body) add(); else document.addEventListener('DOMContentLoaded', add);
    }
    fetch('/api/maintenance', { credentials: 'same-origin', cache: 'no-store' })
        .then(function (r) { return r.json(); })
        .then(function (d) {
            save(!!d.on);
            if (d.on && !d.canToggle && !d.bypass) { location.replace('/maintenance/'); return; }
            if (d.on) bar(d);
            show();
        })
        .catch(show);
})();
