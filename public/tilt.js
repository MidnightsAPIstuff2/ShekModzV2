/* standy.best: cards, the stats panel and the big title lean toward your mouse (a little 3D),
 * and the soft light behind the glass shifts the other way. Off on touch screens and for "reduce motion". */
(function () {
  'use strict';
  if (window.__standyTilt) return;
  window.__standyTilt = true;
  var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  var fine = window.matchMedia && matchMedia('(hover: hover) and (pointer: fine)').matches;
  if (reduce || !fine) return;

  var SEL = '[data-tilt],#postsContainer>div,.mod,.tile,.post-card';
  var cur = null, px = 0, py = 0, raf = 0, bgRaf = 0, bx = 0, by = 0;

  function maxFor(el, r) {
    var d = parseFloat(el.getAttribute('data-tilt'));
    if (d > 0) return d;
    return Math.max(3.5, Math.min(9, 2600 / Math.max(r.width, r.height)));   // bigger things lean less
  }
  function apply() {
    raf = 0;
    if (!cur) return;
    var r = cur.getBoundingClientRect();
    var x = (px - r.left) / r.width, y = (py - r.top) / r.height;
    if (x < -0.05 || x > 1.05 || y < -0.05 || y > 1.05) return;
    var m = maxFor(cur, r);
    var ry = (x - 0.5) * 2 * m, rx = -(y - 0.5) * 2 * m;
    cur.style.transform = 'perspective(1000px) rotateX(' + rx.toFixed(2) + 'deg) rotateY(' + ry.toFixed(2) + 'deg) translateZ(0) scale3d(1.015,1.015,1.015)';
    cur.style.setProperty('--gx', Math.round(px - r.left) + 'px');
    cur.style.setProperty('--gy', Math.round(py - r.top) + 'px');
  }
  function release(el) {
    if (!el) return;
    el.classList.remove('tilt-live');
    el.style.transform = '';
  }
  document.addEventListener('pointermove', function (e) {
    if (e.pointerType && e.pointerType !== 'mouse') return;
    px = e.clientX; py = e.clientY;
    var t = e.target && e.target.closest ? e.target.closest(SEL) : null;
    if (t !== cur) { release(cur); cur = t; if (cur) cur.classList.add('tilt-live'); }
    if (cur && !raf) raf = requestAnimationFrame(apply);
    // background light drifts opposite to the pointer
    bx = (e.clientX / window.innerWidth - 0.5) * 2; by = (e.clientY / window.innerHeight - 0.5) * 2;
    if (!bgRaf) bgRaf = requestAnimationFrame(function () {
      bgRaf = 0;
      document.documentElement.style.setProperty('--px', bx.toFixed(3));
      document.documentElement.style.setProperty('--py', by.toFixed(3));
    });
  }, { passive: true });
  document.documentElement.addEventListener('pointerleave', function () { release(cur); cur = null; });
  window.addEventListener('blur', function () { release(cur); cur = null; });
  window.addEventListener('scroll', function () { if (cur && !raf) raf = requestAnimationFrame(apply); }, { passive: true });
})();
