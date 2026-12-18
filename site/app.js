/* ARTEX Mirage — site motion layer.
 * Dependency-free, self-hosted vanilla JS. No third-party code, no network
 * requests, no cookies, no storage. Everything degrades to the static page:
 * if this file never runs, the CSS layer still delivers the reveals and
 * micro-interactions, and the content is unchanged.
 *
 * Two enhancements live here:
 *   1. a particle-network field behind the hero (canvas 2D), and
 *   2. a pinned, scroll-stepped walkthrough of the architecture diagram.
 * Both are switched off under prefers-reduced-motion. */
(function () {
  "use strict";

  var root = document.documentElement;
  root.classList.add("js");

  var reduceMQ = window.matchMedia("(prefers-reduced-motion: reduce)");
  var reduce = reduceMQ.matches;

  /* small helper: #rrggbb (or #rgb) -> "r,g,b" for rgba() strings */
  function rgbTriplet(hex, fallback) {
    hex = (hex || "").trim();
    var m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(hex);
    if (!m) return fallback;
    var h = m[1];
    if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
    var n = parseInt(h, 16);
    return (n >> 16 & 255) + "," + (n >> 8 & 255) + "," + (n & 255);
  }

  /* ===================================================================
     1. Hero particle network
     =================================================================== */
  function initHero() {
    var canvas = document.querySelector(".hero-fx");
    if (!canvas || reduce) { if (canvas) canvas.style.display = "none"; return; }
    var ctx = canvas.getContext("2d", { alpha: true });
    if (!ctx) { canvas.style.display = "none"; return; }

    var css = getComputedStyle(root);
    var accent = rgbTriplet(css.getPropertyValue("--accent"), "94,194,168");

    var w = 0, h = 0, dpr = 1, nodes = [], raf = 0, running = false, visible = true;
    var LINK = 132;          // px distance within which two nodes are linked
    var pointer = { x: -1e4, y: -1e4, on: false };

    function resize() {
      var r = canvas.getBoundingClientRect();
      w = r.width; h = r.height;
      if (w <= 0 || h <= 0) return;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      var target = Math.round(Math.min(96, (w * h) / 13000));
      if (target !== nodes.length) build(target);
    }

    function build(n) {
      nodes = [];
      for (var i = 0; i < n; i++) {
        nodes.push({
          x: Math.random() * w,
          y: Math.random() * h,
          vx: (Math.random() - 0.5) * 0.28,
          vy: (Math.random() - 0.5) * 0.28
        });
      }
    }

    function step() {
      ctx.clearRect(0, 0, w, h);
      var i, j, a, b, dx, dy, d, o;
      for (i = 0; i < nodes.length; i++) {
        a = nodes[i];
        a.x += a.vx; a.y += a.vy;
        if (a.x < 0) { a.x = 0; a.vx = -a.vx; } else if (a.x > w) { a.x = w; a.vx = -a.vx; }
        if (a.y < 0) { a.y = 0; a.vy = -a.vy; } else if (a.y > h) { a.y = h; a.vy = -a.vy; }
        /* gentle drift toward the pointer, so the field reacts to the cursor */
        if (pointer.on) {
          dx = pointer.x - a.x; dy = pointer.y - a.y; d = Math.hypot(dx, dy);
          if (d < 160 && d > 0.01) { a.vx += (dx / d) * 0.006; a.vy += (dy / d) * 0.006; }
        }
        /* friction keeps velocities bounded */
        a.vx *= 0.995; a.vy *= 0.995;
      }
      ctx.lineWidth = 1;
      for (i = 0; i < nodes.length; i++) {
        a = nodes[i];
        for (j = i + 1; j < nodes.length; j++) {
          b = nodes[j];
          dx = a.x - b.x; dy = a.y - b.y;
          d = Math.hypot(dx, dy);
          if (d < LINK) {
            o = (1 - d / LINK) * 0.34;
            ctx.strokeStyle = "rgba(" + accent + "," + o.toFixed(3) + ")";
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
          }
        }
      }
      ctx.fillStyle = "rgba(" + accent + ",0.85)";
      for (i = 0; i < nodes.length; i++) {
        a = nodes[i];
        ctx.beginPath(); ctx.arc(a.x, a.y, 1.6, 0, 6.2832); ctx.fill();
      }
    }

    function loop() { step(); raf = requestAnimationFrame(loop); }
    function start() { if (!running && visible) { running = true; raf = requestAnimationFrame(loop); } }
    function stop() { running = false; if (raf) cancelAnimationFrame(raf); raf = 0; }

    /* pause when the hero is off-screen or the tab is hidden (battery) */
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (es) {
        visible = es[0].isIntersecting;
        if (visible) start(); else stop();
      }, { threshold: 0 }).observe(canvas);
    }
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) stop(); else start();
    });

    window.addEventListener("resize", debounce(resize, 150), { passive: true });
    window.addEventListener("pointermove", function (e) {
      var r = canvas.getBoundingClientRect();
      pointer.x = e.clientX - r.left; pointer.y = e.clientY - r.top; pointer.on = true;
    }, { passive: true });
    window.addEventListener("pointerleave", function () { pointer.on = false; });

    /* recolour if the OS theme flips while the page is open */
    var themeMQ = window.matchMedia("(prefers-color-scheme: dark)");
    addMQListener(themeMQ, function () {
      accent = rgbTriplet(getComputedStyle(root).getPropertyValue("--accent"), accent);
    });

    resize();
    requestAnimationFrame(function () { canvas.classList.add("on"); });
    start();
  }

  /* ===================================================================
     2. Pinned, scroll-stepped architecture scene
     =================================================================== */
  function initArch() {
    var scene = document.querySelector("[data-arch-scene]");
    if (!scene) return;
    var notes = Array.prototype.slice.call(scene.querySelectorAll("[data-arch-notes] > li"));
    var svg = scene.querySelector(".arch svg");
    if (!notes.length || !svg) return;

    /* only pin on wider viewports with motion allowed; otherwise leave the
       section in normal flow with every note fully legible (the CSS default) */
    function wide() { return window.innerWidth >= 860 && !reduceMQ.matches; }
    var groups = Array.prototype.slice.call(svg.querySelectorAll("g[id]"));
    var cur = -1;

    function setStage(i) {
      if (i === cur) return;
      cur = i;
      for (var n = 0; n < notes.length; n++) {
        notes[n].classList.toggle("active", n === i);
      }
      var hot = (notes[i].getAttribute("data-hot") || "").split(/\s+/);
      for (var g = 0; g < groups.length; g++) {
        var on = hot.indexOf(groups[g].id) !== -1;
        groups[g].classList.toggle("hot", on);
        groups[g].classList.toggle("dim", !on);
      }
    }

    function clearStage() {
      cur = -1;
      for (var n = 0; n < notes.length; n++) notes[n].classList.remove("active");
      for (var g = 0; g < groups.length; g++) groups[g].classList.remove("hot", "dim");
    }

    var ticking = false;
    function onScroll() {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(function () {
        ticking = false;
        if (!root.classList.contains("arch-pin")) return;
        var r = scene.getBoundingClientRect();
        var span = r.height - window.innerHeight;
        var p = span > 0 ? (-r.top) / span : 0;
        p = Math.max(0, Math.min(0.9999, p));
        setStage(Math.min(notes.length - 1, Math.floor(p * notes.length)));
      });
    }

    function apply() {
      if (wide()) {
        if (!root.classList.contains("arch-pin")) {
          root.classList.add("arch-pin");
          setStage(0);
        }
      } else if (root.classList.contains("arch-pin")) {
        root.classList.remove("arch-pin");
        clearStage();
      }
    }

    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", debounce(function () { apply(); onScroll(); }, 150), { passive: true });
    addMQListener(reduceMQ, function () { reduce = reduceMQ.matches; apply(); });
    apply();
    onScroll();
  }

  /* ---- tiny utilities ------------------------------------------------ */
  function debounce(fn, ms) {
    var t;
    return function () {
      var args = arguments, self = this;
      clearTimeout(t);
      t = setTimeout(function () { fn.apply(self, args); }, ms);
    };
  }
  function addMQListener(mq, fn) {
    if (mq.addEventListener) mq.addEventListener("change", fn);
    else if (mq.addListener) mq.addListener(fn); /* older Safari */
  }

  initHero();
  initArch();
})();
