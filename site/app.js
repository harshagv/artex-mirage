/* ARTEX Mirage — site motion layer.
 * Dependency-free, self-hosted vanilla JS. No third-party code, no network
 * requests, no cookies, no storage. Everything degrades to the static page:
 * if this file never runs, the CSS layer still delivers the reveals and
 * micro-interactions, and the content is unchanged.
 *
 * What lives here:
 *   1. a particle-network field behind the hero (canvas 2D),
 *   2. a pinned, scroll-stepped walkthrough of the architecture diagram,
 *   3. a copy button on each command,
 *   4. a replay of the detection check's output, and
 *   5. the figure that follows the "be the attacker" steps.
 * Under prefers-reduced-motion 1, 2 and 4 are off, and 5 changes without
 * moving. */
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

  /* ===================================================================
     3. Copy buttons on commands
     =================================================================== */
  function initCopy() {
    if (!navigator.clipboard) return;   // absent on plain http: show no button
    Array.prototype.forEach.call(document.querySelectorAll("pre.cmd"), function (pre) {
      var wrap = document.createElement("div");
      wrap.className = "cmd-wrap";
      pre.parentNode.insertBefore(wrap, pre);
      wrap.appendChild(pre);
      var b = document.createElement("button"), t;
      b.type = "button"; b.className = "copy"; b.textContent = "Copy";
      b.setAttribute("aria-live", "polite");
      function say(text, ok) {
        b.textContent = text; b.classList.toggle("done", ok);
        clearTimeout(t);
        t = setTimeout(function () { b.textContent = "Copy"; b.classList.remove("done"); }, 1800);
      }
      b.addEventListener("click", function () {
        navigator.clipboard.writeText(pre.textContent.trim()).then(
          function () { say("Copied", true); },
          function () { say("Failed", false); });
      });
      wrap.appendChild(b);
    });
  }

  /* ===================================================================
     4. Terminal replay
     The transcript is already in the page. This hides its lines, keeping
     their space so nothing shifts, and shows them again one at a time.
     =================================================================== */
  function initTerm() {
    var term = document.querySelector("[data-term]");
    if (!term || reduce || !("IntersectionObserver" in window)) return;
    var lines = Array.prototype.slice.call(term.querySelectorAll(".ln"));
    var cmd = lines[0], text = cmd.textContent, timer = 0;

    function reset() {
      clearTimeout(timer);
      cmd.textContent = text;
      cmd.classList.remove("typing");
      lines.forEach(function (l) { l.classList.add("wait"); });
    }
    function show(i) {
      if (i >= lines.length) return;
      lines[i].classList.remove("wait");
      timer = setTimeout(function () { show(i + 1); }, /^==/.test(lines[i].textContent) ? 420 : 170);
    }
    function type(n) {
      cmd.textContent = text.slice(0, n);
      if (n < text.length) { timer = setTimeout(function () { type(n + 1); }, 34); return; }
      timer = setTimeout(function () { cmd.classList.remove("typing"); show(1); }, 380);
    }
    function play() { reset(); cmd.classList.remove("wait"); cmd.classList.add("typing"); type(2); }

    var b = document.createElement("button");
    b.type = "button"; b.className = "replay"; b.textContent = "Replay";
    b.addEventListener("click", play);
    term.querySelector("figcaption").appendChild(b);

    reset();
    var io = new IntersectionObserver(function (es) {
      if (!es[0].isIntersecting) return;
      io.disconnect(); play();
    }, { threshold: 0.35 });
    io.observe(term);
  }

  /* ===================================================================
     5. The trail: the figure shows the step being read
     Wide screens only, where the figure stays beside the steps. Elsewhere
     it keeps its finished state and its own caption.
     =================================================================== */
  function initTrail() {
    var trail = document.querySelector("[data-trail]");
    if (!trail) return;
    var fig = trail.querySelector(".trail-fig");
    var cap = trail.querySelector("[data-trail-caption]");
    var steps = Array.prototype.slice.call(trail.querySelectorAll("[data-trail-steps] > li"));
    var rest = cap.textContent, cur = 0, ticking = false;

    function set(n) {
      if (n === cur) return;
      cur = n;
      if (n) fig.setAttribute("data-step", n); else fig.removeAttribute("data-step");
      cap.textContent = n ? steps[n - 1].getAttribute("data-caption") : rest;
      steps.forEach(function (li, i) { li.classList.toggle("on", i === n - 1); });
    }
    function update() {
      ticking = false;
      if (window.innerWidth < 860) { set(0); return; }
      var line = window.innerHeight * 0.45, n = 1;
      steps.forEach(function (li, i) { if (li.getBoundingClientRect().top <= line) n = i + 1; });
      set(n);
    }
    function ask() { if (!ticking) { ticking = true; requestAnimationFrame(update); } }
    window.addEventListener("scroll", ask, { passive: true });
    window.addEventListener("resize", ask, { passive: true });
    update();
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
  initCopy();
  initTerm();
  initTrail();
})();
