/* Bug Risk Radar page behavior: theme, the 100-bug budget and the text reader. No frameworks. */
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var NAMES = { ridge: "Bug Risk Radar", epss: "EPSS", cvss: "CVSS ranking", random: "Random" };

  // ---------------------------------------------------------------- theme
  var root = document.documentElement, btn = $("theme");
  function theme() {
    var t = root.getAttribute("data-theme");
    return t || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  }
  function syncTheme() {
    var dark = theme() === "dark";
    btn.setAttribute("aria-pressed", dark ? "true" : "false");
    btn.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
  }
  btn.addEventListener("click", function () {
    var next = theme() === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("brr-theme", next); } catch (e) { /* storage blocked: keep the choice for this visit */ }
    syncTheme();
  });
  syncTheme();

  function pct(x, digits) { return (100 * x).toFixed(digits === undefined ? 0 : digits) + "%"; }
  function esc(s) { return s.replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }

  // ---------------------------------------------------------------- the 100-bug budget
  fetch("assets/budget.json").then(function (r) { return r.json(); }).then(initBudget).catch(function () {
    $("field-caption").textContent = "The budget data could not be loaded.";
  });

  function initBudget(B) {
    var n = B.n_exploited, C = B.cves, slider = $("k"), field = $("field"), dots = [];
    $("n-exp").textContent = n;
    $("hero-avg").textContent = (Math.round(B.avg_per_full_month / 100) * 100).toLocaleString("en-US");
    var lit = new Uint8Array(n);
    // ticks at their true place on the track (the thumb centre runs from half a thumb in to half a thumb from the end)
    var lo = +slider.min, hi = +slider.max;
    document.querySelectorAll(".ticks span").forEach(function (t) {
      var f = (+t.dataset.v - lo) / (hi - lo);
      t.style.left = "calc(var(--thumb) / 2 + " + f + " * (100% - var(--thumb)))";
    });

    // one column per month, dots stacked from the bottom
    var cols = B.months.map(function (m, i) {
      var col = document.createElement("div");
      col.className = "col";
      var lab = document.createElement("span");
      lab.className = "m";
      var mo = +m.slice(5, 7);
      lab.textContent = mo === 1 ? m.slice(2, 4) : MON[mo - 1][0];
      lab.title = MON[mo - 1] + " " + m.slice(0, 4);
      col.appendChild(lab);
      field.appendChild(col);
      return col;
    });
    for (var i = 0; i < n; i++) {
      var d = document.createElement("button");
      d.type = "button";
      d.className = "dot";
      d.tabIndex = i === 0 ? 0 : -1;
      d.dataset.i = i;
      cols[C.month[i]].appendChild(d);
      dots.push(d);
    }
    // keyboard order follows the visual order: month by month, bottom to top
    var order = dots.slice().sort(function (a, b) {
      var ia = +a.dataset.i, ib = +b.dataset.i;
      return C.month[ia] - C.month[ib] || ia - ib;
    });
    order.forEach(function (d, j) { d.dataset.pos = j; d.tabIndex = j === 0 ? 0 : -1; });

    function method() { return document.querySelector('input[name="method"]:checked').value; }
    function bi(k) { return B.budgets.indexOf(k); }

    function info(i) {
      var m = method(), k = +slider.value, mo = B.months[C.month[i]];
      var when = MON[+mo.slice(5, 7) - 1] + " " + mo.slice(0, 4);
      var how = m === "random" ? "random picks" : "rank " + C["rank_" + m][i].toLocaleString("en-US") + " of its month under " + NAMES[m];
      $("dot-info").innerHTML = "<b>" + esc(C.id[i]) + "</b> · " + esc(C.vendor[i]) + " · " + when + " · " + how + " · " +
        (lit[i] ? "caught at " + k + " a month" : "missed at " + k + " a month");
    }

    function render() {
      var k = +slider.value, m = method(), j = bi(k);
      $("k-out").textContent = k;
      if (m === "random") {
        lit.fill(0);
        var N = Math.round(B.recall.random[j] * n);
        for (var r = 0; r < N; r++) lit[B.random_order[r]] = 1;
      } else {
        var rk = C["rank_" + m];
        for (var q = 0; q < n; q++) lit[q] = rk[q] <= k ? 1 : 0;
      }
      var caught = 0;
      for (var t = 0; t < n; t++) { dots[t].classList.toggle("on", !!lit[t]); caught += lit[t]; }
      $("bars").innerHTML = ["ridge", "epss", "cvss", "random"].map(function (key) {
        var v = B.recall[key][j];
        return '<div class="bar' + (key === "ridge" ? " us" : "") + (key === m ? " sel" : "") + '"><span class="name">' + NAMES[key] +
          '</span><span class="track"><span class="fill" style="width:' + (100 * v).toFixed(1) + '%"></span></span><span class="val">' + pct(v) + "</span></div>";
      }).join("");
      $("field-caption").textContent = NAMES[m] + " at " + k + " a month: " + caught + " of " + n + " exploited bugs caught (" + pct(B.recall[m][j]) + ")";
      var cur = document.querySelector(".dot.cur");
      if (cur) info(+cur.dataset.i);
    }

    function focusDot(d) {
      order.forEach(function (x) { x.tabIndex = -1; x.classList.remove("cur"); });
      d.tabIndex = 0;
      d.classList.add("cur");
      d.focus();
      info(+d.dataset.i);
    }
    field.addEventListener("mouseover", function (e) { if (e.target.classList.contains("dot")) info(+e.target.dataset.i); });
    field.addEventListener("click", function (e) { if (e.target.classList.contains("dot")) focusDot(e.target); });
    field.addEventListener("focusin", function (e) { if (e.target.classList.contains("dot")) { e.target.classList.add("cur"); info(+e.target.dataset.i); } });
    field.addEventListener("focusout", function (e) { if (e.target.classList.contains("dot")) e.target.classList.remove("cur"); });
    field.addEventListener("keydown", function (e) {
      if (!e.target.classList.contains("dot")) return;
      var p = +e.target.dataset.pos, next = null;
      if (e.key === "ArrowRight" || e.key === "ArrowUp") next = order[Math.min(p + 1, n - 1)];
      else if (e.key === "ArrowLeft" || e.key === "ArrowDown") next = order[Math.max(p - 1, 0)];
      else if (e.key === "Home") next = order[0];
      else if (e.key === "End") next = order[n - 1];
      if (next) { e.preventDefault(); focusDot(next); }
    });
    slider.addEventListener("input", render);
    document.querySelectorAll('input[name="method"]').forEach(function (r) { r.addEventListener("change", render); });
    render();
  }

  // ---------------------------------------------------------------- read a bug like the model does
  var S = window.BRRScoring, M = null, EX = null, loading = null, timer = null, ta = $("desc");

  function loadModel() {
    if (!loading) {
      loading = fetch("assets/lasso_text.json").then(function (r) { return r.json(); }).then(function (data) {
        M = S.build(data);
        EX = data.examples;
        var stop = new Set(data.display.stop_words), minDf = data.display.min_df;
        // display only: a term is shown if none of its words is a stop word and it is in 50+ training documents
        M.shown = function (term) {
          var i = M.index.get(term);
          return i !== undefined && data.df[i] >= minDf && term.split(" ").every(function (w) { return !stop.has(w); });
        };
        if (!ta.value) { ta.value = EX.sharepoint.text; }
        read();
      }).catch(function () { $("highlight").textContent = "The word weights could not be loaded."; });
    }
    return loading;
  }

  function read() {
    if (!M) return;
    var text = ta.value.trim();
    if (!text) {
      $("highlight").textContent = "Paste a description above to see how the model reads it.";
      $("pct").textContent = "·"; $("up").innerHTML = ""; $("down").innerHTML = ""; $("removed").hidden = true;
      return;
    }
    var res = S.score(M, text), shown = new Map();
    res.contrib.forEach(function (v, term) { if (M.shown(term)) shown.set(term, v); });
    var sp = S.spans(M, { masked: res.masked, contrib: shown }), s = res.masked, html = "", at = 0;
    var maxAbs = Math.max(0.25, Math.max.apply(null, sp.map(function (x) { return Math.abs(x.value); }).concat([0])));
    sp.forEach(function (x) {
      html += esc(s.slice(at, x.start));
      var a = Math.round(70 * Math.min(1, Math.abs(x.value) / maxAbs));
      var word = esc(s.slice(x.start, x.end));
      if (a >= 6) {
        var color = x.value > 0 ? "var(--accent)" : "var(--cool)";
        html += '<span class="t" style="background:color-mix(in srgb,' + color + " " + a + '%,transparent)" title="' + (x.value > 0 ? "+" : "") + x.value.toFixed(3) + '">' + word + "</span>";
      } else html += word;
      at = x.end;
    });
    html += esc(s.slice(at));
    $("highlight").innerHTML = html || "<em>All of this text was removed as hindsight wording.</em>";

    var p = S.percentile(M, res.score);
    $("pct").textContent = p < 1 ? "under 1%" : p > 99 ? "over 99%" : Math.round(p) + "%";
    $("meter-fill").style.left = "calc(" + p.toFixed(1) + "% - 2px)";

    var terms = [];
    shown.forEach(function (v, term) { terms.push([term, v.value]); });
    terms.sort(function (a, b) { return b[1] - a[1]; });
    function li(t) { return "<li>" + esc(t[0]) + "<span>" + (t[1] > 0 ? "+" : "") + t[1].toFixed(3) + "</span></li>"; }
    $("up").innerHTML = terms.filter(function (t) { return t[1] > 0; }).slice(0, 5).map(li).join("") || "<li>none</li>";
    $("down").innerHTML = terms.filter(function (t) { return t[1] < 0; }).reverse().slice(0, 5).map(li).join("") || "<li>none</li>";

    var removed = $("removed");
    if (res.masked !== text) {
      var cut = text.split(M.sent).filter(function (x) { return M.hind.test(x); });
      var allGone = text.split(M.sent).every(function (x) { return M.hind.test(x); });
      removed.innerHTML = "<b>Removed before scoring:</b> " + (allGone ? "the hindsight clause in " : "") + esc(cut.join(" "));
      removed.hidden = false;
    } else removed.hidden = true;
  }

  ta.addEventListener("input", function () { clearTimeout(timer); timer = setTimeout(function () { loadModel().then(read); }, 150); });
  ta.addEventListener("focus", loadModel);
  document.querySelectorAll("[data-ex]").forEach(function (b) {
    b.addEventListener("click", function () {
      loadModel().then(function () { ta.value = EX[b.dataset.ex].text; read(); });
    });
  });
  // ---------------------------------------------------------------- chart lightbox
  var box = $("lightbox"), boxImg = $("lightbox-img"), boxCap = $("lightbox-cap"), opener = null;
  function openBox(img) {
    opener = img;
    boxImg.src = img.currentSrc || img.src;
    boxImg.alt = img.alt;
    boxCap.textContent = img.alt;
    box.showModal();
  }
  document.querySelectorAll("figure img, .card img, .gallery img").forEach(function (img) {
    img.tabIndex = 0;
    img.setAttribute("role", "button");
    img.setAttribute("aria-label", "Open full size: " + img.alt);
    img.classList.add("zoomable");
    img.addEventListener("click", function () { openBox(img); });
    img.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openBox(img); }
    });
  });
  $("lightbox-close").addEventListener("click", function () { box.close(); });
  box.addEventListener("click", function (e) { if (e.target === box) box.close(); });   // click on the backdrop
  box.addEventListener("close", function () { if (opener) opener.focus(); });            // Esc closes natively

  if ("IntersectionObserver" in window) {
    var io = new IntersectionObserver(function (entries) {
      if (entries.some(function (e) { return e.isIntersecting; })) { loadModel(); io.disconnect(); }
    }, { rootMargin: "600px" });
    io.observe($("read"));
  } else loadModel();
})();
