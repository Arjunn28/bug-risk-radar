/* Bug Risk Radar text demo: the same masking, tokenizing and lasso scoring as the Python model.
   Works in the browser (window.BRRScoring) and in Node (module.exports) for the parity test. */
(function (root) {
  "use strict";

  var TOKEN = /[\p{L}\p{N}_]{2,}/gu;          // Python (?u)\b\w\w+\b: runs of 2+ letters, digits or underscores

  function build(data) {
    var terms = data.vocab.split("\n");
    var index = new Map();
    for (var i = 0; i < terms.length; i++) index.set(terms[i], i);
    var n = data.n_docs;
    var idf = new Float64Array(data.df.length);
    for (var j = 0; j < data.df.length; j++) idf[j] = Math.log((1 + n) / (1 + data.df[j])) + 1;
    var coef = new Map();
    for (var k = 0; k < data.coef_index.length; k++) coef.set(data.coef_index[k], data.coef_value[k]);
    var m = data.masking;
    var hind = new RegExp(m.strict_patterns.concat([m.past_pattern]).map(function (p) { return "\\b(?:" + p + ")\\b"; }).join("|"), "i");
    return { terms: terms, index: index, idf: idf, coef: coef, hind: hind,
             sent: new RegExp(m.sentence_split), connector: new RegExp(m.connector, "gi"),
             pct: data.percentiles.pct, pctScore: data.percentiles.score };
  }

  function dropSentences(M, s) {
    return s.split(M.sent).filter(function (p) { return !M.hind.test(p); }).join(" ");
  }

  // Remove each clause holding a hindsight phrase (Python src/features.py _drop_hindsight_clauses).
  function dropClauses(M, s) {
    for (var it = 0; it < 10; it++) {
      var m = M.hind.exec(s);
      if (!m) break;
      var start = m.index, end = m.index + m[0].length;
      var left = Math.max(s.lastIndexOf(",", start - 1), s.lastIndexOf(";", start - 1), s.lastIndexOf("(", start - 1));
      if (start === 0) left = -1;
      if (left === -1) {
        var head = s.slice(0, start), cons = [], c;
        M.connector.lastIndex = 0;
        while ((c = M.connector.exec(head)) !== null) { if (start - c.index <= 40) cons.push(c.index); }
        left = cons.length ? cons[cons.length - 1] : 0;
      }
      var right = s.length, depth = 0;
      for (var j = end; j < s.length; j++) {
        var ch = s[j];
        if (ch === "(") depth += 1;
        else if (ch === ")" && depth) depth -= 1;
        else if (depth === 0 && (",;)".indexOf(ch) >= 0 || (".!?".indexOf(ch) >= 0 && (j + 1 === s.length || /\s/.test(s[j + 1]))))) { right = j; break; }
      }
      if (right < s.length && s[right] === ")" && s.slice(left, left + 1) === "(") right += 1;
      var nxt = s.slice(left + 1, left + 2);
      var keep = (s.slice(left, left + 1) === "," && (nxt === '"' || nxt === "'" || nxt === "”")) ? nxt : "";
      s = s.slice(0, Math.max(left, 0)) + keep + " " + s.slice(right);
    }
    s = s.replace(/\s+/g, " ");
    s = s.replace(/\s+([,.;:)])(?=\s|$)/g, "$1");
    s = s.replace(/,\s*([.;])/g, "$1");
    s = s.replace(/^[\s,;:.]+/, "").trim();
    return /[A-Za-z0-9]/.test(s) ? s : "";
  }

  function mask(M, s) {
    if (!M.hind.test(s)) return s;
    var out = dropSentences(M, s);
    if (out.trim() === "") out = dropClauses(M, s);
    return out;
  }

  function tokens(s) { return s.toLowerCase().match(TOKEN) || []; }

  function ngrams(tok) {
    var out = tok.slice();
    for (var i = 0; i + 1 < tok.length; i++) out.push(tok[i] + " " + tok[i + 1]);
    return out;
  }

  // Text-only lasso score: sublinear tf, idf from document counts, l2 norm, dot with the lasso weights.
  function score(M, text) {
    var masked = mask(M, text);
    var counts = new Map();
    ngrams(tokens(masked)).forEach(function (t) {
      var i = M.index.get(t);
      if (i !== undefined) counts.set(i, (counts.get(i) || 0) + 1);
    });
    var w = new Map(), ss = 0;
    counts.forEach(function (c, i) { var v = (1 + Math.log(c)) * M.idf[i]; w.set(i, v); ss += v * v; });
    var norm = Math.sqrt(ss), total = 0, contrib = new Map();
    if (norm > 0) {
      w.forEach(function (v, i) {
        var b = M.coef.get(i);
        if (b !== undefined) { var x = b * v / norm; total += x; contrib.set(M.terms[i], { value: x, count: counts.get(i) }); }
      });
    }
    return { score: total, masked: masked, contrib: contrib };
  }

  // Share of test CVEs whose text-only score is below this one (linear interpolation in the saved table).
  function percentile(M, x) {
    var p = M.pct, q = M.pctScore;
    if (x <= q[0]) return 0;
    if (x >= q[q.length - 1]) return 100;
    for (var i = 1; i < q.length; i++) {
      if (x <= q[i]) {
        var lo = q[i - 1], hi = q[i];
        return hi > lo ? p[i - 1] + (p[i] - p[i - 1]) * (x - lo) / (hi - lo) : p[i];
      }
    }
    return 100;
  }

  // Token spans in the masked text with a per-occurrence contribution (unigram plus half of each bigram).
  function spans(M, res) {
    var out = [], re = new RegExp(TOKEN.source, "gu"), m;
    while ((m = re.exec(res.masked)) !== null) out.push({ start: m.index, end: m.index + m[0].length, tok: m[0].toLowerCase(), value: 0 });
    function per(term) { var c = res.contrib.get(term); return c ? c.value / c.count : 0; }
    for (var i = 0; i < out.length; i++) {
      out[i].value += per(out[i].tok);
      if (i + 1 < out.length) { var b = per(out[i].tok + " " + out[i + 1].tok); out[i].value += b / 2; out[i + 1].value += b / 2; }
    }
    return out;
  }

  var api = { build: build, mask: mask, tokens: tokens, ngrams: ngrams, score: score, percentile: percentile, spans: spans };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.BRRScoring = api;
})(typeof self !== "undefined" ? self : this);
