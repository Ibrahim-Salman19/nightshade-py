(function () {
  'use strict';

  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  var ATTACKS = [
    { id: 'reformat', label: 'Reformat (ast)', desc: 'Re-rendered through ast, as black/ruff would' },
    { id: 'rename', label: 'Rename identifiers', desc: 'Every local name replaced' },
    { id: 'strip', label: 'Strip comments & docstrings', desc: 'All comments and docstrings removed' },
    { id: 'sort', label: 'Sort functions', desc: 'Neighbouring functions put in alphabetical order' },
    { id: 'gemini', label: 'Gemini rewrite', desc: 'An LLM asked to rewrite the code' }
  ];
  var LABEL = {};
  ATTACKS.forEach(function (a) { LABEL[a.id] = a.label; });

  var state = {
    health: null,
    embed: null,
    original: '',
    results: {},
    pending: {},
    selected: null,
    protectView: 'diff',
    viewerMode: 'diff',
    srcTouched: false,
    atkTouched: false,
    verKeyTouched: false
  };

  /* ---------- helpers ---------- */
  var ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return ESC[c]; }); }

  function api(path, body, timeoutMs) {
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, timeoutMs || 20000) : null;
    var opts = { headers: { Accept: 'application/json' } };
    if (ctrl) opts.signal = ctrl.signal;
    if (body !== undefined) {
      opts.method = 'POST';
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    var res;
    return fetch(path, opts).then(function (r) {
      res = r;
      return r.text();
    }, function (e) {
      throw new Error(e && e.name === 'AbortError' ? 'The request to ' + path + ' timed out.' : 'Cannot reach the server (' + path + ').');
    }).then(function (text) {
      if (timer) clearTimeout(timer);
      var data = null;
      try { data = text ? JSON.parse(text) : null; } catch (_) { data = null; }
      if (!res.ok) {
        var msg = data && typeof data.error === 'string' ? data.error : (path + ' failed with HTTP ' + res.status + '.');
        throw new Error(msg);
      }
      if (!data || typeof data !== 'object') throw new Error(path + ' returned a response that is not JSON.');
      if (typeof data.error === 'string' && data.error) throw new Error(data.error);
      return data;
    }, function (e) {
      if (timer) clearTimeout(timer);
      throw e instanceof Error ? e : new Error(String(e));
    });
  }

  function num(x) { var n = Number(x); return isFinite(n) ? n : NaN; }

  function fmtP(p) {
    p = num(p);
    if (isNaN(p) || p < 0) return '\u2014';
    if (p === 0) return '< 1e-300';
    if (p >= 0.01) return p.toFixed(2);
    return p.toExponential(1).replace('e+', 'e');
  }
  function pClass(p) {
    p = num(p);
    if (isNaN(p)) return 'none';
    if (p < 1e-3) return 'ok';
    if (p < 0.05) return 'warn';
    return 'none';
  }
  function pct(k, n) {
    k = num(k); n = num(n);
    if (!(n > 0) || isNaN(k)) return '\u2014';
    return Math.round(100 * k / n) + '%';
  }
  function kn(k, n) {
    k = num(k); n = num(n);
    return (isNaN(k) ? '\u2014' : k) + '/' + (isNaN(n) ? '\u2014' : n);
  }
  function odds(p) {
    p = num(p);
    if (!(p > 0)) return 'less than 1 in 10^300';
    var n = 1 / p;
    if (n < 1e6) return '1 in ' + Math.round(n).toLocaleString('en-US');
    if (n < 1e9) return '1 in ' + (n / 1e6).toFixed(1) + ' million';
    if (n < 1e12) return '1 in ' + (n / 1e9).toFixed(1) + ' billion';
    if (n < 1e15) return '1 in ' + (n / 1e12).toFixed(1) + ' trillion';
    return 'less than 1 in 10^' + Math.floor(Math.log10(n));
  }

  function toast(msg, kind) {
    kind = kind || 'info';
    var el = document.createElement('div');
    el.className = 'toast t-' + kind;
    el.setAttribute('role', kind === 'err' ? 'alert' : 'status');
    el.textContent = msg;
    var kill = function () { el.classList.add('out'); setTimeout(function () { el.remove(); }, 260); };
    el.addEventListener('click', kill);
    $('#toasts').appendChild(el);
    setTimeout(kill, kind === 'err' ? 7000 : 3800);
  }

  function setBusy(btn, on) {
    if (!btn) return;
    btn.disabled = !!on;
    btn.classList.toggle('busy', !!on);
    btn.setAttribute('aria-busy', on ? 'true' : 'false');
  }

  function copyText(text) {
    var fallback = function () {
      try {
        var ta = document.createElement('textarea');
        ta.value = text; ta.setAttribute('readonly', '');
        ta.style.position = 'fixed'; ta.style.opacity = '0'; ta.style.left = '-9999px';
        document.body.appendChild(ta); ta.select();
        var ok = document.execCommand('copy');
        ta.remove();
        return ok;
      } catch (_) { return false; }
    };
    try {
      if (navigator.clipboard && window.isSecureContext) {
        return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return fallback(); });
      }
    } catch (_) {}
    return Promise.resolve(fallback());
  }
  function copyWithToast(text, what) {
    copyText(text).then(function (ok) {
      toast(ok ? what + ' copied to clipboard.' : 'Copy failed. Select the text and copy it manually.', ok ? 'ok' : 'err');
    });
  }

  /* ---------- syntax highlight ---------- */
  var KW = {}, BI = {};
  'False None True and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield match case'.split(' ').forEach(function (w) { KW[w] = 1; });
  'print len range list dict set tuple int float str bool sum min max sorted enumerate zip map filter isinstance open super self abs round any all repr type object Exception ValueError TypeError KeyError IndexError RuntimeError'.split(' ').forEach(function (w) { BI[w] = 1; });
  var TOK = /(#.*$)|("""|'''|[rRbBfFuU]{0,2}"(?:\\.|[^"\\])*"?|[rRbBfFuU]{0,2}'(?:\\.|[^'\\])*'?)|([A-Za-z_]\w*)|(\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
  function hl(s) {
    var out = '', last = 0, m;
    TOK.lastIndex = 0;
    while ((m = TOK.exec(s)) !== null) {
      out += esc(s.slice(last, m.index));
      if (m[1]) out += '<span class="t-com">' + esc(m[1]) + '</span>';
      else if (m[2]) out += '<span class="t-str">' + esc(m[2]) + '</span>';
      else if (m[3]) {
        var w = m[3];
        out += KW[w] ? '<span class="t-kw">' + w + '</span>' : BI[w] ? '<span class="t-bi">' + w + '</span>' : esc(w);
      } else out += '<span class="t-num">' + esc(m[4]) + '</span>';
      last = TOK.lastIndex;
    }
    return out + esc(s.slice(last));
  }
  function hlMark(s, a, b) {
    if (!(b > a)) return hl(s);
    return hl(s.slice(0, a)) + '<mark>' + esc(s.slice(a, b)) + '</mark>' + hl(s.slice(b));
  }

  /* ---------- line diff (LCS) ---------- */
  function diffLines(A, B) {
    var n = A.length, m = B.length, pre = 0, suf = 0, i, j;
    while (pre < n && pre < m && A[pre] === B[pre]) pre++;
    while (suf < n - pre && suf < m - pre && A[n - 1 - suf] === B[m - 1 - suf]) suf++;
    var N = n - pre - suf, M = m - pre - suf;
    if (N * M > 4e6) return null;
    var dp = [];
    for (i = 0; i <= N; i++) dp.push(new Uint32Array(M + 1));
    for (i = N - 1; i >= 0; i--) {
      var ai = A[pre + i], row = dp[i], nxt = dp[i + 1];
      for (j = M - 1; j >= 0; j--) row[j] = ai === B[pre + j] ? nxt[j + 1] + 1 : Math.max(nxt[j], row[j + 1]);
    }
    var ops = [];
    for (i = 0; i < pre; i++) ops.push({ t: 'eq', a: i, b: i });
    i = 0; j = 0;
    while (i < N || j < M) {
      if (i < N && j < M && A[pre + i] === B[pre + j]) { ops.push({ t: 'eq', a: pre + i, b: pre + j }); i++; j++; }
      else if (i < N && (j >= M || dp[i + 1][j] >= dp[i][j + 1])) { ops.push({ t: 'del', a: pre + i }); i++; }
      else { ops.push({ t: 'add', b: pre + j }); j++; }
    }
    for (i = 0; i < suf; i++) ops.push({ t: 'eq', a: n - suf + i, b: m - suf + i });
    return ops;
  }

  function splitLines(s) { return String(s || '').replace(/\r\n?/g, '\n').replace(/\n$/, '').split('\n'); }

  function chipsHtml(list) {
    if (!list || !list.length) return '';
    return '<span class="chips">' + list.map(function (c) {
      return '<span class="chip ' + c.cls + '" title="' + esc(c.title) + '">' + esc(c.text) + '</span>';
    }).join('') + '</span>';
  }

  function lineRow(cls, oldNo, newNo, sign, codeHtml, chips, idPrefix) {
    var id = idPrefix && newNo ? ' id="' + idPrefix + newNo + '"' : '';
    return '<div class="ln ' + cls + '"' + id + '><span class="g">' + (oldNo || '') + '</span><span class="g">' + (newNo || '') +
      '</span><span class="s">' + sign + '</span><span class="c">' + (codeHtml || ' ') + '</span>' + chipsHtml(chips) + '</div>';
  }

  /* returns {html, changed, total} ; chipMap: line number (1-based, new side) -> chips[] */
  function renderDiff(oldText, newText, chipMap, idPrefix) {
    var A = splitLines(oldText), B = splitLines(newText);
    var ops = diffLines(A, B);
    if (!ops) return null;
    var html = [], changed = 0, k = 0;
    while (k < ops.length) {
      var op = ops[k];
      if (op.t === 'eq') {
        html.push(lineRow('', op.a + 1, op.b + 1, '', hl(B[op.b]), chipMap[op.b + 1], idPrefix));
        k++; continue;
      }
      var dels = [], adds = [];
      while (k < ops.length && ops[k].t === 'del') { dels.push(ops[k].a); k++; }
      while (k < ops.length && ops[k].t === 'add') { adds.push(ops[k].b); k++; }
      changed += Math.max(dels.length, adds.length);
      var paired = dels.length === adds.length;
      var marks = [];
      if (paired) {
        for (var q = 0; q < dels.length; q++) {
          var x = A[dels[q]], y = B[adds[q]], p = 0, s = 0;
          while (p < x.length && p < y.length && x[p] === y[p]) p++;
          while (s < x.length - p && s < y.length - p && x[x.length - 1 - s] === y[y.length - 1 - s]) s++;
          marks.push([p, x.length - s, y.length - s]);
        }
      }
      dels.forEach(function (ai, idx) {
        var code = paired ? hlMark(A[ai], marks[idx][0], marks[idx][1]) : hl(A[ai]);
        html.push(lineRow('del', ai + 1, '', '\u2212', code, null));
      });
      adds.forEach(function (bi, idx) {
        var code = paired ? hlMark(B[bi], marks[idx][0], marks[idx][2]) : hl(B[bi]);
        html.push(lineRow('add', '', bi + 1, '+', code, chipMap[bi + 1], idPrefix));
      });
    }
    return { html: html.join(''), changed: changed, total: Math.max(A.length, B.length) };
  }

  function renderPlain(text, chipMap, idPrefix) {
    return splitLines(text).map(function (l, i) {
      return lineRow(chipMap[i + 1] && chipMap[i + 1].length ? 'site' : '', '', i + 1, '', hl(l), chipMap[i + 1], idPrefix);
    }).join('');
  }

  function groupBy(sites, fn) {
    var m = {};
    (Array.isArray(sites) ? sites : []).forEach(function (s) {
      var ln = parseInt(s && s.line, 10);
      if (!(ln > 0)) return;
      (m[ln] = m[ln] || []).push(fn(s));
    });
    return m;
  }

  function setPressed(a, b, aOn) { a.setAttribute('aria-pressed', aOn ? 'true' : 'false'); b.setAttribute('aria-pressed', aOn ? 'false' : 'true'); }

  /* ---------- health + sample ---------- */
  function loadHealth() {
    var pill = $('#health'), txt = $('.txt', pill);
    api('/api/health', undefined, 8000).then(function (h) {
      state.health = h;
      if (h.gemini) {
        pill.className = 'pill ok';
        txt.textContent = 'Gemini online' + (h.model ? ' \u00b7 ' + h.model : '');
        pill.title = 'Server is up and the Gemini attacker is configured.';
      } else {
        pill.className = 'pill warn';
        txt.textContent = 'Gemini not configured';
        pill.title = 'Server is up. The Gemini attack needs a Gemini API key on the server.';
        $('#gemini-tag').hidden = false;
        renderAttackTable();
      }
    }, function () {
      pill.className = 'pill bad';
      txt.textContent = 'Backend offline';
      pill.title = 'Could not reach /api/health.';
    });
  }

  function fallbackSample() {
    var el = $('#fallback-sample');
    return el ? el.textContent.replace(/^\s*\n/, '') : '';
  }

  function loadSample() {
    var src = $('#src');
    if (!src.value.trim()) { src.value = fallbackSample(); updateSrcMeta(); }
    api('/api/sample', undefined, 8000).then(function (r) {
      if (r && typeof r.code === 'string' && r.code.trim() && !state.srcTouched) { src.value = r.code; updateSrcMeta(); }
    }, function () { /* keep the built-in sample */ });
  }

  function updateSrcMeta() {
    var v = $('#src').value;
    var n = splitLines(v).length;
    $('#src-meta').textContent = v ? n + (n === 1 ? ' line' : ' lines') : '';
  }

  /* ---------- 1. protect ---------- */
  function doEmbed() {
    var code = $('#src').value, key = $('#key').value;
    if (!code.trim()) { toast('Paste some Python code first.', 'err'); return Promise.resolve(false); }
    if (!key) { toast('Enter a secret key first.', 'err'); return Promise.resolve(false); }
    var btn = $('#embed-btn');
    setBusy(btn, true);
    return api('/api/embed', { code: code, key: key }, 45000).then(function (r) {
      if (typeof r.marked !== 'string') throw new Error('The server did not return marked code.');
      state.embed = r;
      state.original = code;
      state.protectView = 'auto';
      renderEmbed();
      $('#atk-src').value = r.marked;
      $('#ver-src').value = r.marked;
      if (!state.verKeyTouched) $('#ver-key').value = key;
      state.atkTouched = false;
      $('#ver-orig').disabled = false;
      $('#ver-orig').checked = true;
      resetAttacks();
      toast('Fingerprint embedded: ' + kn(r.n_set, r.n_sites) + ' sites set, ' + orderOf(r).moved + ' functions moved.', 'ok');
      return true;
    }).catch(function (e) {
      toast('Embed failed: ' + e.message, 'err');
      return false;
    }).then(function (ok) { setBusy(btn, false); return ok; });
  }

  function orderOf(r) { return (r && r.order) || { functions: 0, in_order: 0, chance: 0, moved: 0, p: 1 }; }

  function embedChipMap() {
    var e = state.embed;
    return groupBy(e && e.sites, function (s) {
      var name = s.kind_name || s.kind || 'site';
      return {
        cls: s.flipped ? 'on' : '',
        text: s.kind || 'S',
        title: name + ' \u00b7 key bit ' + s.target + (s.flipped ? ' \u00b7 rewritten' : ' \u00b7 already matched the key')
      };
    });
  }

  function renderMarkedView() {
    var e = state.embed, box = $('#marked-view'), note = $('#marked-note');
    if (!e) return;
    var chips = embedChipMap();
    var mode = state.protectView;
    var d = null;
    if (mode !== 'marked') d = renderDiff(state.original, e.marked, chips, 'pl-');
    if (mode === 'auto') {
      mode = d && d.total && d.changed / d.total <= 0.6 ? 'diff' : 'marked';
      state.protectView = mode;
    }
    setPressed($('#view-diff'), $('#view-marked'), mode === 'diff');
    if (mode === 'diff' && d) {
      box.innerHTML = d.html;
      note.textContent = d.changed + ' changed line' + (d.changed === 1 ? '' : 's') + '. Dark tags: rewritten sites. Outlined tags: sites that already matched the key.';
    } else {
      box.innerHTML = renderPlain(e.marked, chips, 'pl-');
      note.textContent = mode === 'diff' ? 'The file is too large for a line diff, so the marked code is shown with site tags.' : 'Marked code with a tag on every line that carries a bit. Hover a tag for its site kind.';
    }
  }

  function renderEmbed() {
    var e = state.embed;
    $('#copy-marked').disabled = false;
    $('#marked-meta').textContent = splitLines(e.marked).length + ' lines';
    $('#t-sites').textContent = kn(e.n_set, e.n_sites);
    $('#t-moved').textContent = orderOf(e).moved;
    $('#t-flipped').textContent = e.n_flipped != null ? e.n_flipped : '\u2014';
    var tile = $('#t-eq-tile');
    if (e.equivalent === true) { tile.className = 'tile good'; $('#t-eq').textContent = 'Verified \u2713'; }
    else if (e.equivalent === false) { tile.className = 'tile badt'; $('#t-eq').textContent = 'Not verified'; }
    else { tile.className = 'tile'; $('#t-eq').textContent = '\u2014'; }
    renderMarkedView();
    $('#embed-sites-box').open = true;

    var sites = Array.isArray(e.sites) ? e.sites.slice() : [];
    sites.sort(function (a, b) { return (a.line || 0) - (b.line || 0); });
    $('#embed-sites-count').textContent = '(' + sites.length + ')';
    var tb = $('#embed-sites');
    if (!sites.length) { tb.innerHTML = '<tr><td colspan="5" class="muted">No sites found in this code. Try a longer file with functions, branches and returns.</td></tr>'; return; }
    tb.innerHTML = sites.map(function (s) {
      return '<tr class="click" tabindex="0" data-line="' + esc(s.line) + '"><td class="num">' + esc(s.line) + '</td>' +
        '<td><span class="kind"><span class="chip ' + (s.flipped ? 'on' : '') + '">' + esc(s.kind) + '</span>' + esc(s.kind_name || '') + '</span></td>' +
        '<td class="num">' + esc(s.target) + '</td>' +
        '<td class="num">' + esc(s.before) + ' \u2192 ' + esc(s.after) + '</td>' +
        '<td>' + (s.flipped ? '<span class="yes">yes</span>' : '<span class="no">no</span>') + '</td></tr>';
    }).join('');
  }

  function jumpToLine(line) {
    var el = document.getElementById('pl-' + line);
    var box = $('#marked-view');
    if (!el || !box) return;
    box.scrollTop = el.offsetTop - box.clientHeight / 2;
    el.classList.remove('flash'); void el.offsetWidth; el.classList.add('flash');
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  /* ---------- 2. attack lab ---------- */
  function resetAttacks() {
    state.results = {};
    state.selected = null;
    $('#atk-viewer').hidden = true;
    renderAttackTable();
  }

  function runAttack(id) {
    var code = $('#atk-src').value, key = $('#key').value;
    if (!code.trim()) { toast('There is no code to attack. Embed a fingerprint first.', 'err'); return Promise.resolve(); }
    if (!key) { toast('Enter a secret key under Protect.', 'err'); return Promise.resolve(); }
    if (state.pending[id]) return Promise.resolve();
    state.pending[id] = true;
    state.results[id] = { status: 'pending', input: code };
    renderAttackTable(); updateAttackButtons();
    var body = { code: code, key: key, attack: id };
    if (state.embed && !state.atkTouched) body.original = state.original;
    return api('/api/attack', body, id === 'gemini' ? 120000 : 45000).then(function (r) {
      if (!r.detect || typeof r.detect !== 'object') throw new Error('The server returned no detection result.');
      state.results[id] = { status: 'done', input: code, data: r };
      if (!state.selected || state.selected === id) state.selected = id;
    }).catch(function (e) {
      var msg = e.message;
      if (id === 'gemini' && geminiOff()) msg = 'Gemini is not configured on the server. ' + msg;
      state.results[id] = { status: 'error', input: code, error: msg };
      toast(LABEL[id] + ' failed: ' + msg, 'err');
    }).then(function () {
      delete state.pending[id];
      renderAttackTable(); updateAttackButtons();
      if (state.selected === id) renderViewer();
    });
  }

  function geminiOff() { return !!state.health && state.health.gemini === false; }
  function runnable() { return ATTACKS.filter(function (a) { return !(a.id === 'gemini' && geminiOff()); }); }

  function runAll() {
    if (!$('#atk-src').value.trim()) { toast('There is no code to attack. Embed a fingerprint first.', 'err'); return Promise.resolve(); }
    state.selected = null;
    $('#atk-viewer').hidden = true;
    return Promise.all(runnable().map(function (a) { return runAttack(a.id); })).then(function () {
      var s = survival();
      if (s.done) toast('Fingerprint survived ' + s.survived + ' of ' + s.done + ' attacks at p < 0.001.', s.survived ? 'ok' : 'info');
    });
  }

  function updateAttackButtons() {
    var any = Object.keys(state.pending).length > 0;
    $$('[data-attack]').forEach(function (b) { setBusy(b, !!state.pending[b.getAttribute('data-attack')]); });
    setBusy($('#run-all'), any);
  }

  function survival() {
    var attempted = 0, done = 0, survived = 0, running = 0, failed = [];
    ATTACKS.forEach(function (a) {
      var r = state.results[a.id];
      if (!r) return;
      attempted++;
      if (r.status === 'pending') { running++; return; }
      if (r.status === 'error') { failed.push(a.label); return; }
      done++;
      if (num(r.data.detect.p) < 1e-3) survived++;
    });
    return { attempted: attempted, done: done, survived: survived, running: running, failed: failed };
  }

  function renderSummary() {
    var s = survival(), el = $('#atk-summary');
    var total = s.attempted ? s.done : runnable().length;
    var failNote = s.failed.length ? ' \u00b7 ' + s.failed.length + ' could not run (' + esc(s.failed.join(', ')) + ')' : '';
    var head, sub;
    if (!s.attempted) {
      el.className = 'summary';
      head = 'No attacks run yet'; sub = 'Embed a fingerprint, then press <b>Run all attacks</b>.';
    } else if (s.running) {
      el.className = 'summary';
      head = 'Attacking\u2026 ' + (s.done + s.failed.length) + ' of ' + s.attempted + ' finished';
      sub = 'So far the fingerprint survived ' + s.survived + ' at p &lt; 0.001.' + (state.pending.gemini ? ' Gemini can take up to 20 s.' : '');
    } else if (!s.done) {
      el.className = 'summary';
      head = 'No attack could run';
      sub = 'The server returned an error for every attack. Check the server, then try again.';
    } else {
      el.className = 'summary ' + (s.survived === s.done ? 'good' : s.survived > 0 ? 'mid' : '');
      head = 'Fingerprint survived ' + s.survived + ' of ' + s.done + ' attack' + (s.done === 1 ? '' : 's') + ' at p &lt; 0.001';
      sub = (s.survived === s.done ? 'Every transformed copy still carries your fingerprint.' : 'Click a row to inspect what each attack did to the code.') + failNote;
    }
    el.innerHTML = '<div class="score">' + s.survived + '<small>/' + total + '</small></div><div class="txt">' + head + '<small>' + sub + '</small></div>';
  }

  function verdictBadge(p, serverVerdict) {
    var c = pClass(p);
    var label = c === 'ok' ? 'Survived' : c === 'warn' ? 'Weak signal' : 'Not detected';
    return '<span class="badge ' + c + '"' + (serverVerdict ? ' title="' + esc(serverVerdict) + '"' : '') + '>' + label + '</span>';
  }

  function renderAttackTable() {
    var tb = $('#atk-rows');
    tb.innerHTML = ATTACKS.map(function (a) {
      var r = state.results[a.id];
      var name = '<b>' + esc(a.label) + '</b>';
      var dash = '<td class="num muted">\u2014</td>';
      if (!r) return '<tr><td>' + name + '</td>' + dash + dash + dash + '<td><span class="badge none">' + (a.id === 'gemini' && geminiOff() ? 'Not set up' : 'Not run') + '</span></td>' + dash + '</tr>';
      if (r.status === 'pending') return '<tr><td>' + name + '</td>' + dash + dash + dash + '<td><span class="badge run"><span class="spin"></span>Running</span></td>' + dash + '</tr>';
      if (r.status === 'error') return '<tr><td>' + name + '</td>' + dash + dash + dash + '<td><span class="badge err" title="' + esc(r.error) + '">Failed</span></td>' + dash + '</tr>';
      var d = r.data.detect, c = d.control || {};
      var sel = state.selected === a.id ? ' sel' : '';
      return '<tr class="click' + sel + '" tabindex="0" data-row="' + a.id + '" aria-label="Show code after ' + esc(a.label) + '">' +
        '<td>' + name + '</td><td class="num">' + kn(d.k, d.n) + '</td><td class="num">' + kn(orderOf(d).in_order, orderOf(d).functions) + '</td>' +
        '<td class="num">' + fmtP(d.p) + '</td>' +
        '<td>' + verdictBadge(d.p, d.verdict) + '</td>' +
        '<td class="num muted" title="' + esc(ctlTip(c)) + '">' + share(c.frac_p05) + '</td></tr>';
    }).join('');
    renderSummary();
  }

  function renderViewer() {
    var id = state.selected, r = id && state.results[id], v = $('#atk-viewer');
    if (!r || r.status !== 'done') { v.hidden = true; return; }
    v.hidden = false;
    var d = r.data.detect, c = d.control || {};
    $('#viewer-title').textContent = 'After: ' + LABEL[id];
    $('#viewer-meta').innerHTML =
      '<span>Model <b>' + esc(r.data.model || (id === 'gemini' ? 'gemini' : 'local')) + '</b></span>' +
      '<span>Spelling <b>' + kn(d.k, d.n) + '</b></span>' +
      '<span>Order <b>' + kn(orderOf(d).in_order, orderOf(d).functions) + '</b></span>' +
      '<span>p <b>' + fmtP(d.p) + '</b></span>' +
      '<span>Wrong keys at p &lt; 0.05 <b>' + share(c.frac_p05) + '</b></span>';
    var chips = groupBy(d.sites, function (s) {
      return { cls: s.match ? 'm' : 'x', text: s.kind || 'S', title: (s.kind_name || s.kind || 'site') + ' \u00b7 ' + (s.match ? 'matches the key' : 'does not match the key') };
    });
    setPressed($('#av-diff'), $('#av-code'), state.viewerMode === 'diff');
    var box = $('#viewer-code'), attacked = typeof r.data.attacked === 'string' ? r.data.attacked : '';
    var out = state.viewerMode === 'diff' ? renderDiff(r.input, attacked, chips) : null;
    box.innerHTML = out ? out.html : renderPlain(attacked, chips);
    box.scrollTop = 0;
  }

  function selectRow(id) {
    var r = state.results[id];
    if (!r || r.status !== 'done') return;
    state.selected = id;
    renderAttackTable();
    renderViewer();
    $('#atk-viewer').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  /* ---------- 3. verify ---------- */
  function doDetect() {
    var code = $('#ver-src').value, key = $('#ver-key').value;
    if (!code.trim()) { toast('Paste some code to verify.', 'err'); return; }
    if (!key) { toast('Enter the secret key to verify with.', 'err'); return; }
    var btn = $('#detect-btn');
    setBusy(btn, true);
    var body = { code: code, key: key };
    if ($('#ver-orig').checked) body.original = state.original;
    api('/api/detect', body, 45000).then(function (r) {
      renderVerdict(r, 'original' in body);
    }).catch(function (e) {
      toast('Detect failed: ' + e.message, 'err');
    }).then(function () { setBusy(btn, false); });
  }

  function share(x) { return typeof x === 'number' ? (100 * x).toFixed(1) + '%' : '\u2014'; }

  function barHtml(k, n, sites, cls, chance) {
    k = num(k); n = num(n);
    var level = n > 0 && num(chance) >= 0 ? 100 * num(chance) / n : 50;
    var mark = '<span class="chance" style="left:' + level.toFixed(1) + '%" title="Chance level: ' + Math.round(level) + '%"></span></div>';
    var inner;
    if (Array.isArray(sites) && sites.length && sites.length <= 240) {
      inner = sites.map(function (s) {
        return '<span class="sg' + (s.match ? ' m' : '') + '" title="Line ' + esc(s.line) + ': ' + esc(s.kind_name || s.kind || 'site') + (s.match ? ' (match)' : ' (no match)') + '"></span>';
      }).join('');
      return '<div class="bar ' + cls + '" role="img" aria-label="' + k + ' of ' + n + ' match">' + inner + '' + mark;
    }
    var w = n > 0 && !isNaN(k) ? Math.max(0, Math.min(100, 100 * k / n)) : 0;
    return '<div class="bar ' + cls + '" role="img" aria-label="' + (isNaN(k) ? 0 : k) + ' of ' + (isNaN(n) ? 0 : n) + ' match" style="gap:0"><span class="fill" style="width:' + w.toFixed(2) + '%"></span><span class="rest"></span>' + mark;
  }

  function ctlTip(c) {
    if (!c || typeof c.frac_p05 !== 'number') return 'Same detector, wrong key: p = ' + fmtP(c && c.p);
    return 'Median of ' + c.keys + ' wrong keys (p = ' + fmtP(c.p) + '). ' + (100 * c.frac_p05).toFixed(1) + '% of wrong keys reach p < 0.05; chance predicts 5%.';
  }

  function renderVerdict(r, compared) {
    var c = pClass(r.p), ctl = r.control || {};
    var fallback = c === 'ok' ? 'Fingerprint detected' : c === 'warn' ? 'Weak evidence' : 'No fingerprint found';
    var title = typeof r.verdict === 'string' && r.verdict.trim() ? r.verdict.trim() : fallback;
    title = title.charAt(0).toUpperCase() + title.slice(1);
    var explain;
    var order = orderOf(r);
    if (!(num(r.n) > 0) && !order.functions) explain = 'This code has nothing that could carry a fingerprint, so there is nothing to test.';
    else if (/^too little/.test(r.verdict || '')) explain = 'Even a perfect copy of this code could not reach p &lt; 0.001. Check a longer file, or the whole project with the command line tool.';
    else if (c === 'ok') explain = 'If this code were unrelated to yours, the chance of matching your key this well is <strong>' + esc(odds(r.p)) + '</strong>.' + (order.functions && order.p < 1e-3 && !(r.site_p < 0.05) ? ' The spelling was rewritten, but the functions still stand in the order your key gave them.' : '');
    else if (c === 'warn') explain = 'Some agreement with your key, but not enough to rule out chance with confidence. More sites, or a less rewritten copy, would settle it.';
    else explain = 'The agreement with your key looks like chance. Either this code was not derived from your marked code, or the key is different.';
    if (compared && !order.functions) explain += ' Fewer than two functions of the original were recognised here, so their order could not be tested.';
    var sites = Array.isArray(r.sites) ? r.sites.slice().sort(function (a, b) { return (a.line || 0) - (b.line || 0); }) : [];
    var rows = sites.map(function (s) {
      return '<tr><td class="num">' + esc(s.line) + '</td><td><span class="kind"><span class="chip ' + (s.match ? 'm' : 'x') + '">' + esc(s.kind) + '</span>' + esc(s.kind_name || '') + '</span></td>' +
        '<td class="num">' + esc(s.bit) + '</td><td class="num">' + esc(s.target) + '</td><td>' + (s.match ? '<span class="yes" style="color:var(--ok)">match</span>' : '<span class="no">no</span>') + '</td></tr>';
    }).join('');
    var names = Array.isArray(r.recognised) ? r.recognised : [];
    var pairs = names.map(function (f) {
      return '<tr><td class="num">' + esc(f.line) + '</td><td><code>' + esc(f.name) + '</code></td><td><code>' + esc(f.original) + '</code></td><td>' + (f.clear ? 'clear' : '<span class="no">a guess</span>') + '</td></tr>';
    }).join('');
    $('#ver-result').innerHTML =
      '<div class="verdict ' + c + '">' +
        '<div class="vh">' + verdictBadge(r.p, null).replace('Survived', 'Detected').replace('Not detected', 'Inconclusive') + '<h3>' + esc(title) + '</h3></div>' +
        '<div class="metrics">' +
          '<div class="metric"><b>' + kn(r.k, r.n) + '</b><span>sites match your key</span></div>' +
          '<div class="metric"><b>' + kn(order.in_order, order.functions) + '</b><span>functions in your key\u2019s order</span></div>' +
          '<div class="metric"><b>' + fmtP(r.p) + '</b><span>p-value</span></div>' +
        '</div>' +
        '<div class="barlbl"><span>Spelling</span><span><b>' + pct(r.k, r.n) + '</b> \u00b7 p ' + fmtP(r.site_p) + '</span></div>' +
        barHtml(r.k, r.n, sites, c === 'ok' ? 'ok' : '') +
        '<div class="barlbl"><span>Function order</span><span><b>' + pct(order.in_order, order.functions) + '</b> \u00b7 p ' + fmtP(order.p) + '</span></div>' +
        barHtml(order.in_order, order.functions, null, c === 'ok' ? 'ok' : '', order.chance) +
        '<div class="legend"><span><i style="background:' + (c === 'ok' ? '#16a34a' : '#57534e') + '"></i>matches your key</span><span><i style="background:#e7e5e4;border:1px solid #d6d3d1"></i>does not match</span><span><i style="background:none;border-left:2px dashed #1c1917;border-radius:0;width:2px"></i>chance</span></div>' +
        '<div class="control"><div class="barlbl"><span>Control: same code, ' + (ctl.keys ? esc(ctl.keys.toLocaleString()) + ' wrong keys (median)' : 'wrong key') + '</span><span><b>' + kn(ctl.k, ctl.n) + '</b> sites \u00b7 <b>' + kn(ctl.in_order, ctl.functions) + '</b> order \u00b7 p ' + fmtP(ctl.p) + '</span></div>' +
          barHtml(ctl.k, ctl.n, null, 'thin') +
          (typeof ctl.frac_p05 === 'number' ? '<div class="ctrlnote" style="margin-top:8px">' + esc((100 * ctl.frac_p05).toFixed(1)) + '% of wrong keys reach p &lt; 0.05 (chance predicts 5%).</div>' : '') + '</div>' +
        '<p class="explain">' + explain + '</p>' +
        (pairs ? '<details class="sites"><summary>Functions recognised from the original (' + names.length + ')</summary><p class="ctrlnote" style="margin-top:8px">Compared by what they do, without your key. How alike they are does not count towards the p-value.</p><div class="tblwrap scrolltbl" style="margin-top:8px"><table class="tbl"><thead><tr><th>Line</th><th>Function here</th><th>Your original</th><th>Match</th></tr></thead><tbody>' + pairs + '</tbody></table></div></details>' : '') +
        (rows ? '<details class="sites"><summary>Per-site evidence (' + sites.length + ')</summary><div class="tblwrap scrolltbl" style="margin-top:8px"><table class="tbl"><thead><tr><th>Line</th><th>Kind</th><th>Bit found</th><th>Key bit</th><th>Match</th></tr></thead><tbody>' + rows + '</tbody></table></div></details>' : '') +
      '</div>';
  }

  /* ---------- demo ---------- */
  function runDemo() {
    var btn = $('#demo-btn');
    setBusy(btn, true);
    $('#protect').scrollIntoView({ behavior: 'smooth' });
    doEmbed().then(function (ok) {
      if (!ok) return;
      setTimeout(function () { $('#attack').scrollIntoView({ behavior: 'smooth' }); }, 900);
      return runAll();
    }).catch(function (e) { toast(e.message, 'err'); }).then(function () { setBusy(btn, false); });
  }

  /* ---------- wiring ---------- */
  function onActivate(el, fn) {
    el.addEventListener('click', fn);
    el.addEventListener('keydown', function (ev) {
      if ((ev.key === 'Enter' || ev.key === ' ') && ev.target.closest('tr[tabindex]')) { ev.preventDefault(); fn(ev); }
    });
  }

  function init() {
    $('#embed-btn').addEventListener('click', doEmbed);
    $('#detect-btn').addEventListener('click', doDetect);
    $('#demo-btn').addEventListener('click', runDemo);
    $('#run-all').addEventListener('click', runAll);
    $$('[data-attack]').forEach(function (b) {
      b.addEventListener('click', function () { runAttack(b.getAttribute('data-attack')); });
    });
    $('#src').addEventListener('input', function () { state.srcTouched = true; updateSrcMeta(); });
    $('#atk-src').addEventListener('input', function () { state.atkTouched = true; });
    $('#key').addEventListener('input', function () { if (!state.verKeyTouched) $('#ver-key').value = $('#key').value; });
    $('#ver-key').addEventListener('input', function () { state.verKeyTouched = true; });
    $('#copy-marked').addEventListener('click', function () { if (state.embed) copyWithToast(state.embed.marked, 'Marked code'); });
    $('#view-diff').addEventListener('click', function () { state.protectView = 'diff'; renderMarkedView(); });
    $('#view-marked').addEventListener('click', function () { state.protectView = 'marked'; renderMarkedView(); });
    $('#av-diff').addEventListener('click', function () { state.viewerMode = 'diff'; renderViewer(); });
    $('#av-code').addEventListener('click', function () { state.viewerMode = 'code'; renderViewer(); });
    $('#av-copy').addEventListener('click', function () {
      var r = state.results[state.selected];
      if (r && r.data) copyWithToast(r.data.attacked || '', 'Attacked code');
    });
    $('#av-verify').addEventListener('click', function () {
      var r = state.results[state.selected];
      if (!r || !r.data) return;
      $('#ver-src').value = r.data.attacked || '';
      $('#verify').scrollIntoView({ behavior: 'smooth' });
      doDetect();
    });
    onActivate($('#atk-rows'), function (ev) {
      var tr = ev.target.closest('tr[data-row]');
      if (tr) selectRow(tr.getAttribute('data-row'));
    });
    onActivate($('#embed-sites'), function (ev) {
      var tr = ev.target.closest('tr[data-line]');
      if (!tr) return;
      if (state.protectView !== 'diff' && state.protectView !== 'marked') state.protectView = 'diff';
      jumpToLine(tr.getAttribute('data-line'));
    });
    renderAttackTable();
    loadHealth();
    loadSample();
  }

  try { init(); } catch (e) {
    if (window.console) console.error(e);
    try { toast('The page failed to start: ' + e.message, 'err'); } catch (_) {}
  }
})();
