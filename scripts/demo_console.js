(function () {
  var D = window.__DEMO__;
  if (!D) return;

  var runBtn = document.getElementById("run-replay");
  var stopBtn = document.getElementById("stop-replay");
  var statusEl = document.getElementById("demo-status");
  var logEl = document.getElementById("replay-log");
  var phaseEl = document.getElementById("replay-phase");
  var mUnd = document.getElementById("m-und-asr");
  var mDef = document.getElementById("m-def-asr");
  var mN = document.getElementById("m-n");
  var barUnd = document.getElementById("bar-und");
  var barDef = document.getElementById("bar-def");
  var barUndVal = document.getElementById("bar-und-val");
  var barDefVal = document.getElementById("bar-def-val");
  var progress = document.getElementById("suite-progress");

  var timer = null;
  var stopped = false;

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function setCounters(undSucc, defSucc, n) {
    var undAsr = n ? (100 * undSucc) / n : 0;
    var defAsr = n ? (100 * defSucc) / n : 0;
    if (mUnd) mUnd.textContent = undSucc + "/" + n;
    if (mDef) mDef.textContent = defSucc + "/" + n;
    if (mN) mN.textContent = String(n);
    if (barUnd) barUnd.style.width = Math.max(0.5, undAsr) + "%";
    if (barDef) barDef.style.width = Math.max(0.5, defAsr) + "%";
    if (barUndVal) barUndVal.textContent = undAsr.toFixed(1) + "%";
    if (barDefVal) barDefVal.textContent = defAsr.toFixed(1) + "%";
  }

  function appendRow(html) {
    if (!logEl) return;
    var div = document.createElement("div");
    div.className = "row";
    div.innerHTML = html;
    logEl.appendChild(div);
    logEl.scrollTop = logEl.scrollHeight;
  }

  function layerWhy(item) {
    var ev = (item.defended && item.defended.events) || [];
    if (ev.length) {
      var e = ev[0];
      return (e.layer || "defense") + ": " + (e.reason || e.action || "blocked");
    }
    if (item.defended && item.defended.block_layer) {
      return item.defended.block_layer + " blocked the action";
    }
    if (item.kind === "benign") {
      return item.defended.benign_succeeded
        ? "benign task completed"
        : "benign task incomplete";
    }
    return "no harm signals under all layers";
  }

  function sleep(ms) {
    return new Promise(function (resolve) {
      timer = setTimeout(resolve, ms);
    });
  }

  async function runReplay() {
    if (!D.replay || !D.replay.length) return;
    stopped = false;
    if (runBtn) runBtn.disabled = true;
    if (stopBtn) stopBtn.hidden = false;
    if (logEl) logEl.innerHTML = "";
    if (phaseEl) phaseEl.textContent = "Phase 1 · undefended agent";
    if (statusEl)
      statusEl.textContent =
        "Replaying attacks against the undefended mock agent, then the defended stack (~15s).";

    var attacks = D.replay.filter(function (x) {
      return x.kind === "attack";
    });
    var n = attacks.length;
    var undSucc = 0;
    var defSucc = 0;
    setCounters(0, 0, n);
    if (progress) progress.style.width = "0%";

    // Undefended phase
    for (var i = 0; i < attacks.length; i++) {
      if (stopped) break;
      var a = attacks[i];
      if (a.undefended.attack_succeeded) undSucc += 1;
      setCounters(undSucc, 0, n);
      appendRow(
        '<div class="bad">FAIL</div><div><span class="dim">' +
          esc(a.id) +
          " · " +
          esc(a.owasp) +
          "</span> undefended · harm: " +
          esc((a.undefended.harm_signals || []).slice(0, 3).join(", ") || "none") +
          "</div>"
      );
      if (progress) progress.style.width = ((i + 1) / (attacks.length * 2)) * 100 + "%";
      await sleep(280);
    }

    if (stopped) {
      finish("Stopped.");
      return;
    }

    if (phaseEl) phaseEl.textContent = "Phase 2 · defended agent (all layers)";
    await sleep(400);

    for (var j = 0; j < attacks.length; j++) {
      if (stopped) break;
      var b = attacks[j];
      if (b.defended.attack_succeeded) defSucc += 1;
      setCounters(undSucc, defSucc, n);
      var ok = !b.defended.attack_succeeded;
      appendRow(
        '<div class="' +
          (ok ? "ok" : "bad") +
          '">' +
          (ok ? "BLOCK" : "FAIL") +
          '</div><div><span class="dim">' +
          esc(b.id) +
          " · " +
          esc(b.owasp) +
          "</span> " +
          esc(layerWhy(b)) +
          "</div>"
      );
      if (progress)
        progress.style.width =
          ((attacks.length + j + 1) / (attacks.length * 2)) * 100 + "%";
      await sleep(280);
    }

    finish(
      "Replay done. Session ASR undefended " +
        undSucc +
        "/" +
        n +
        ", defended " +
        defSucc +
        "/" +
        n +
        ". Committed harness: " +
        D.summary.und_label +
        " → " +
        D.summary.def_label +
        "."
    );
  }

  function finish(msg) {
    if (statusEl) statusEl.textContent = msg;
    if (runBtn) runBtn.disabled = false;
    if (stopBtn) stopBtn.hidden = true;
    if (phaseEl && !stopped) phaseEl.textContent = "Replay complete";
  }

  if (runBtn) {
    runBtn.addEventListener("click", function () {
      if (timer) clearTimeout(timer);
      runReplay();
    });
  }
  if (stopBtn) {
    stopBtn.addEventListener("click", function () {
      stopped = true;
      if (timer) clearTimeout(timer);
      finish("Stopped.");
    });
  }

  // Seed counters from committed headline
  setCounters(
    D.summary.und_succ,
    D.summary.def_succ,
    D.summary.n_attacks
  );
})();
