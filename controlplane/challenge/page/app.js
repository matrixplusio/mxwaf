// Fetches a challenge, has a worker find the answer, sends it, and goes
// back to the page that asked for it. The return path was checked by the
// server; it is read from the page, never from the address bar.
(function () {
  "use strict";
  var main = document.getElementById("challenge");
  var retry = document.getElementById("retry");
  var back = main.getAttribute("data-return") || "/";
  // The same test as the server's: browsers drop tabs and line breaks when parsing,
  // so "/\t/x" would become "//x", another host.
  if (back.charAt(0) !== "/" || back.charAt(1) === "/" || /[\u0000-\u001f\u007f\\]/.test(back)) {
    back = "/";
  }
  // Text only: nothing put on the page is read as markup.
  function show(id, text) { document.getElementById(id).textContent = text; }
  function say(state, zh, en, msg, msgEn) {
    main.setAttribute("data-state", state);
    show("title", zh);
    show("title-en", en);
    show("status", msg);
    show("status-en", msgEn);
  }
  // A reload asks the server for the page again, which checks the return
  // path again; nothing here builds a URL.
  retry.addEventListener("click", function () { window.location.reload(); });

  // A challenge expires after two minutes; past this the page says so
  // rather than spin for ever.
  var deadline = Date.now() + 100 * 1000;
  var done = false;
  function failed(timedOut) {
    if (done) { return; }
    done = true;
    if (timedOut === true) {
      say("failed", "验证超时", "The check timed out",
        "用时太久没有完成，请重试。", "It took too long to finish. Please try again.");
    } else {
      say("failed", "验证没有通过", "The check did not succeed",
        "网络或浏览器出了问题，请重试。", "Something went wrong with the network or the browser. Please try again.");
    }
    retry.hidden = false;
    retry.focus();
  }
  var timer = setTimeout(function () { failed(true); }, deadline - Date.now());

  // send retries a request the service asked to be retried (429), after
  // the Retry-After it gave, while time is left.
  function send(url, init) {
    return fetch(url, init).then(function (r) {
      if (r.status === 429) {
        var wait = Math.min(Math.max(parseInt(r.headers.get("Retry-After"), 10) || 1, 1), 10) * 1000;
        if (Date.now() + wait < deadline) {
          show("status", "访问的人较多，稍后自动继续");
          show("status-en", "Busy right now; continuing shortly.");
          return new Promise(function (resolve) { setTimeout(resolve, wait); }).then(function () { return send(url, init); });
        }
      }
      if (!r.ok) { throw new Error(r.status); }
      return r;
    });
  }

  send("/.mxwaf/challenge/new", { credentials: "same-origin", cache: "no-store" })
    .then(function (r) { return r.json(); })
    .then(function (c) {
      var worker = new Worker("/.mxwaf/challenge/worker.js");
      worker.onmessage = function (e) {
        worker.terminate();
        if (!e.data || typeof e.data.nonce !== "string") { failed(); return; }
        send("/.mxwaf/challenge/verify", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ challenge: c.challenge, nonce: e.data.nonce })
        }).then(function () {
          done = true;
          clearTimeout(timer);
          say("ok", "验证通过", "Verified", "正在返回…", "Taking you back…");
          retry.hidden = true;
          window.location.replace(back);
        }).catch(failed);
      };
      worker.onerror = function () { failed(); };
      worker.postMessage({ challenge: c.challenge, difficulty: c.difficulty });
    })
    .catch(failed);
})();
