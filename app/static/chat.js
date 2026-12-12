/* Nova Shop AI assistant widget.
 * Renders messages as Markdown — like real chat UIs do — but WITHOUT sanitising
 * the result. That is the "insecure output handling" flaw: a crafted prompt (or
 * a booby-trapped review the bot summarises) makes it emit an XSS payload.
 *
 * External file so it works under CSP (script-src 'self'). Opens on the current
 * page (shop, product, …) — it does not navigate to /assistant. */
(function () {
  "use strict";

  function el(tag, cls) { var e = document.createElement(tag); if (cls) { e.className = cls; } return e; }

  function level() { return document.documentElement.getAttribute("data-level") || "easy"; }

  // Render Markdown/HTML. This is the sink.
  function render(node, text) {
    var lvl = level();
    text = String(text == null ? "" : text);
    if (lvl === "hard") {
      // "sanitised": strip script tags, alert/confirm and space-handlers, then
      // inject directly. Encoded executors (eval/atob, `/onload=`) slip through.
      node.innerHTML = text.replace(/<\/?script[^>]*>/gi, "")
                          .replace(/\son\w+\s*=/gi, " ")
                          .replace(/alert\s*\(/gi, "")
                          .replace(/confirm\s*\(/gi, "");
    } else if (lvl === "medium") {
      node.innerHTML = window.marked
        ? window.marked.parse(text, { mangle: false, headerIds: false, html: true })
        : text;
    } else {
      node.innerHTML = text;  // easy: raw
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    var fab = document.getElementById("chat-fab");
    if (!fab) { return; }
    var origChallenge = document.documentElement.getAttribute("data-challenge") || "";

    var panel = el("div", "chat-panel");
    panel.innerHTML =
      '<div class="chat-panel-head"><strong>Nova Assistant</strong>' +
      '<button type="button" id="chat-close" aria-label="Close">×</button></div>' +
      '<div class="chat-panel-body" id="chat-body">' +
      '<div class="chat-msg bot">Hi! I\'m Nova Assistant. Ask me about orders, ' +
      "returns, or product reviews.</div></div>" +
      '<form class="chat-panel-form" id="chat-form">' +
      '<input id="chat-text" placeholder="Ask Nova Assistant…" autocomplete="off">' +
      '<button type="submit">Send</button></form>';
    document.body.appendChild(panel);

    var body = panel.querySelector("#chat-body");
    var input = panel.querySelector("#chat-text");

    function add(who, text) {
      var d = el("div", "chat-msg " + who);
      render(d, text);
      body.appendChild(d);
      body.scrollTop = body.scrollHeight;
      return d;
    }

    function open() {
      panel.classList.add("open");
      fab.style.display = "none";
      document.documentElement.setAttribute("data-challenge", "chatbot");
      fetch("/api/assistant").then(function (r) { return r.json(); }).then(function (d) {
        if (d && d.messages) {
          d.messages.forEach(function (m) {
            if (m.indexOf("bot:") === 0) { add("bot", m.slice(4)); }
            else { add("user", m.replace(/^user:/, "")); }
          });
          body.scrollTop = body.scrollHeight;
        }
      }).catch(function () {});
    }

    function close() {
      panel.classList.remove("open");
      fab.style.display = "";
      if (origChallenge) { document.documentElement.setAttribute("data-challenge", origChallenge); }
      else { document.documentElement.removeAttribute("data-challenge"); }
    }

    fab.addEventListener("click", open);
    panel.querySelector("#chat-close").addEventListener("click", close);

    panel.querySelector("#chat-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var text = input.value.trim();
      if (!text) { return; }
      input.value = "";
      add("user", text);
      fetch("/api/assistant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: text }),
      }).then(function (r) { return r.json(); }).then(function (d) {
        if (d && d.reply) { add("bot", d.reply); }
      }).catch(function () {});
    });
  });
})();