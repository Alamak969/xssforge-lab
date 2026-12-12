<?php
/* Challenge dashboard for the real PHP sub-lab.
 *
 * The cards are metadata only — no payloads. A card turns green when hook.js
 * sees an alert/confirm/prompt fire on that page (localStorage, per browser).
 * The matching payloads live on answers.php. */
include "inc.php";

$base = site_base();

/* id matches data-challenge in page_top(), so hook.js can mark it solved. */
$challenges = [
    ["id" => "php-echo", "title" => "Legacy search", "cat" => "reflected",
     "level" => "Low", "url" => "echo.php?q=audio",
     "desc" => "The search results line is built with a raw echo.",
     "hint" => "Query string is reflected as HTML."],

    ["id" => "php-self", "title" => "Order tracking", "cat" => "reflected",
     "level" => "Low", "url" => "self.php?id=NS-10482",
     "desc" => "The form action is built from the script path.",
     "hint" => "What happens if the path contains markup?"],

    ["id" => "php-legacy", "title" => "Guestbook", "cat" => "reflected",
     "level" => "Low", "url" => "legacy.php?msg=hello",
     "desc" => "The guestbook preview escapes the wrong quote.",
     "hint" => "The value sits inside a single-quoted attribute."],

    ["id" => "php-sanitize", "title" => "Product reviews", "cat" => "reflected",
     "level" => "Low", "url" => "sanitize.php?msg=Great%20product!",
     "desc" => "addslashes() is treated as an XSS defence.",
     "hint" => "Quotes are escaped; tags are not."],

    ["id" => "php-strip", "title" => "Comment box", "cat" => "reflected",
     "level" => "Low", "url" => "strip_tags.php?msg=hello",
     "desc" => "An allowlist strip_tags() keeps whole tags.",
     "hint" => "An allowed tag can still carry a handler."],

    ["id" => "php-request", "title" => "Contact support", "cat" => "reflected",
     "level" => "Low", "url" => "request.php?note=hello",
     "desc" => "$_REQUEST merges GET, POST and cookies.",
     "hint" => "Try more than one input channel."],

    ["id" => "php-handler", "title" => "Activate account", "cat" => "manual",
     "level" => "Low", "url" => "handler.php?msg=alert(1)",
     "desc" => "Input becomes an inline onclick handler.",
     "hint" => "Nothing fires until the button is clicked."],

    ["id" => "php-waf", "title" => "NovaWAF demo", "cat" => "waf",
     "level" => "1–3", "url" => "protected.php?level=low",
     "desc" => "CRS-style signatures plus anomaly scoring; three paranoia levels.",
     "hint" => "Each level blocks a different syntax category."],

    ["id" => "php-blind", "title" => "Visitor log → Staff console", "cat" => "blind",
     "level" => "Medium", "url" => "ua.php",
     "desc" => "The raw User-Agent is stored and rendered for the moderator.",
     "hint" => "Write the log, then open the staff console."],

    ["id" => "php-lfi", "title" => "News include", "cat" => "lfi",
     "level" => "High", "url" => "page.php?page=index",
     "desc" => 'include("pages/" . $_GET["page"] . ".php") escapes its directory.',
     "hint" => "The visitor log is a writable file in the parent directory."],
];

$counts = [];
foreach ($challenges as $c) {
    $counts[$c["cat"]] = ($counts[$c["cat"]] ?? 0) + 1;
}

page_top("Challenge dashboard", "php-lab", "lab");
?>
<div class="lab-hero">
  <div>
    <div class="kicker">Real PHP · port 8002</div>
    <h1>PHP challenge dashboard</h1>
    <p class="lead">Ten real PHP sinks, one storefront. Pick a card, find the bug,
      and watch it turn green when your JavaScript actually executes.</p>
    <div class="actions">
      <a class="btn" href="answers.php">Open answers &amp; payloads</a>
      <a class="btn ghost" href="http://127.0.0.1:8000/lab">Flask lab dashboard →</a>
    </div>
  </div>
  <div class="lab-score">
    <div class="score-ring" id="score-ring"><b id="solved-count">0</b><span>/ <?php echo count($challenges); ?> solved</span></div>
    <div class="score-bar"><i id="score-fill" style="width:0%"></i></div>
    <button class="linkbtn" type="button" id="reset-progress">Reset progress</button>
  </div>
</div>

<div class="lab-toolbar">
  <div class="lab-tabs" role="tablist">
    <button class="on" type="button" data-cat="all">All <span><?php echo count($challenges); ?></span></button>
    <?php foreach (["reflected", "manual", "waf", "blind", "lfi"] as $cat): ?>
    <button type="button" data-cat="<?php echo e($cat); ?>"><?php echo e(ucfirst($cat)); ?>
      <span><?php echo (int) ($counts[$cat] ?? 0); ?></span></button>
    <?php endforeach; ?>
  </div>
  <input type="search" id="lab-search" placeholder="Filter challenges…" aria-label="Filter challenges">
</div>

<div class="challenge-grid" id="challenge-grid">
  <?php foreach ($challenges as $i => $c): ?>
  <article class="ch-card" data-id="<?php echo e($c["id"]); ?>"
           data-cat="<?php echo e($c["cat"]); ?>"
           data-search="<?php echo e(strtolower($c["title"] . " " . $c["desc"] . " " . $c["hint"])); ?>">
    <div class="ch-top">
      <span class="ch-num"><?php echo str_pad((string) ($i + 1), 2, "0", STR_PAD_LEFT); ?></span>
      <span class="tag <?php echo e($c["cat"]); ?>"><?php echo e($c["cat"]); ?></span>
      <span class="ch-level"><?php echo e($c["level"]); ?></span>
      <span class="ch-done" title="Solved in this browser">✓ solved</span>
    </div>
    <h3><?php echo e($c["title"]); ?></h3>
    <p class="muted"><?php echo e($c["desc"]); ?></p>
    <p class="ch-hint">💡 <?php echo e($c["hint"]); ?></p>
    <div class="ch-actions">
      <a class="btn" href="<?php echo e($c["url"]); ?>">Open challenge</a>
      <?php if ($c["id"] === "php-waf"): ?>
      <a class="ch-alt" href="protected.php?level=medium">L2</a>
      <a class="ch-alt" href="protected.php?level=high">L3</a>
      <?php endif; ?>
      <a class="ch-alt" href="answers.php">Answers</a>
    </div>
  </article>
  <?php endforeach; ?>
</div>
<p class="muted" id="lab-empty" style="display:none">No challenges match that filter.</p>

<div class="panel" style="margin-top:22px;display:flex;gap:18px;justify-content:space-between;flex-wrap:wrap;align-items:center">
  <div>
    <b>How progress works</b>
    <div class="muted" style="font-size:13px">The same hook that beacons executions to the
      Flask lab also records the challenge id in this browser. Progress is local —
      clearing site data resets it.</div>
  </div>
  <div class="actions">
    <a class="btn ghost" href="waf-log.php">WAF audit log</a>
    <a class="btn ghost" href="admin.php">Staff console</a>
  </div>
</div>

<?php
$script = <<<'HTML'
<script>
(function () {
  "use strict";
  var KEY = "nova-php-solved";
  var cards = Array.prototype.slice.call(document.querySelectorAll(".ch-card"));
  var fill = document.getElementById("score-fill");
  var countEl = document.getElementById("solved-count");
  var search = document.getElementById("lab-search");
  var empty = document.getElementById("lab-empty");
  var activeCat = "all";

  function readSolved() {
    try { return JSON.parse(localStorage.getItem(KEY) || "{}") || {}; }
    catch (e) { return {}; }
  }

  function paint() {
    var solved = readSolved();
    var n = 0;
    cards.forEach(function (card) {
      var done = !!solved[card.getAttribute("data-id")];
      card.classList.toggle("solved", done);
      if (done) n++;
    });
    if (countEl) countEl.textContent = String(n);
    if (fill) fill.style.width = Math.round(100 * n / Math.max(1, cards.length)) + "%";
  }

  function applyFilter() {
    var q = (search && search.value || "").toLowerCase().trim();
    var shown = 0;
    cards.forEach(function (card) {
      var okCat = activeCat === "all" || card.getAttribute("data-cat") === activeCat;
      var okQ = !q || (card.getAttribute("data-search") || "").indexOf(q) !== -1;
      var show = okCat && okQ;
      card.style.display = show ? "" : "none";
      if (show) shown++;
    });
    if (empty) empty.style.display = shown ? "none" : "";
  }

  document.querySelectorAll(".lab-tabs button").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.querySelectorAll(".lab-tabs button").forEach(function (b) {
        b.classList.toggle("on", b === btn);
      });
      activeCat = btn.getAttribute("data-cat") || "all";
      applyFilter();
    });
  });
  if (search) search.addEventListener("input", applyFilter);

  var reset = document.getElementById("reset-progress");
  if (reset) reset.addEventListener("click", function () {
    if (!window.confirm("Reset PHP challenge progress in this browser?")) return;
    try { localStorage.removeItem(KEY); } catch (e) {}
    paint();
  });

  // Re-read on focus / storage events so a solved page updates the dashboard.
  window.addEventListener("focus", paint);
  window.addEventListener("storage", paint);
  paint();
  applyFilter();
})();
</script>
HTML;
page_bottom(__FILE__, $script);
?>
