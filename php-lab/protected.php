<?php
/* Protected catalogue search — a storefront behind NovaWAF (CRS-style).
 * Levels: low / medium / high (also accepts ?mode=1..3 for old links). */
include "inc.php";
include "waf.php";

$level = $_GET["level"] ?? "";
if ($level === "" && isset($_GET["mode"])) {
    $level = [1 => "low", 2 => "medium", 3 => "high"][(int) $_GET["mode"]] ?? "low";
}
// No explicit WAF level: first visit starts at High, not the training Low.
// Once you pick a level in the storefront selector, that choice is honoured.
if ($level === "") {
    $level = isset($_COOKIE[LAB_LEVEL_COOKIE]) ? lab_level() : "high";
}
if (!in_array($level, ["low", "medium", "high"], true)) $level = "high";

$q = $_GET["q"] ?? "";
$ua = $_SERVER["HTTP_USER_AGENT"] ?? "";
$tx = bin2hex(random_bytes(8));
$verdict = waf_inspect_request($q, $level, $ua);

if ($verdict["blocked"]) {
    http_response_code(403);
    header("X-NovaWAF-Transaction: " . $tx);
    header("X-NovaWAF-Score: " . $verdict["score"]);
    header("X-NovaWAF-Rule: " . ($verdict["id"] ?? "949110"));
    header("X-NovaWAF-Action: deny");

    waf_audit([
        "tx" => $tx,
        "level" => $level,
        "ua" => substr($ua, 0, 200),
        "q" => substr($q, 0, 1024),
        "score" => $verdict["score"],
        "rules" => array_map(function ($m) {
            return $m["id"] . ":" . $m["msg"];
        }, $verdict["matches"]),
    ]);
}

page_top("Protected search (WAF)", "php-waf", "protected");
$labels = ["low" => "Level 1 · Low", "medium" => "Level 2 · Medium", "high" => "Level 3 · High"];
$profile = waf_profile($level);
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Catalogue search <span class="badge-php">NovaWAF 1.4</span></h1>
    <p class="muted">This search sits behind a CRS-style signature + anomaly-scoring WAF.
      Choose a paranoia level; each level adds true rule sets, not cosmetic filters.</p>

    <div class="levels">
      <?php foreach ($labels as $key => $label): ?>
      <a href="protected.php?level=<?php echo e($key); ?>" class="<?php echo $key === $level ? "on" : ""; ?>"><?php echo e($label); ?></a>
      <?php endforeach; ?>
    </div>

    <div class="level-doctrine">
      <div><span>Engine</span><b><?php echo e($profile["engine"]); ?></b></div>
      <div><span>Blocks category</span><b><?php echo e($profile["blocks"]); ?></b></div>
      <div><span>Bypass category</span><b><?php echo e($profile["bypass"]); ?></b></div>
      <div><span>Normalisation</span><b><?php echo e($profile["decodes"]); ?></b></div>
    </div>

    <form class="form" method="get" action="protected.php">
      <input type="hidden" name="level" value="<?php echo e($level); ?>">
      <input type="search" name="q" value="<?php echo e($q); ?>" placeholder="Search the catalogue…" style="flex:1">
      <button type="submit">Search</button>
    </form>

    <?php if ($verdict["blocked"]): ?>
      <div class="waf-block">
        <div class="waf-head">
          <span class="waf-shield">⛔</span>
          <div>
            <b>403 Forbidden — request denied by NovaWAF</b>
            <div class="muted" style="font-size:12px">Transaction <code><?php echo e($tx); ?></code> ·
              level <b><?php echo e($level); ?></b> · anomaly score
              <b><?php echo (int) $verdict["score"]; ?>/<?php echo (int) $verdict["threshold"]; ?></b></div>
          </div>
        </div>
        <table class="waf-rules">
          <thead><tr><th>Rule</th><th>Category</th><th>Severity</th><th>Score</th><th>Matched</th></tr></thead>
          <tbody>
          <?php foreach ($verdict["matches"] as $m): ?>
            <tr>
              <td><code><?php echo e($m["id"]); ?></code><br><span class="muted"><?php echo e($m["msg"]); ?></span></td>
              <td><?php echo e($m["cat"]); ?></td>
              <td><span class="sev <?php echo e($m["sev"]); ?>"><?php echo e($m["sev"]); ?></span></td>
              <td><?php echo (int) $m["score"]; ?></td>
              <td><code><?php echo e($m["data"]); ?></code></td>
            </tr>
          <?php endforeach; ?>
          </tbody>
        </table>
        <div class="waf-foot">
          <span>Payload: <code><?php echo e($q); ?></code></span>
          <a href="waf-log.php">Audit log →</a>
        </div>
        <p class="note" style="margin-bottom:0">The proxy matched the normalised bytes. Try a
          vector none of these rules describe — or one the browser decodes after inspection.</p>
      </div>
    <?php else: ?>
      <div class="banner good" style="margin-bottom:12px">
        <b>200 OK — request allowed.</b>
        <span class="muted">Anomaly score <?php echo (int) $verdict["score"]; ?>/<?php echo (int) $verdict["threshold"]; ?>
          <?php echo count($verdict["matches"]) ? "· " . count($verdict["matches"]) . " low-weight match(es)" : "· no rule matched"; ?>.</span>
      </div>
      <?php
      // THE BUG: the WAF is the only protection; whatever passes is echoed raw.
      echo '<p class="sink">' . ($q === "" ? "Type a query to search the catalogue." : 'No results for "' . $q . '".') . '</p>';
      ?>
      <p class="muted">0 products matched. <a href="shop.php">Browse the catalogue instead →</a></p>
    <?php endif; ?>

    <p class="note">Rule sets cover XSS, SQLi, LFI/RFI, RCE and CRLF, plus scanner
      User-Agents. Input is normalised (URL-decode, comment/space folding) before
      scoring; level 3 decodes twice. The blind spot is the real one: HTML entities
      inside an attribute value are decoded by the browser, never by the WAF.</p>
  </div>

  <aside class="panel">
    <h2>Active rules <span class="muted" style="font-size:12px">(<?php echo count(waf_rules($level)); ?>)</span></h2>
    <p class="muted" style="font-size:12px">Block when the summed score reaches
      <b><?php echo NOVAWAF_THRESHOLD; ?></b>. Critical 5 · Error 4 · Warning 2.</p>
    <ul class="rules">
      <?php foreach (waf_rules($level) as $r): ?>
      <li><code><?php echo e($r["id"]); ?></code>
        <span class="sev <?php echo e($r["sev"]); ?>"><?php echo e($r["sev"]); ?></span>
        <?php echo e($r["msg"]); ?> <span class="muted">(+<?php echo (int) $r["score"]; ?>)</span></li>
      <?php endforeach; ?>
    </ul>
    <p class="note">Level 1 blocks the obvious. Level 2 adds every <code>on*=</code>
      handler and <code>confirm()</code>. Level 3 adds <code>prompt()</code>,
      <code>data:text/html</code>, plugin tags and <code>expression()</code>.</p>
    <div class="kv"><span>Profile</span><b><?php echo e($profile["label"]); ?></b></div>
    <div class="kv"><span>Category</span><b><?php echo e($profile["blocks"]); ?></b></div>
    <div class="kv"><span>Engine</span><b>signature + anomaly</b></div>
    <div class="kv"><span>Threshold</span><b><?php echo NOVAWAF_THRESHOLD; ?> (CRS default)</b></div>
    <div class="kv"><span>Action</span><b>403 deny + audit</b></div>
    <div class="kv"><span>Normalisation</span><b><?php echo $level === "high" ? "decode ×2" : "decode ×1"; ?></b></div>
    <p class="note"><a href="waf-log.php">Open the WAF audit log →</a></p>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
