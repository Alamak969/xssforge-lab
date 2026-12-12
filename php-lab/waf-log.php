<?php
/* WAF audit log — every denied transaction, append-only. */
include "inc.php";
page_top("WAF audit log", "php-waf-log", "protected");

$file = __DIR__ . "/waf-audit.log";
$rows = [];
if (file_exists($file)) {
    $lines = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    foreach (array_reverse(array_slice($lines, -200)) as $line) {
        $d = json_decode($line, true);
        if (is_array($d)) $rows[] = $d;
    }
}
if (count($rows) > 50) $rows = array_slice($rows, 0, 50);
?>
<h1 style="margin-top:0;font-size:24px">WAF audit log</h1>
<p class="lead">Recent <b>denied</b> requests, newest first. This is the evidence trail
  a real proxy keeps — transaction id, level, anomaly score, matched rules and payload.</p>
<p><a class="btn ghost" href="protected.php">← Back to the WAF demo</a>
  <a class="btn ghost" href="waf-log.php">↻ Refresh</a></p>

<?php if (!$rows): ?>
  <div class="banner"><b>No denied requests yet.</b> Try a blocked payload on the
    <a href="protected.php">WAF demo</a> and reload this page.</div>
<?php else: ?>
<div class="panel" style="padding:0;overflow:auto;margin-top:14px">
  <table>
    <thead><tr><th>Time</th><th>Level</th><th>Score</th><th>Rules</th><th>Payload</th><th>Client</th></tr></thead>
    <tbody>
      <?php foreach ($rows as $r): ?>
      <tr>
        <td><code><?php echo e($r["ts"] ?? ""); ?></code><br><span class="muted" style="font-size:11px"><?php echo e($r["tx"] ?? ""); ?></span></td>
        <td><span class="tag get"><?php echo e($r["level"] ?? "?"); ?></span></td>
        <td><b><?php echo (int) ($r["score"] ?? 0); ?></b></td>
        <td><?php foreach (($r["rules"] ?? []) as $rule): ?>
            <span class="badge-php" style="display:inline-block;margin:1px 0"><?php echo e($rule); ?></span>
          <?php endforeach; ?></td>
        <td><code style="white-space:pre-wrap"><?php echo e($r["q"] ?? ""); ?></code></td>
        <td><span class="muted"><?php echo e($r["ip"] ?? ""); ?></span><br>
            <span class="muted" style="font-size:11px"><?php echo e(substr($r["ua"] ?? "", 0, 60)); ?></span></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php endif; ?>

<p class="note">The log is a runtime file (<code>waf-audit.log</code>, git-ignored) and
  keeps the last 200 entries. Values are escaped on render.</p>
<?php page_bottom(__FILE__); ?>
