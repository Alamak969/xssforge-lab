<?php
/* Staff console — renders logged visits, including the raw User-Agent.
 * The stored UA runs through the shared text ladder at Medium/High. */
include "inc.php";
$level = lab_level();
page_top("Staff console", "php-blind", "admin", true);

$rows = file_exists(__DIR__ . "/visitors.log.php")
    ? file(__DIR__ . "/visitors.log.php") : [];
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Staff console <small class="muted">(moderator only)</small></h1>
    <p class="muted">Every logged visit, newest first. The raw <code>User-Agent</code> is
      shown so support can identify the browser.</p>
    <?php
    // THE BUG: the stored User-Agent is echoed without any escaping.
    $found = false;
    foreach (array_reverse($rows) as $row) {
        $d = json_decode($row, true);
        if (!$d) continue;
        $found = true;
        echo '<div class="sink"><b>' . htmlspecialchars($d["name"] ?? "", ENT_QUOTES)
           . '</b> · ' . htmlspecialchars($d["t"] ?? "", ENT_QUOTES)
           . '<br><span class="mono">UA: ' . lab_filter_text($d["ua"] ?? "", $level) . '</span></div>';
    }
    if (!$found) echo '<p class="muted">No visits logged yet. <a href="ua.php">Add one →</a></p>';
    ?>
    <p class="note">The console is read-only. To clear the log, ask an administrator —
      it is a shared file.</p>
  </div>
  <aside class="panel">
    <h2>Quick actions</h2>
    <ul class="list">
      <li><a href="ua.php">Open visitor log</a></li>
      <li><a href="answers.php">Lab answers</a></li>
      <li><a href="page.php?page=index">Read the news</a></li>
    </ul>
    <div class="badge-php">role: moderator</div>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
