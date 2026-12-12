<?php
/* Visitor log — every visit is logged WITH the User-Agent header.
 * The log file is deliberately a .php file: see page.php (LFI log poisoning). */
include "inc.php";
page_top("Visitor log", "php-blind", "ua");

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $name = isset($_POST["name"]) ? $_POST["name"] : "";
    $line = json_encode([
        "t" => date("c"),
        "name" => $name,
        "ua" => $_SERVER["HTTP_USER_AGENT"] ?? "",
    ], JSON_UNESCAPED_SLASHES);
    file_put_contents(__DIR__ . "/visitors.log.php", $line . "\n", FILE_APPEND);
    header("Location: ua.php?thanks=1");
    exit;
}
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Visitor log</h1>
    <p class="muted">Leave a trace — name and browser are written to the staff log so we
      can see who stopped by. Staff reviews the log at <a href="admin.php">the console</a>.</p>
    <?php if (isset($_GET["thanks"])): ?>
    <div class="banner good"><b>Thanks!</b> Your visit was added to the log.</div>
    <?php endif; ?>
    <form class="form" method="post" action="ua.php">
      <input type="text" name="name" placeholder="Your name (optional)" style="flex:1">
      <button type="submit">Leave a trace</button>
    </form>
    <p class="note">We record the time, the name you enter, and the
      <code>User-Agent</code> header your browser sends. Nothing else.</p>
  </div>
  <aside class="panel">
    <h2>Recent visits</h2>
    <p class="muted">The log is private and only visible to staff. Curious what a browser
      sends? Open your developer tools → Network → any request → Request headers.</p>
    <div class="kv"><span>Log file</span><b>visitors.log.php</b></div>
    <div class="kv"><span>Retention</span><b>30 days</b></div>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
