<?php
/* Comment box — strip_tags() with an allowlist as "sanitization" at Low; the
 * shared ladder applies at Medium/High. */
include "inc.php";
$level = lab_level();
page_top("Comment box", "php-strip", "reviews", true);
$msg = $_GET["msg"] ?? "";
if ($level === "low") {
    $shown = strip_tags($msg, "<img><svg><a><p>");
} else {
    $shown = lab_filter_text($msg, $level);
}
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Comment box</h1>
    <p class="muted">Questions about an order? Leave a comment and the team will reply.</p>
    <form class="form" method="get" action="strip_tags.php">
      <input type="text" name="msg" placeholder="Your comment…" style="flex:1">
      <button type="submit">Post comment</button>
    </form>
    <p class="muted" style="margin-top:20px">Preview:</p>
    <?php
    // THE BUG: an allowlist keeps allowed tags whole — handlers and all.
    echo '<div class="sink">' . $shown . '</div>';
    ?>
    <p class="note">Basic formatting is allowed: <code>&lt;img&gt;</code>,
      <code>&lt;svg&gt;</code>, <code>&lt;a&gt;</code> and <code>&lt;p&gt;</code>.
      Everything else is removed.</p>
  </div>
  <aside class="panel">
    <h2>Need a faster answer?</h2>
    <p class="muted">Comments are answered within one business day. For urgent order
      issues, use <a href="request.php">support</a> or <a href="self.php">track your order</a>.</p>
    <div class="kv"><span>Average reply</span><b>4h 12m</b></div>
    <div class="kv"><span>Open tickets</span><b>7</b></div>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
