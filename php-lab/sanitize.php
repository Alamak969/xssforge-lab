<?php
/* Product reviews — addslashes() used as "security" at Low; the shared ladder
 * takes over at Medium/High. */
include "inc.php";
$level = lab_level();
page_top("Product reviews", "php-sanitize", "reviews", true);
$msg = $_GET["msg"] ?? "";
if ($level === "low") {
    $shown = addslashes($msg);
} else {
    $shown = lab_filter_text($msg, $level);
}
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Leave a review</h1>
    <p class="muted">Reviews help other shoppers. Be kind, be specific.</p>
    <form class="form" method="get" action="sanitize.php">
      <input type="text" name="msg" placeholder="Your review…" style="flex:1">
      <button type="submit">Publish</button>
    </form>
    <p class="muted" style="margin-top:20px">Published comment:</p>
    <?php
    // THE BUG: addslashes() escapes quotes, not HTML. At higher levels the
    // shared filter is still imperfect in the same documented way.
    echo '<p class="sink">' . $shown . '</p>';
    ?>
    <p class="note">All reviews are moderated within one business day. Reviews that
      contain links may be delayed.</p>
  </div>
  <aside class="panel">
    <h2>Review policy</h2>
    <ul class="list">
      <li><b>Verified purchases only</b><div class="muted">We mark reviews from confirmed orders.</div></li>
      <li><b>No personal data</b><div class="muted">Do not post addresses or phone numbers.</div></li>
      <li><b>One review per product</b><div class="muted">Edit your review any time from your account.</div></li>
    </ul>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
