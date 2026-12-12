<?php
/* Contact form — $_REQUEST merges GET + POST + COOKIE. */
include "inc.php";
$level = lab_level();
page_top("Contact support", "php-request", "request", true);
$note = lab_filter_text($_REQUEST["note"] ?? "", $level);
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Contact support</h1>
    <p class="muted">Tell us what happened. Include your order number if you have one —
      replies arrive within one business day.</p>
    <form class="form" method="post" action="request.php">
      <input type="text" name="note" placeholder="How can we help?" style="flex:1">
      <button type="submit">Send message</button>
    </form>
    <?php
    // THE BUG: $_REQUEST merges GET, POST and cookies into one bag.
    echo '<div class="sink"><b>Your message:</b> ' . $note . '</div>';
    ?>
    <p class="note">A copy of this message has been queued for the support team.
      Reference: <code>SUP-<?php echo 4100 + (int) date("z"); ?></code></p>
  </div>
  <aside class="panel">
    <h2>Other ways to reach us</h2>
    <ul class="list">
      <li><b>Email</b><div class="muted">support@novashop.example</div></li>
      <li><b>Phone</b><div class="muted">Mon–Fri, 9:00–17:00</div></li>
      <li><b>Returns</b><div class="muted">Start a return from your order email.</div></li>
    </ul>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
