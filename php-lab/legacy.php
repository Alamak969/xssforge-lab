<?php
/* Guestbook — htmlspecialchars(..., ENT_COMPAT) into a single-quoted attribute. */
include "inc.php";
page_top("Guestbook", "php-legacy", "legacy");
$msg = $_GET["msg"] ?? "";
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Guestbook</h1>
    <p class="muted">Tell us what you think of the store. We read every note — no
      account needed.</p>
    <form class="form" method="get" action="legacy.php">
      <input type="text" name="msg" placeholder="Say hello…" style="flex:1">
      <button type="submit">Sign guestbook</button>
    </form>
    <p class="muted" style="margin-top:20px">Your entry preview:</p>
    <?php
    // THE BUG: ENT_COMPAT escapes " but not ' — and the value sits in a
    // single-quoted attribute.
    echo "<input class=\"sink\" type=\"text\" value='" . htmlspecialchars($msg, ENT_COMPAT) . "' readonly>";
    ?>
    <p class="note">Guestbook entries are reviewed before publishing. Your preview is
      local to this page and is not stored.</p>
  </div>
  <aside class="panel">
    <h2>Recent entries</h2>
    <ul class="list">
      <li><b>Ana</b> · Dec 9<div class="muted">The headphones arrived a day early. Lovely.</div></li>
      <li><b>Marco</b> · Dec 7<div class="muted">Guestbook still works after all these years!</div></li>
      <li><b>Jules</b> · Dec 2<div class="muted">Would love a wider desk lamp. Otherwise perfect.</div></li>
    </ul>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
