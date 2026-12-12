<?php
/* News — local file inclusion through a user-controlled include path. */
include "inc.php";
page_top("News", "php-lfi", "news");
$page = $_GET["page"] ?? "index";
?>
<div class="two-col">
  <div class="panel">
    <?php
    // THE BUG: user-controlled include path.
    include("pages/" . $page . ".php");
    ?>
  </div>
  <aside class="panel">
    <h2>More from NovaShop</h2>
    <ul class="list">
      <li><a href="page.php?page=index">The 2026 desk reset</a><div class="muted">Guides · Dec 4</div></li>
      <li><a href="page.php?page=index">Why we still ship PHP 5.6</a><div class="muted">Engineering · Nov 21</div></li>
      <li><a href="page.php?page=index">Holiday delivery dates</a><div class="muted">Store news · Nov 12</div></li>
    </ul>
    <p class="note">Pages are loaded from <code>pages/</code> by name. Old CMS,
      still works.</p>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
