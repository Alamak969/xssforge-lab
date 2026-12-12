<?php
/* Search results — the classic legacy echo. */
include "inc.php";
page_top("Search results", "php-echo", "search");

$q = $_GET["q"] ?? "";
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Search results</h1>
    <form class="form" method="get" action="echo.php">
      <input type="search" name="q" value="<?php echo e($q); ?>" placeholder="Search the catalogue…" style="flex:1">
      <button type="submit">Search</button>
    </form>
    <?php
    // THE BUG: raw echo of user input into the results line.
    echo '<p class="sink">No results for "' . $q . '".</p>';
    ?>
    <p class="muted">0 products matched. Try a shorter term, or browse
      <a href="shop.php">the full catalogue</a>.</p>
    <p class="note">Search is handled by the legacy catalogue service (v1.2, 2013).
      Results may be incomplete for new products.</p>
  </div>
  <aside class="panel">
    <h2>Refine</h2>
    <div class="kv"><span>Category</span><b>All</b></div>
    <div class="kv"><span>Price</span><b>Any</b></div>
    <div class="kv"><span>Availability</span><b>In stock</b></div>
    <div class="kv"><span>Sort</span><b>Relevance</b></div>
    <p class="note">Search took 0.004s · 0 results</p>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
