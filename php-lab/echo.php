<?php
/* Search results — the classic legacy echo. */
include "inc.php";
$level = lab_level();
page_top("Search results", "php-echo", "search", true);

$q = $_GET["q"] ?? "";
$shown = lab_filter_text($q, $level);
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Search results</h1>
    <form class="form" method="get" action="echo.php">
      <input type="search" name="q" value="<?php echo e($q); ?>" placeholder="Search the catalogue…" style="flex:1">
      <button type="submit">Search</button>
    </form>
    <?php
    // THE BUG depends on the level: Low is a raw echo; Medium/High run the
    // shared tag/handler ladder (which keeps the documented entity bypass).
    echo '<p class="sink">No results for "' . $shown . '".</p>';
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
