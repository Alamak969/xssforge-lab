<?php
/* Catalogue — browse all products, optionally by category. */
include "inc.php";
$cat = $_GET["cat"] ?? "All";
if (!in_array($cat, $CATEGORIES, true)) $cat = "All";
page_top("Shop", "php-shop", "shop");
?>
<div class="section-head" style="margin-top:0">
  <div>
    <h1 style="margin-bottom:2px">All products</h1>
    <p class="muted" style="margin:0"><?php echo count($PRODUCTS); ?> products · free delivery over $50</p>
  </div>
  <form method="get" action="shop.php">
    <select name="cat" onchange="this.form.submit()">
      <?php foreach ($CATEGORIES as $c): ?>
      <option value="<?php echo e($c); ?>" <?php echo $c === $cat ? "selected" : ""; ?>><?php echo e($c); ?></option>
      <?php endforeach; ?>
    </select>
  </form>
</div>
<div class="grid">
  <?php foreach ($PRODUCTS as $id => $p): if ($cat !== "All" && $p["cat"] !== $cat) continue; echo product_card($p, $id); endforeach; ?>
</div>
<p class="note" style="margin-top:26px">Looking for a specific item? Use the search bar above — it
  queries the catalogue directly.</p>
<?php page_bottom(__FILE__); ?>
