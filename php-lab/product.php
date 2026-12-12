<?php
/* Product detail — safe page; the toy reviews live on sanitize.php. */
include "inc.php";
$id = (int) ($_GET["id"] ?? 1);
if (!isset($PRODUCTS[$id])) $id = 1;
$p = $PRODUCTS[$id];
page_top($p["name"], "php-product", "shop");
?>
<div class="two-col">
  <div class="panel">
    <div class="thumb" style="border-radius:12px;min-height:280px;font-size:110px"><?php echo e($p["icon"]); ?></div>
  </div>
  <div class="panel">
    <div class="prod-body" style="padding:0">
      <div class="cat"><?php echo e($p["cat"]); ?></div>
      <h1 style="margin:4px 0 6px"><?php echo e($p["name"]); ?></h1>
      <div class="stars">★★★★★ <span class="muted"><?php echo e($p["rating"]); ?> · <?php echo e($p["reviews"]); ?> reviews</span></div>
      <div class="price" style="font-size:26px;margin:12px 0"><?php echo price_fmt($p["price"]); ?></div>
      <p class="muted"><?php echo e($p["blurb"]); ?></p>
      <div class="form">
        <button type="button">Add to cart</button>
        <a class="btn ghost" href="self.php?id=NS-<?php echo 10000 + $id; ?>">Track this order</a>
      </div>
      <div class="kv"><span>Delivery</span><b>Free over $50 · 2–4 days</b></div>
      <div class="kv"><span>Returns</span><b>30 days, no restocking fee</b></div>
      <div class="kv"><span>Warranty</span><b>2 years</b></div>
      <div class="kv"><span>In stock</span><b><?php echo 3 + $id * 7; ?> units</b></div>
    </div>
  </div>
</div>

<section class="section two-col">
  <div class="panel">
    <h2>Customer reviews</h2>
    <ul class="list">
      <li><b>Mira K.</b> · ★★★★★<div class="muted">Bought two. The battery claim is real.</div></li>
      <li><b>Daniel O.</b> · ★★★★☆<div class="muted">Great build, wish the cable were longer.</div></li>
      <li><b>Priya S.</b> · ★★★★★<div class="muted">Support replaced a faulty unit in three days.</div></li>
    </ul>
    <p class="note">Leave your own review on the <a href="sanitize.php?msg=Great%20product!">reviews page</a>.</p>
  </div>
  <div class="panel">
    <h2>Related</h2>
    <ul class="list">
      <?php foreach ($PRODUCTS as $rid => $rp): if ($rid === $id) continue; if ($rp["cat"] !== $p["cat"]) continue; ?>
      <li><a href="product.php?id=<?php echo $rid; ?>"><?php echo e($rp["icon"] . " " . $rp["name"]); ?></a>
        <span class="muted"> · <?php echo price_fmt($rp["price"]); ?></span></li>
      <?php endforeach; ?>
    </ul>
  </div>
</section>
<?php page_bottom(__FILE__); ?>
