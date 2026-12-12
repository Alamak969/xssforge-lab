<?php
/* NovaShop Classic — storefront home. */
include "inc.php";
page_top("Home", "php-index", "index");
?>
<section class="hero">
  <div>
    <div class="kicker">Autumn drop · 2026</div>
    <h1>Sound, light and focus for the desk you actually use.</h1>
    <p class="lead">Everyday electronics, honestly priced. Free delivery over $50,
      30-day returns, and real people on support.</p>
    <div class="actions">
      <a class="btn" href="shop.php">Shop all products</a>
      <a class="btn ghost" href="page.php?page=index">Read the journal</a>
    </div>
  </div>
  <div class="hero-art" aria-hidden="true">🎧</div>
</section>

<section class="section">
  <div class="section-head">
    <h2>Featured this week</h2>
    <a href="shop.php">All products →</a>
  </div>
  <div class="grid">
    <?php foreach ([1, 3, 5, 6] as $id): echo product_card($PRODUCTS[$id], $id); endforeach; ?>
  </div>
</section>

<section class="section two-col">
  <div class="panel">
    <div class="section-head"><h2>From the journal</h2><a href="page.php?page=index">All posts →</a></div>
    <ul class="list">
      <?php foreach ($POSTS as $post): ?>
      <li>
        <div class="muted" style="font-size:11.5px;text-transform:uppercase;letter-spacing:.1em">
          <?php echo e($post["tag"]); ?> · <?php echo e($post["date"]); ?>
        </div>
        <a href="page.php?page=<?php echo e($post["slug"]); ?>"><b><?php echo e($post["title"]); ?></b></a>
        <div class="muted"><?php echo e($post["excerpt"]); ?></div>
      </li>
      <?php endforeach; ?>
    </ul>
  </div>
  <div>
    <div class="panel">
      <h2>Track an order</h2>
      <p class="muted">Enter the order number from your confirmation email.</p>
      <form class="form" method="get" action="self.php">
        <input type="text" name="id" placeholder="e.g. NS-10482" style="flex:1">
        <button type="submit">Track</button>
      </form>
    </div>
    <div class="panel">
      <h2>Ask the community</h2>
      <p class="muted">Our guestbook is open — say hello, ask about a product, or leave a note for the team.</p>
      <a class="btn ghost" href="legacy.php">Open the guestbook</a>
    </div>
  </div>
</section>

<section class="section">
  <div class="panel" style="display:flex;gap:26px;justify-content:space-between;flex-wrap:wrap">
    <div><b>Free delivery over $50</b><div class="muted">Tracked, 2–4 working days.</div></div>
    <div><b>30-day returns</b><div class="muted">No questions, no restocking fee.</div></div>
    <div><b>2-year warranty</b><div class="muted">Repair or replace, our call.</div></div>
    <div><b>Real support</b><div class="muted">Replies within one business day.</div></div>
  </div>
</section>
<?php page_bottom(__FILE__); ?>
