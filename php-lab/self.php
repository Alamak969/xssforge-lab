<?php
/* Order tracking — $_SERVER['PHP_SELF'] reflected into the form action. */
include "inc.php";
page_top("Track an order", "php-self", "self");
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Track an order</h1>
    <p class="muted">Enter the order number from your confirmation email. Orders
      placed as a guest start with <code>NS-</code>.</p>
    <?php
    // THE BUG: PHP_SELF (the request path) echoed straight into an attribute.
    echo '<form class="form" method="get" action="' . $_SERVER["PHP_SELF"] . '">';
    ?>
      <input type="text" name="id" placeholder="NS-10482" style="flex:1">
      <button type="submit">Track order</button>
    </form>
    <div class="banner">
      <b>Example:</b> order <code>NS-10482</code> shipped on Dec 8 —
      <span class="muted">in transit, arriving Dec 12.</span>
    </div>
    <p class="note">Status updates can take up to 24 hours to appear. For a missing
      parcel, <a href="request.php">contact support</a>.</p>
  </div>
  <aside class="panel">
    <h2>Delivery help</h2>
    <ul class="list">
      <li><b>Where is my order?</b><div class="muted">Track it above, or check the email we sent at dispatch.</div></li>
      <li><b>Change the address</b><div class="muted">Possible until the parcel is handed to the carrier.</div></li>
      <li><b>Missing parcel</b><div class="muted">Report it within 30 days and we will open a claim.</div></li>
    </ul>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
