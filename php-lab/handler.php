<?php
/* Account activation — the onclick handler is built from user input.
 * Nothing fires until the button is clicked (an interaction sink). The shared
 * handler ladder applies at Medium/High. */
include "inc.php";
$level = lab_level();
page_top("Activate account", "php-handler", "handler", true);
$msg = lab_filter_handler($_GET["msg"] ?? "", $level);
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Activate your account</h1>
    <p class="muted">Welcome back. One click and your NovaShop account is ready.</p>
    <div class="banner">
      <b>Account:</b> guest@example.com<br>
      <span class="muted">Activation links expire after 48 hours.</span>
    </div>
    <?php
    // THE BUG: user input dropped into an inline event handler.
    echo '<button onclick="' . $msg . '">Activate account</button>';
    ?>
    <p class="note">By activating you agree to the terms of service and the
      privacy policy. You can delete your account at any time.</p>
  </div>
  <aside class="panel">
    <h2>Why activate?</h2>
    <ul class="list">
      <li><b>Order history</b><div class="muted">See every order and invoice in one place.</div></li>
      <li><b>Faster checkout</b><div class="muted">Saved addresses and payment methods.</div></li>
      <li><b>Warranty</b><div class="muted">Claims are linked to your account.</div></li>
    </ul>
  </aside>
</div>
<?php page_bottom(__FILE__); ?>
