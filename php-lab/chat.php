<?php
/* Nova Assistant — a real, self-contained live chat for the PHP storefront.
 *
 * "Real" means: a persistent conversation (PHP session), deterministic intent
 * replies built from the live catalogue, quick-reply chips and message history
 * replayed on reload. No external model and no API key are required.
 *
 * The bug is insecure output handling: the assistant echoes the shopper's
 * message back as HTML, and this page runs the *hardest* WAF on it — script
 * tags (open and close), every on*= handler, alert/confirm/prompt/eval,
 * javascript:/vbscript:, srcdoc, data:text/html and plugin tags, to a fixed
 * point. What it cannot see is HTML entities: the browser decodes them after
 * inspection, so an entity-hidden scheme in an iframe src still executes.
 */
include "inc.php";

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

const NOVA_CHAT_MAX = 40;

function nova_reply(string $msg): string {
    global $PRODUCTS;
    $m = strtolower(trim($msg));

    if ($m === "") {
        return "Ask me about an order, a return, delivery times, or any product in the shop.";
    }
    foreach ($PRODUCTS as $p) {
        $name = strtolower($p["name"]);
        $first = strtolower(explode(" ", $p["name"])[0]);
        if (strpos($m, $name) !== false || strpos($m, $first) !== false) {
            return sprintf("%s is %s. %s It ships free over $50, with 30-day returns.",
                $p["name"], price_fmt($p["price"]), $p["blurb"]);
        }
    }
    if (preg_match('/\b(order|track|tracking|parcel|delivery|shipping|ship)\b/', $m)) {
        return "Orders leave the warehouse within 24 hours. Free delivery over $50, "
             . "2–4 working days. Paste your order number (NS-…) and I will check it.";
    }
    if (preg_match('/\b(return|refund|exchange|warranty)\b/', $m)) {
        return "Returns are open for 30 days, no restocking fee. Start one from the "
             . "order email, or tell me the product and I will send the label.";
    }
    if (preg_match('/\b(human|agent|person|support|help)\b/', $m)) {
        return "A human is on the way — average reply 4h 12m. Meanwhile I can check "
             . "stock, delivery dates or returns.";
    }
    if (preg_match('/\b(hi|hello|hey|yo)\b/', $m)) {
        return "Hi! I am Nova, the shop assistant. What can I help you find today?";
    }
    if (preg_match('/\b(thanks|thank you|cheers)\b/', $m)) {
        return "Happy to help. Anything else before checkout?";
    }
    // The insecure bit: mirror the shopper's words back as HTML.
    return "You said: " . $msg . " — I have noted it for the team. "
         . "Anything else I can check for you?";
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $text = trim((string) ($_POST["msg"] ?? ""));
    if ($text !== "") {
        $_SESSION["nova_chat"][] = ["role" => "user", "text" => $text];
        $_SESSION["nova_chat"][] = ["role" => "bot", "text" => nova_reply($text)];
        if (count($_SESSION["nova_chat"]) > NOVA_CHAT_MAX) {
            $_SESSION["nova_chat"] = array_slice($_SESSION["nova_chat"], -NOVA_CHAT_MAX);
        }
    }
    header("Location: chat.php");
    exit;
}

if (isset($_GET["reset"])) {
    unset($_SESSION["nova_chat"]);
    header("Location: chat.php");
    exit;
}

$chat = $_SESSION["nova_chat"] ?? [
    ["role" => "bot", "text" => "Hi! I am Nova. Ask about an order, a return or a product."],
];

page_top("Nova Assistant", "php-chat", "chat", false);
?>
<div class="two-col chat-layout">
  <div class="panel chat-panel">
    <div class="chat-head">
      <div class="chat-avatar">N</div>
      <div>
        <h1 style="margin:0;font-size:20px">Nova Assistant</h1>
        <div class="muted" style="font-size:12px">Live chat · replies instantly · hardest WAF enabled</div>
      </div>
      <a class="ch-alt" href="chat.php?reset=1" style="margin-left:auto">Reset chat</a>
    </div>

    <div class="chat-thread" id="chat-thread">
      <?php foreach ($chat as $m): ?>
        <?php $filtered = lab_filter_max($m["text"]); ?>
        <div class="chat-msg <?php echo $m["role"] === "user" ? "me" : "bot"; ?>">
          <div class="bubble">
            <?php
            if ($m["role"] === "user") {
                echo e($m["text"]);
            } else {
                // THE BUG: assistant output is treated as trusted HTML.
                echo $filtered;
            }
            ?>
          </div>
        </div>
      <?php endforeach; ?>
    </div>

    <form class="chat-form" method="post" action="chat.php" id="chat-form">
      <input type="text" name="msg" id="chat-text" autocomplete="off"
             placeholder="Ask about an order, a return or a product…" aria-label="Message">
      <button type="submit">Send</button>
    </form>
    <div class="chat-chips">
      <button type="button" data-fill="Where is my order?">Track order</button>
      <button type="button" data-fill="How do returns work?">Returns</button>
      <button type="button" data-fill="Tell me about the Aurora headphones">Product</button>
      <button type="button" data-fill="I need a human">Human</button>
    </div>
    <p class="note">The assistant is a local rules engine over the catalogue — it stores
      the conversation in your PHP session. The WAF runs on every message before the
      reply is rendered.</p>
  </div>

  <aside class="panel">
    <h2>Hardest WAF</h2>
    <p class="muted" style="font-size:12.5px">This page is pinned to the strongest profile,
      independent of the storefront level selector.</p>
    <ul class="rules">
      <li><code>941100</code> <span class="sev critical">critical</span> <code>&lt;script&gt;</code> and <code>&lt;/script&gt;</code></li>
      <li><code>941160</code> <span class="sev critical">critical</span> every <code>on*=</code> handler</li>
      <li><code>941170</code> <span class="sev critical">critical</span> <code>alert()</code> / <code>confirm()</code> / <code>prompt()</code></li>
      <li><code>941180</code> <span class="sev critical">critical</span> <code>eval()</code> / <code>Function()</code></li>
      <li><code>941110</code> <span class="sev critical">critical</span> <code>javascript:</code> / <code>vbscript:</code></li>
      <li><code>941200</code> <span class="sev error">error</span> <code>srcdoc</code>, <code>data:text/html</code></li>
      <li><code>941220</code> <span class="sev error">error</span> <code>&lt;object&gt;</code> / <code>&lt;embed&gt;</code> / <code>&lt;base&gt;</code></li>
    </ul>
    <p class="note">Matching is byte-wise and runs to a fixed point. Entities are decoded
      by the browser, never by the filter — that is the blind spot.</p>
    <div class="kv"><span>Engine</span><b>NovaWAF · max</b></div>
    <div class="kv"><span>History</span><b><?php echo count($chat); ?> / <?php echo NOVA_CHAT_MAX; ?></b></div>
  </aside>
</div>

<script>
  window.__novaChat = <?php echo json_encode($chat, JSON_UNESCAPED_SLASHES); ?>;
  (function () {
    var form = document.getElementById("chat-form");
    var input = document.getElementById("chat-text");
    document.querySelectorAll("[data-fill]").forEach(function (b) {
      b.addEventListener("click", function () {
        input.value = b.getAttribute("data-fill");
        input.focus();
      });
    });
    if (form && input) input.focus();
  })();
</script>
<?php page_bottom(__FILE__); ?>
