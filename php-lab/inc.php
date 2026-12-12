<?php
/* Shared storefront chrome for the real PHP lab (NovaShop Classic). */

require_once __DIR__ . "/data.php";
require_once __DIR__ . "/guard.php";

function e($v): string {
    return htmlspecialchars((string) $v, ENT_QUOTES, "UTF-8");
}

function site_base(): string {
    return "http://" . ($_SERVER["HTTP_HOST"] ?? "127.0.0.1:8002");
}

/**
 * Base URL of the Flask lab (:8000) *as seen by this browser* — so a PHP page
 * opened from another OS (Windows -> Linux host) beacons to the right machine
 * instead of that machine's own loopback. XSSFORGE_FLASK_URL overrides.
 */
function flask_base(): string {
    $env = getenv("XSSFORGE_FLASK_URL");
    if ($env !== false && $env !== "") return rtrim($env, "/");
    $host = $_SERVER["HTTP_HOST"] ?? "127.0.0.1:8002";
    $host = preg_replace('/:\d+$/', '', $host);
    return "http://" . $host . ":8000";
}

function nav_link(string $href, string $label, string $active, string $key): string {
    $cls = $key === $active ? ' class="on"' : "";
    return '<a href="' . e($href) . '"' . $cls . '>' . e($label) . '</a>';
}

function product_card(array $p, int $id): string {
    return '<a class="card prod" href="product.php?id=' . $id . '">'
        . '<div class="thumb">' . e($p["icon"]) . '</div>'
        . '<div class="prod-body"><div class="cat">' . e($p["cat"]) . '</div>'
        . '<div class="name">' . e($p["name"]) . '</div>'
        . '<div class="price">' . price_fmt($p["price"]) . '</div>'
        . '<div class="stars">★★★★★ <span class="muted">'
        . e($p["rating"]) . ' · ' . e($p["reviews"]) . ' reviews</span></div>'
        . '</div></a>';
}

/**
 * Emit the site header. $challenge is exposed as data-challenge so the
 * execution beacon can attribute alerts (the main lab maps unknown ids to
 * its playground telemetry). $active overrides the nav highlight.
 * $ladder = true shows the Low/Medium/High selector for stageable pages.
 */
function page_top(string $title, string $challenge = "php-lab", string $active = "", bool $ladder = false): void {
    static $started = false;
    if ($active === "") {
        $active = basename($_SERVER["PHP_SELF"] ?? "index.php", ".php");
        if ($active === "page") $active = "news";
        if ($active === "product") $active = "shop";
    }
    $level = lab_level();
    echo '<!doctype html><html lang="en" data-challenge="' . e($challenge)
       . '" data-level="' . e($level) . '" data-stages="' . ($ladder ? "1" : "0")
       . '" data-lab="' . e(flask_base()) . '">' . "\n";
    echo '<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">';
    echo '<title>' . e($title) . ' — NovaShop Classic</title>';
    echo '<link rel="stylesheet" href="assets/site.css">';
    echo '<script src="hook.js"></script>';
    echo '<script>try{if(localStorage.getItem("nova-theme")==="dark")document.documentElement.classList.add("dark")}catch(e){}</script>';
    echo '</head><body>';

    echo '<div class="promo"><div class="wrap"><span>Free delivery on orders over $50 · 30-day returns</span>'
       . '<span>Need a hand? <a href="request.php">Contact support</a></span></div></div>';

    echo '<header class="topbar"><div class="wrap">'
       . '<a class="brand" href="index.php">Nova<span>Shop</span><small>Classic storefront</small></a>'
       . '<form class="site-search" method="get" action="echo.php">'
       . '<input type="text" name="q" placeholder="Search products, orders, help…" aria-label="Search">'
       . '<button type="submit" aria-label="Search">🔍</button></form>'
       . '<nav class="nav">'
       . nav_link("index.php", "Home", $active, "index")
       . nav_link("shop.php", "Shop", $active, "shop")
       . nav_link("page.php?page=index", "News", $active, "news")
       . nav_link("legacy.php", "Guestbook", $active, "legacy")
       . nav_link("request.php", "Support", $active, "request")
       . nav_link("chat.php", "Assistant", $active, "chat")
       . '<a class="pill" href="self.php">Track order</a>'
       . '<a class="pill" href="protected.php">WAF demo</a>'
       . nav_link("lab.php", "Challenges", $active, "lab")
       . '<button class="pill theme-btn" id="theme-btn" type="button" title="Toggle dark mode" aria-label="Toggle dark mode">🌓</button>'
       . '<a class="pill" href="' . e(flask_base()) . '/lab" title="Back to the Flask lab">← Lab</a>'
       . '</nav></div></header>';

    echo '<div class="subbar"><div class="wrap"><span><b>Real PHP</b> · this storefront is served by '
       . '<code>php -S</code> on port 8002 — view the source of any page</span>'
       . '<span>Signed in as <b>guest</b> · Cart (0)</span></div></div>';

    if ($ladder) {
        echo '<div class="wrap"><div class="level-wrap">' . lab_level_bar($level) . '</div></div>';
    }

    echo '<div class="wrap"><div class="crumb"><a href="index.php">Home</a>';
    if (strtolower($title) !== "home") echo ' / ' . e($title);
    echo '</div></div>';
    echo '<main><div class="wrap">';
}

function page_bottom(string $source_file, string $extra = ""): void {
    echo '</div></main>';
    echo '<div class="wrap">';
    echo '<details><summary>View this page’s source (real PHP)</summary><pre>';
    if (is_file($source_file)) highlight_file($source_file);
    echo '</pre></details>';
    if ($extra !== "") echo $extra;
    echo '</div>';
    echo '<footer class="footer"><div class="wrap"><div class="cols">'
       . '<div><div class="brand" style="font-size:19px">Nova<span>Shop</span></div>'
       . '<p class="muted" style="max-width:30ch">Everyday electronics, honestly priced. '
       . 'Serving customers since 2011 — and running the same PHP since then.</p></div>'
       . '<div><h4>Shop</h4><a href="shop.php">All products</a><a href="echo.php?q=audio">Audio</a>'
       . '<a href="echo.php?q=desk">Desk</a><a href="legacy.php">Guestbook</a></div>'
       . '<div><h4>Help</h4><a href="request.php">Contact support</a><a href="self.php">Track an order</a>'
       . '<a href="page.php?page=index">Delivery &amp; returns</a><a href="handler.php">Activate account</a></div>'
       . '<div><h4>For the lab</h4><a href="lab.php">Challenge dashboard</a>'
       . '<a href="answers.php">Answers &amp; payloads</a>'
       . '<a href="chat.php">Nova Assistant (hardest WAF)</a>'
       . '<a href="script.php">Live suggestions</a>'
       . '<a href="protected.php">WAF demo (levels 1–3)</a><a href="waf-log.php">WAF audit log</a>'
       . '<a href="ua.php">Visitor log</a><a href="admin.php">Staff console</a>'
       . '<a href="' . e(flask_base()) . '/cheatsheet">XSS cheatsheet</a></div>'
       . '</div>'
       . '<div class="fine"><span>© 2026 NovaShop Classic. A deliberately vulnerable lab — '
       . 'run it locally only.</span><span>PHP ' . e(PHP_VERSION) . ' · '
       . '<a href="answers.php">every page has a known flaw</a></span></div></div></footer>';

    echo '<script src="assets/site.js"></script>';
    if (basename($source_file) !== "chat.php") {
        echo '<a class="nova-fab" href="chat.php" title="Chat with Nova Assistant" aria-label="Chat with Nova Assistant">'
           . '<span class="nova-fab-dot"></span>💬<span class="nova-fab-label">Nova</span></a>';
    }
    echo '</body></html>';
}
