<?php
/* Live suggestions — the query is interpolated into an inline <script>.
 *
 * THE BUG: the value lands inside a JS string literal, and the page forgets
 * that the HTML parser ends a script element at a literal `</script>` — no
 * amount of JS escaping stops that. Low breaks the string; Medium escapes the
 * quotes but a `</script>` still escapes into HTML; High also strips opening
 * script tags and handlers, leaving the srcdoc entity vector.
 */
include "inc.php";
$level = lab_level();
page_top("Live suggestions", "php-script", "search", true);

$q = $_GET["q"] ?? "";
$term = lab_filter_js($q, $level);
?>
<div class="two-col">
  <div class="panel">
    <h1 style="margin-top:0;font-size:24px">Live suggestions</h1>
    <p class="muted">Start typing — matches appear instantly, powered by the same
      legacy catalogue service as search.</p>
    <form class="form" method="get" action="script.php">
      <input type="hidden" name="level" value="<?php echo e($level); ?>">
      <input type="search" name="q" value="<?php echo e($q); ?>" placeholder="Try “headphones”…" style="flex:1">
      <button type="submit">Suggest</button>
    </form>

    <p class="muted" style="margin-top:20px">Suggestions for:
      <b id="live-term">—</b></p>
    <div id="live-list" class="sink-list">
      <p class="muted" id="live-empty">No live suggestions yet. Type a term above.</p>
    </div>

    <p class="note">Suggestions are rendered by the browser from an inline
      <code>&lt;script&gt;</code> block so they update without a round trip.
      Results may lag for new products.</p>
  </div>
  <aside class="panel">
    <h2>Popular searches</h2>
    <ul class="list">
      <li><a href="script.php?q=headphones&amp;level=<?php echo e($level); ?>">wireless headphones</a></li>
      <li><a href="script.php?q=keyboard&amp;level=<?php echo e($level); ?>">mechanical keyboard</a></li>
      <li><a href="script.php?q=watch&amp;level=<?php echo e($level); ?>">smart watch</a></li>
      <li><a href="script.php?q=lamp&amp;level=<?php echo e($level); ?>">desk lamp</a></li>
    </ul>
    <div class="kv"><span>Engine</span><b>script.js v1.2</b></div>
    <div class="kv"><span>Latency</span><b>local</b></div>
  </aside>
</div>

<script>
  var term = "<?php echo $term; ?>";
  var products = <?php echo json_encode(array_values(array_map(function ($p) {
      return $p["name"];
  }, $PRODUCTS)), JSON_UNESCAPED_SLASHES); ?>;
  (function (t) {
    var el = document.getElementById("live-term");
    var list = document.getElementById("live-list");
    if (el) el.textContent = t;
    if (!t) return;
    var hits = products.filter(function (p) {
      return p.toLowerCase().indexOf(String(t).toLowerCase()) !== -1;
    });
    if (!hits.length) return;
    var empty = document.getElementById("live-empty");
    if (empty) empty.parentNode.removeChild(empty);
    hits.forEach(function (p) {
      var row = document.createElement("p");
      row.className = "muted";
      row.textContent = "→ " + p;
      list.appendChild(row);
    });
  })(term);
</script>
<?php page_bottom(__FILE__); ?>
