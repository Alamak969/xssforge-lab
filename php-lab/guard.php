<?php
/* Shared difficulty ladder for the real PHP lab (port 8002).
 *
 * The Flask lab on :8000 has a per-scenario stage selector. This gives the PHP
 * storefront the same idea: a global Low / Medium / High level that each
 * challenge page honours, persisted in a cookie so links and reloads keep it.
 *
 * The ladder is a different *category* at every stage, not the same blacklist
 * made stronger:
 *   Low    — the page's original legacy bug (raw echo, addslashes, ...)
 *   Medium — blocks the tag family and JS URIs, so an event handler still works
 *   High   — also strips every on*= handler and the alert/confirm/prompt words,
 *            but (like a real WAF) never decodes HTML entities. The browser
 *            decodes them later, which is the documented bypass.
 *
 * Technique pages that are not context-free (PHP_SELF, ENT_COMPAT attribute,
 * onclick, LFI, blind log) stay single-technique; the dashboard labels them.
 */

const LAB_LEVELS = ["low", "medium", "high"];
const LAB_LEVEL_COOKIE = "nova-lab-level";

function lab_level(): string {
    static $resolved = null;
    if ($resolved !== null) return $resolved;

    $picked = null;
    if (isset($_GET["level"]) && in_array($_GET["level"], LAB_LEVELS, true)) {
        $picked = $_GET["level"];
    } elseif (isset($_COOKIE[LAB_LEVEL_COOKIE])
              && in_array($_COOKIE[LAB_LEVEL_COOKIE], LAB_LEVELS, true)) {
        $picked = $_COOKIE[LAB_LEVEL_COOKIE];
    }

    if ($picked !== null && (!isset($_COOKIE[LAB_LEVEL_COOKIE])
                             || $_COOKIE[LAB_LEVEL_COOKIE] !== $picked)) {
        if (!headers_sent()) {
            setcookie(LAB_LEVEL_COOKIE, $picked, [
                "expires" => time() + 60 * 60 * 24 * 30,
                "path" => "/",
                "samesite" => "Lax",
            ]);
        }
        $_COOKIE[LAB_LEVEL_COOKIE] = $picked;
    }

    $resolved = $picked ?: "low";
    return $resolved;
}

function lab_level_label(string $level): string {
    return ["low" => "Low", "medium" => "Medium", "high" => "High"][$level] ?? "Low";
}

/** Build a link to $path keeping the current query string, with one level. */
function lab_level_url(string $path, string $level): string {
    $qs = $_GET;
    unset($qs["level"]);
    $qs["level"] = $level;
    return e($path . "?" . http_build_query($qs));
}

/** Low / Medium / High pill bar for challenge pages that honour the ladder. */
function lab_level_bar(string $current = ""): string {
    if ($current === "") $current = lab_level();
    $path = strtok($_SERVER["REQUEST_URI"] ?? "index.php", "?");
    $out = '<div class="level-bar"><span class="level-key">Challenge level</span>';
    foreach (LAB_LEVELS as $key) {
        $out .= '<a class="level-pill' . ($key === $current ? " on" : "") . '" href="'
              . lab_level_url($path, $key) . '">' . e(lab_level_label($key)) . '</a>';
    }
    $note = [
        "low" => "legacy code, no defence",
        "medium" => "tag + JS-URI block",
        "high" => "handler + function block, entities untouched",
    ][$current];
    $out .= '<span class="level-note">' . e($note) . '</span></div>';
    return $out;
}

/**
 * Text-context ladder (raw echo, addslashes, $_REQUEST, stored UA...).
 *
 * Deleting the tag family at Medium leaves event handlers intact; High then
 * strips handlers and the dialog words but deliberately does not decode
 * entities, so `<iframe srcdoc="&lt;script&gt;...&lt;/script&gt;">` reaches the
 * browser untouched. That differential is the intended High bypass.
 */
function lab_filter_text(string $value, ?string $level = null): string {
    $level = $level ?? lab_level();
    if ($level === "low") return $value;

    // Medium: remove <script> tags and JS URIs.
    $value = preg_replace('#<\s*/?\s*script\b[^>]*>#i', '', $value);
    $value = preg_replace('#(?:java|vb)script\s*:#i', '', $value);
    if ($level === "medium") return $value;

    // High: every inline handler, the dialog words, plugin tags, data: URIs.
    $value = preg_replace('#\bon\w+\s*=#i', '', $value);
    $value = preg_replace('#\b(?:alert|confirm|prompt)\s*\(#i', '', $value);
    $value = preg_replace('#<\s*(?:object|embed|base|meta)\b#i', '', $value);
    $value = preg_replace('#data\s*:\s*text/html#i', '', $value);
    return $value;
}

/**
 * Inline-handler ladder (handler.php's onclick). The browser decodes character
 * references inside an attribute value, so High can only remove the literal
 * words — `&#97;lert(1)` still compiles to alert(1).
 */
function lab_filter_handler(string $value, ?string $level = null): string {
    $level = $level ?? lab_level();
    if ($level === "low") return $value;
    if ($level === "medium") return preg_replace('#alert#i', '', $value);
    return preg_replace('#\b(?:alert|confirm|prompt|eval|Function)\b#i', '', $value);
}

/**
 * Script-context ladder (an inline <script> with the value in a JS string or
 * JSON blob).
 *
 * Low is raw. Medium escapes quotes/backslashes, so the JS string cannot be
 * broken — but the HTML parser still ends the script element at `</script>`.
 * High additionally strips opening <script> tags, handlers and dialog words,
 * yet the closing tag still terminates the block: that is the bypass.
 */
function lab_filter_js(string $value, ?string $level = null): string {
    $level = $level ?? lab_level();
    if ($level === "low") return $value;
    $value = addslashes($value);
    if ($level === "medium") return $value;
    // Opening tags only. A closing </script> is still parsed by the browser.
    $value = preg_replace('#<\s*script\b[^>]*>#i', '', $value);
    $value = preg_replace('#\bon\w+\s*=#i', '', $value);
    $value = preg_replace('#\b(?:alert|confirm|prompt)\s*\(#i', '', $value);
    return $value;
}

/**
 * "Hardest WAF" for the assistant / live chat.
 *
 * Blocks opening and closing script tags, every handler, the dialog words,
 * javascript:/vbscript:, srcdoc, data:text/html and plugin tags — then repeats
 * until nothing changes. It still inspects bytes only: HTML entities are never
 * decoded, so an entity-hidden scheme in an iframe src reaches the browser
 * as `javascript:` and runs in the parent window.
 */
function lab_filter_max(string $value): string {
    $value = rawurldecode($value);
    $prev = null;
    while ($value !== $prev) {
        $prev = $value;
        $value = preg_replace('#<\s*/?\s*script\b#i', '', $value);
        $value = preg_replace('#\bon\w+\s*=#i', '', $value);
        $value = preg_replace('#\b(?:alert|confirm|prompt|eval|Function)\s*\(#i', '', $value);
        $value = preg_replace('#(?:java|vb)script\s*:#i', '', $value);
        $value = preg_replace('#\bsrcdoc\b#i', '', $value);
        $value = preg_replace('#data\s*:\s*text/html#i', '', $value);
        $value = preg_replace('#<\s*(?:object|embed|base|meta)\b#i', '', $value);
    }
    return $value;
}
