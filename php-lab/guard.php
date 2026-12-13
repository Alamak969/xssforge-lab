<?php
/* Shared difficulty ladder for the real PHP lab (port 8002).
 *
 * The Flask lab on :8000 has a per-scenario stage selector. This gives the PHP
 * storefront the same idea: a global Low / Medium / High level that each
 * challenge page honours, persisted in a cookie so links and reloads keep it.
 *
 * The ladder is a different *category* at every stage, not the same blacklist
 * made stronger:
 *   Low    — signature pass: script tags, JS URIs, literal alert()
 *   Medium — adds every on*= handler plus confirm()/eval(), so the bypass
 *            moves into srcdoc and relies on the HTML parser
 *   High   — adds srcdoc, the dialog words and plugin tags, but (like a real
 *            WAF) never decodes HTML entities. The browser decodes them later,
 *            which is the documented bypass (entity-encoded javascript: URL).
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
        "low" => "signature pass: tag, JS URI, alert()",
        "medium" => "tag + JS-URI block",
        "high" => "handler + function block, entities untouched",
    ][$current];
    $out .= '<span class="level-note">' . e($note) . '</span></div>';
    return $out;
}

/** Delete every match until the value stops changing (no token reassembly). */
function lab_strip(string $value, array $patterns): string {
    $prev = null;
    while ($value !== $prev) {
        $prev = $value;
        foreach ($patterns as $re) {
            $value = preg_replace($re, '', $value);
        }
    }
    return $value;
}

/**
 * Text-context ladder (search echo, reviews, support, stored UA).
 *
 * Low is a real signature pass, not raw: script tags, JS URIs and the literal
 * alert() are removed. An unnamed handler still fires (`onerror=confirm(1)`).
 * Medium removes every handler and confirm()/eval(); the bypass moves into
 * `srcdoc`, whose entity-encoded script the byte-wise WAF never sees as code.
 * High removes srcdoc, the dialog words and plugin tags, but still never
 * decodes entities: an entity-encoded `javascript:` in an href survives.
 */
function lab_filter_text(string $value, ?string $level = null): string {
    $level = $level ?? lab_level();

    // Low: structural signatures only.
    $value = lab_strip($value, [
        '#<\s*/?\s*script\b[^>]*>#i',
        '#(?:java|vb)script\s*:#i',
        '#\balert\s*\(#i',
    ]);
    if ($level === "low") return $value;

    // Medium: every inline handler, confirm()/eval(), still no srcdoc rule.
    $value = lab_strip($value, [
        '#\bon\w+\s*=#i',
        '#\b(?:confirm|eval)\s*\(#i',
    ]);
    if ($level === "medium") return $value;

    // High: dialog words, srcdoc, plugin tags, data:text/html. Entities stay.
    return lab_strip($value, [
        '#\b(?:alert|confirm|prompt|eval|Function)\b#i',
        '#\bsrcdoc\b#i',
        '#data\s*:\s*text/html#i',
        '#<\s*(?:object|embed|base|meta)\b#i',
    ]);
}

/**
 * Inline-handler ladder (handler.php's onclick).
 *
 * Low removes alert( only; Medium adds confirm(; High adds prompt/eval/Function.
 * The browser decodes character references inside the attribute, so High can
 * only remove literal words — `&#97;lert(1)` still compiles to alert(1).
 */
function lab_filter_handler(string $value, ?string $level = null): string {
    $level = $level ?? lab_level();
    $value = lab_strip($value, ['#\balert\s*\(#i']);
    if ($level === "low") return $value;
    $value = lab_strip($value, ['#\bconfirm\s*\(#i']);
    if ($level === "medium") return $value;
    return lab_strip($value, ['#\b(?:prompt|eval|Function)\b#i']);
}

/**
 * Script-context ladder (the value lands inside an inline <script> string).
 *
 * Every level escapes quotes/backslashes with addslashes(), so breaking the JS
 * string is never the answer. Low strips opening <script> tags; the HTML parser
 * still ends the element at a literal </script>, which is the Low bypass.
 * Medium also removes alert() and JS URIs; High also removes handlers, the
 * dialog words and srcdoc. The High bypass is an entity-encoded javascript:
 * URL after the closing tag — the WAF sees bytes, the browser sees code.
 */
function lab_filter_js(string $value, ?string $level = null): string {
    $level = $level ?? lab_level();
    $value = addslashes($value);

    // All levels: opening tags only. A closing </script> still ends the block.
    $value = lab_strip($value, ['#<\s*script\b[^>]*>#i']);
    if ($level === "low") return $value;

    $value = lab_strip($value, [
        '#\balert\s*\(#i',
        '#(?:java|vb)script\s*:#i',
    ]);
    if ($level === "medium") return $value;

    return lab_strip($value, [
        '#\bon\w+\s*=#i',
        '#\b(?:confirm|prompt|eval|Function)\b#i',
        '#\bsrcdoc\b#i',
        '#data\s*:\s*text/html#i',
        '#<\s*(?:object|embed|base|meta)\b#i',
    ]);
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
