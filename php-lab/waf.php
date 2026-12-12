<?php
/* NovaWAF 1.4 — a ModSecurity/OWASP-CRS-style signature + anomaly engine.
 *
 * Not a toy blacklist:
 *   - rules carry CRS-style ids, categories, severity and anomaly score
 *   - input is normalised first (NUL strip, URL-decode, comment/space folding;
 *     level 3 decodes twice) so trivial encoding does not slip through
 *   - every matching rule contributes to an inbound anomaly score; the request
 *     is blocked at the CRS default threshold (5), exactly like ModSecurity
 *   - scanner User-Agents are blocked by rule 913100
 *   - blocks are real 403s with a transaction id, score, matched rules and an
 *     audit-log entry — not silent string stripping
 *
 * Three paranoia levels:
 *   low    — XSS/script, JS URIs, alert/eval, SQLi, LFI, RCE, CRLF
 *   medium — + every inline on*= handler, confirm(), SQLi time/union tricks
 *   high   — + prompt(), data:text/html, object/embed/base, expression()
 *
 * The blind spot is the same one real WAFs have: patterns are matched against
 * the decoded bytes, while HTML entities inside an attribute value are only
 * decoded by the browser afterwards.
 */

const NOVAWAF_THRESHOLD = 5;

function waf_rules(string $level = "low"): array {    $rules = [
        // --- XSS -----------------------------------------------------------
        ["id" => "941100", "msg" => "XSS: <script> tag", "cat" => "XSS",
         "sev" => "critical", "score" => 5, "re" => "#<\s*script#i"],
        ["id" => "941110", "msg" => "XSS: javascript:/vbscript: URI", "cat" => "XSS",
         "sev" => "critical", "score" => 5, "re" => "#(?:java|vb)script\s*:#i"],
        ["id" => "941170", "msg" => "XSS: alert() call", "cat" => "XSS",
         "sev" => "critical", "score" => 5, "re" => "#alert\s*\(#i"],
        ["id" => "941180", "msg" => "RCE: eval() call", "cat" => "RCE",
         "sev" => "critical", "score" => 5, "re" => "#eval\s*\(#i"],
        ["id" => "941190", "msg" => "XSS: document.cookie access", "cat" => "XSS",
         "sev" => "warning", "score" => 2, "re" => "#document\s*\.\s*cookie#i"],
        ["id" => "941200", "msg" => "XSS: expression() (legacy IE)", "cat" => "XSS",
         "sev" => "critical", "score" => 5, "re" => "#expression\s*\(#i"],
        ["id" => "941210", "msg" => "XSS: data:text/html URI", "cat" => "XSS",
         "sev" => "critical", "score" => 5, "re" => "#data\s*:\s*text/html#i"],
        ["id" => "941220", "msg" => "XSS: <object>/<embed>/<base> tag", "cat" => "XSS",
         "sev" => "error", "score" => 4, "re" => "#<\s*(?:object|embed|base)\b#i"],
        ["id" => "941230", "msg" => "XSS: CSS @import / behavior", "cat" => "XSS",
         "sev" => "warning", "score" => 2, "re" => "#(?:@import|behavior\s*:)#i"],

        // --- SQL injection -------------------------------------------------
        ["id" => "942100", "msg" => "SQLi: UNION SELECT", "cat" => "SQLi",
         "sev" => "critical", "score" => 5, "re" => "#union\s+(?:all\s+)?select#i"],
        ["id" => "942110", "msg" => "SQLi: SQL comment sequence", "cat" => "SQLi",
         "sev" => "warning", "score" => 2, "re" => "#(?:--\s|/\*|\#\s)#"],
        ["id" => "942120", "msg" => "SQLi: quoted OR expression", "cat" => "SQLi",
         "sev" => "error", "score" => 4, "re" => "#['\"]\s*or\s+['\"\d]#i"],
        ["id" => "942200", "msg" => "SQLi: sleep()/benchmark() time probe", "cat" => "SQLi",
         "sev" => "error", "score" => 4, "re" => "#(?:sleep|benchmark)\s*\(#i"],
        ["id" => "942210", "msg" => "SQLi: information_schema / load_file", "cat" => "SQLi",
         "sev" => "critical", "score" => 5, "re" => "#(?:information_schema|load_file\s*\()#i"],

        // --- LFI / traversal ------------------------------------------------
        ["id" => "930100", "msg" => "LFI: path traversal ../", "cat" => "LFI",
         "sev" => "critical", "score" => 5, "re" => "#\.\./#"],
        ["id" => "930110", "msg" => "LFI/RFI: sensitive stream or path", "cat" => "LFI",
         "sev" => "critical", "score" => 5,
         "re" => "#(?:etc/passwd|php://(?:filter|input)|file://|zip://|phar://)#i"],

        // --- command execution ---------------------------------------------
        ["id" => "932100", "msg" => "RCE: shell function call", "cat" => "RCE",
         "sev" => "critical", "score" => 5,
         "re" => "#\b(?:system|exec|passthru|shell_exec|popen|proc_open)\s*\(#i"],
        ["id" => "932110", "msg" => "RCE: shell/interpreter path", "cat" => "RCE",
         "sev" => "critical", "score" => 5,
         "re" => "#(?:cmd\.exe|powershell|/bin/(?:ba)?sh|/usr/bin/env)#i"],

        // --- protocol ------------------------------------------------------
        ["id" => "920100", "msg" => "Protocol: CRLF injection", "cat" => "Protocol",
         "sev" => "critical", "score" => 5, "re" => "#(?:\r|\n|%0d|%0a)#i"],
    ];

    if ($level === "medium" || $level === "high") {
        $rules[] = ["id" => "941160", "msg" => "XSS: inline event handler (on*=)", "cat" => "XSS",
                    "sev" => "critical", "score" => 5, "re" => "#\son\w+\s*=#i"];
        $rules[] = ["id" => "941150", "msg" => "XSS: confirm() call", "cat" => "XSS",
                    "sev" => "critical", "score" => 5, "re" => "#confirm\s*\(#i"];
        $rules[] = ["id" => "941240", "msg" => "XSS: <svg>/<math> vector", "cat" => "XSS",
                    "sev" => "warning", "score" => 2, "re" => "#<\s*(?:svg|math)\b#i"];
        $rules[] = ["id" => "942220", "msg" => "SQLi: stacked query separator", "cat" => "SQLi",
                    "sev" => "error", "score" => 4, "re" => "#;\s*(?:select|insert|update|delete)#i"];
    }

    if ($level === "high") {
        $rules[] = ["id" => "941161", "msg" => "XSS: prompt() call", "cat" => "XSS",
                    "sev" => "critical", "score" => 5, "re" => "#prompt\s*\(#i"];
        $rules[] = ["id" => "941250", "msg" => "XSS: <iframe> tag", "cat" => "XSS",
                    "sev" => "warning", "score" => 2, "re" => "#<\s*iframe\b#i"];
        $rules[] = ["id" => "942230", "msg" => "SQLi: hex/char obfuscation", "cat" => "SQLi",
                    "sev" => "warning", "score" => 2, "re" => "#\b(?:0x[0-9a-f]{4,}|char\s*\()#i"];
    }

    return $rules;
}

/**
 * Distinct doctrine per paranoia level. The three levels are not "the same
 * blacklist, stronger": each one changes the *category* of rule that blocks,
 * and therefore the *category* of bypass required.
 */
function waf_profile(string $level = "low"): array {
    $profiles = [
        "low" => [
            "label" => "L1 · Low",
            "engine" => "signature blacklist",
            "blocks" => "tags & JS URIs",
            "category" => "<script>, javascript:, alert(), eval(), SQLi/LFI/RCE signatures",
            "bypass" => "an event handler the rules never name",
            "example" => "<svg/onload=confirm(1)>",
            "decodes" => "URL-decode ×1",
        ],
        "medium" => [
            "label" => "L2 · Medium",
            "engine" => "signature + keyword blacklist",
            "blocks" => "inline handlers & function words",
            "category" => "every on*= handler, confirm(), SVG/Math vectors, SQLi time/stacked",
            "bypass" => "move the code into a tag the rules do not describe",
            "example" => '<iframe srcdoc="&lt;script&gt;prompt(1)&lt;/script&gt;">',
            "decodes" => "URL-decode ×1",
        ],
        "high" => [
            "label" => "L3 · High",
            "engine" => "handler + function blacklist, deep decode",
            "blocks" => "handlers, function names & plugin tags",
            "category" => "on*=, alert/confirm/prompt, data:text/html, object/embed/base",
            "bypass" => "entity-encode the call after the WAF decodes the URL",
            "example" => '<iframe srcdoc="&lt;script&gt;&#x70;rompt(1)&lt;/script&gt;">',
            "decodes" => "URL-decode ×2",
        ],
    ];
    return $profiles[$level] ?? $profiles["low"];
}

/** Normalise the way a real WAF does before matching. */
function waf_normalize(string $value, string $level = "low"): string {
    $v = str_replace("\0", "", $value);
    $v = rawurldecode($v);                       // catch double-encoded input
    if ($level === "high") $v = rawurldecode($v);
    $v = preg_replace("#/\*.*?\*/#s", " ", $v);  // SQL comment folding
    $v = preg_replace("#[ \t\r\n]+#", " ", $v);  // whitespace folding
    return trim($v);
}

/**
 * Inspect one request. The request is blocked when the inbound anomaly score
 * reaches the CRS default threshold (5).
 *
 * Returns: blocked, score, threshold, matches[], normalized, id, msg.
 */
function waf_inspect_request(string $value, string $level = "low", string $ua = ""): array {
    $normalized = waf_normalize($value, $level);
    $matches = [];

    foreach (waf_rules($level) as $r) {
        if (preg_match($r["re"], $normalized, $m)) {
            $matches[] = [
                "id" => $r["id"], "msg" => $r["msg"], "cat" => $r["cat"],
                "sev" => $r["sev"], "score" => $r["score"],
                "data" => substr($m[0], 0, 80),
            ];
        }
    }

    // CRLF is folded out by normalisation, so inspect the raw bytes too.
    if (preg_match("#(?:\r|\n|%0d|%0a)#i", $value, $m)) {
        $matches[] = [
            "id" => "920100", "msg" => "Protocol: CRLF injection", "cat" => "Protocol",
            "sev" => "critical", "score" => 5, "data" => substr($m[0], 0, 80),
        ];
    }

    // Rule 913100: hostile scanner User-Agent (Burp/curl stay allowed — this is
    // a training lab, not a production edge).
    if ($ua !== "" && preg_match("#(?:sqlmap|nikto|nuclei|nmap|masscan|wpscan|gobuster|dirbuster|ffuf)#i", $ua)) {
        $matches[] = [
            "id" => "913100", "msg" => "Scanner detected: hostile User-Agent", "cat" => "Scanner",
            "sev" => "critical", "score" => 5, "data" => substr($ua, 0, 80),
        ];
    }

    $score = 0;
    foreach ($matches as $m) $score += $m["score"];
    $blocked = $score >= NOVAWAF_THRESHOLD;

    return [
        "blocked" => $blocked,
        "score" => $score,
        "threshold" => NOVAWAF_THRESHOLD,
        "matches" => $matches,
        "normalized" => $normalized,
        "id" => $matches[0]["id"] ?? null,
        "msg" => $matches[0]["msg"] ?? null,
    ];
}

/** Backwards-compatible wrapper for a single value. */
function waf_inspect(string $value, string $level = "low"): array {
    return waf_inspect_request($value, $level);
}

/** Legacy helper: returns the value if it passes, "" if blocked. */
function waf(string $value, int $mode = 1): string {
    $level = [1 => "low", 2 => "medium", 3 => "high"][$mode] ?? "low";
    return waf_inspect($value, $level)["blocked"] ? "" : $value;
}

/** Append a blocked transaction to the audit log (JSON lines, escaped on read). */
function waf_audit(array $entry): void {
    $entry["ts"] = date("c");
    $entry["ip"] = $_SERVER["REMOTE_ADDR"] ?? "127.0.0.1";
    $line = json_encode($entry, JSON_UNESCAPED_SLASHES);
    @file_put_contents(__DIR__ . "/waf-audit.log", $line . "\n", FILE_APPEND | LOCK_EX);
}
