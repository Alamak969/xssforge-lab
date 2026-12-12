<?php
/* Catalogue + journal data for the NovaShop Classic storefront. */

$PRODUCTS = [
    1 => ["name" => "Aurora Wireless Headphones", "price" => 89.00, "cat" => "Audio",
          "icon" => "🎧", "rating" => 4.8, "reviews" => 214,
          "blurb" => "40-hour battery, active noise canceling, USB-C."],
    2 => ["name" => "Pulse Smart Watch", "price" => 129.00, "cat" => "Wearables",
          "icon" => "⌚", "rating" => 4.6, "reviews" => 168,
          "blurb" => "Heart-rate, GPS and a 7-day battery in 38 mm."],
    3 => ["name" => "Nimbus Mechanical Keyboard", "price" => 74.50, "cat" => "Desk",
          "icon" => "⌨️", "rating" => 4.9, "reviews" => 402,
          "blurb" => "Hot-swap switches, PBT caps, wired or 2.4 GHz."],
    4 => ["name" => "Orbit 4K Webcam", "price" => 99.00, "cat" => "Desk",
          "icon" => "📷", "rating" => 4.4, "reviews" => 97,
          "blurb" => "4K/30, auto-framing and a privacy shutter."],
    5 => ["name" => "Drift Bluetooth Speaker", "price" => 59.00, "cat" => "Audio",
          "icon" => "🔊", "rating" => 4.5, "reviews" => 143,
          "blurb" => "IP67, 18 hours, stereo pairing."],
    6 => ["name" => "Halo Desk Lamp", "price" => 42.00, "cat" => "Desk",
          "icon" => "💡", "rating" => 4.7, "reviews" => 76,
          "blurb" => "Warm-to-cool dimming with a USB charge port."],
];

$CATEGORIES = ["All", "Audio", "Wearables", "Desk"];

$POSTS = [
    ["slug" => "index", "title" => "The 2026 desk reset", "date" => "Dec 4, 2026",
     "tag" => "Guides", "excerpt" => "Six upgrades that make a small desk feel twice as big."],
    ["slug" => "index", "title" => "Why we still ship PHP 5.6", "date" => "Nov 21, 2026",
     "tag" => "Engineering", "excerpt" => "A very honest post about our legacy storefront."],
    ["slug" => "index", "title" => "Holiday delivery dates", "date" => "Nov 12, 2026",
     "tag" => "Store news", "excerpt" => "Order by Dec 18 for delivery before the holidays."],
];

function price_fmt(float $p): string {
    return "$" . number_format($p, 2);
}
