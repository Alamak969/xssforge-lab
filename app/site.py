"""Seed content so Nova Shop looks like a real, populated site."""

# (id, name, emoji, price, rating, reviews, category, desc)
_P = [
    ("Aurora Wireless Headphones", "🎧", 89.99, 4.7, 128, "Audio",
     "Over-ear ANC headphones, 40h battery, multipoint pairing."),
    ("Nova Smart Watch S2", "⌚", 199.0, 4.5, 86, "Wearables",
     "AMOLED, GPS, sleep and workout tracking, 5 ATM."),
    ("Ember Mechanical Keyboard", "⌨️", 129.5, 4.8, 203, "Desk",
     "Hot-swap switches, PBT keycaps, per-key RGB, wired + BT."),
    ("Halo 4K Webcam", "📷", 74.99, 4.3, 51, "Desk",
     "4K/30 video, HDR, dual mics, privacy shutter."),
    ("Drift Portable Speaker", "🔊", 59.0, 4.6, 97, "Audio",
     "IPX7, 24h playtime, stereo pairing, USB-C."),
    ("Pulse E-Reader", "📚", 119.0, 4.4, 64, "Wearables",
     "300 ppi e-ink, warm light, waterproof."),
    ("Volt 65W GaN Charger", "🔌", 39.0, 4.9, 311, "Power",
     "Three ports, 65W GaN, compact travel charger."),
    ("Orbit Wireless Mouse", "🖱️", 49.0, 4.2, 73, "Desk",
     "Silent clicks, 4000 DPI, 70-day battery, USB-C."),
    ("Lumen Desk Lamp", "💡", 69.0, 4.7, 142, "Desk",
     "Tunable white, USB charging port, touch dimmer."),
    ("Core USB-C Hub 7-in-1", "🔗", 54.0, 4.4, 88, "Power",
     "HDMI 4K, 2x USB-A, SD, microSD, 100W passthrough."),
    ("Beam Bluetooth Adapter", "📡", 24.0, 4.1, 42, "Audio",
     "Low-latency transmitter for TV, consoles and cars."),
    ("Zip Power Bank 20k", "🔋", 45.0, 4.6, 176, "Power",
     "20,000 mAh, 22.5W fast charge, dual output."),
    ("Sonic Earbuds Pro", "🎵", 99.0, 4.5, 221, "Audio",
     "ANC earbuds, wireless charging case, spatial audio."),
    ("Slate Tablet Stand", "📐", 29.0, 4.3, 58, "Desk",
     "Aluminium, adjustable angle, cable channel."),
    ("Flux Wireless Charger", "🌀", 34.0, 4.2, 67, "Power",
     "15W Qi pad, anti-slip, case-friendly."),
    ("Nimbus Laptop Sleeve", "💼", 39.0, 4.7, 119, "Travel",
     "Water-resistant felt, 14-inch, magnetic closure."),
    ("Terra Travel Mug", "☕", 27.0, 4.5, 94, "Travel",
     "Vacuum steel, 12h hot, leak-proof lid."),
    ("Vista Monitor Arm", "🖥️", 79.0, 4.6, 132, "Desk",
     "Single gas spring, 32-inch, cable management."),
    ("Pebble Phone Grip", "🪨", 19.0, 4.0, 39, "Travel",
     "Collapsible grip and kickstand, wireless-charge safe."),
    ("Grove Plant Sensor", "🌱", 35.0, 4.3, 61, "Home",
     "Soil moisture, light and temperature over BLE."),
    ("Halo Ring Light", "💫", 42.0, 4.4, 105, "Desk",
     "10-inch, 3 colour temps, phone clamp included."),
    ("Torque Screwdriver Kit", "🔧", 32.0, 4.14, 47, "Home",
     "24 precision bits, magnetic driver, case."),
    ("Echo Conference Mic", "🎙️", 149.0, 4.5, 76, "Audio",
     "360° pickup, USB-C, echo cancellation."),
    ("Slate Notebook Stand", "📓", 22.0, 4.1, 33, "Desk",
     "Wood, angled writing surface, pen slot."),
    ("Flux Mini UPS", "⚡", 89.0, 4.6, 158, "Power",
     "Runs your router for 6 hours during outages."),
    ("Nimbus Travel Adapter", "🧳", 26.0, 4.4, 82, "Travel",
     "150+ countries, 2 USB + 1 USB-C, fused."),
    ("Vista Cable Organiser", "🧵", 16.0, 4.2, 51, "Desk",
     "Magnetic clips, 6-pack, adhesive-free."),
    ("Grove Air Monitor", "🌬️", 79.0, 4.5, 88, "Home",
     "PM2.5, CO2 and humidity with e-ink display."),
    ("Pulse Sleep Mask", "😴", 23.0, 4.3, 70, "Wearables",
     "Contoured, blackout, cooling gel insert."),
    ("Core Docking Station", "🧩", 159.0, 4.7, 144, "Desk",
     "Thunderbolt, dual 4K, 96W, Gigabit Ethernet."),
]
PRODUCTS = [
    dict(id=i + 1, name=n, emoji=e, price=pr, rating=ra, reviews=rv,
         category=c, desc=d)
    for i, (n, e, pr, ra, rv, c, d) in enumerate(_P)
]

# marketplace fields: original price, discount %, units sold
for _p in PRODUCTS:
    _p["orig"] = round(_p["price"] * (1.35 + (_p["id"] % 5) * 0.06), 2)
    _p["discount"] = int(round((1 - _p["price"] / _p["orig"]) * 100))
    _p["sold"] = 120 + (_p["reviews"] * 7 + _p["id"] * 53) % 9400
    _p["mall"] = _p["rating"] >= 4.6

BLOG_POSTS = [
    dict(id=1, slug="meet-nova-2", title="Meet Nova 2: faster, quieter, smarter",
         author="Maya Chen", date="Dec 4, 2026", tag="Product", cover="🚀",
         body="The Nova 2 refresh ships today: a quieter cooling system, a "
              "smarter assistant, and battery life that outlasts your workday. "
              "Existing Nova 1 owners can trade in for 20% off this month."),
    dict(id=2, slug="headphone-tuning-guide", title="The 10-minute headphone tuning guide",
         author="Leo Martins", date="Nov 27, 2026", tag="Guide", cover="🎚️",
         body="A quick guide to getting the most out of the Aurora: pick the "
              "right eartips, update the firmware, and dial the EQ to your "
              "listening profile. It takes ten minutes and changes everything."),
    dict(id=3, slug="secure-shopping", title="Secure online shopping: what we do (and you can too)",
         author="Priya Rao", date="Nov 18, 2026", tag="Security", cover="🔒",
         body="We encrypt everything in transit, we never store full card "
              "numbers, and our team reviews every integration. On your side: "
              "use a unique password, turn on 2FA, and check the padlock before "
              "you pay. Comments are open below — tell us what you think."),
    dict(id=4, slug="desk-setup-2026", title="The minimal desk setup we actually use",
         author="Sam Okafor", date="Nov 9, 2026", tag="Guide", cover="🖥️",
         body="A charger, a lamp, a mouse and a keyboard. That's it. We tested "
              "dozens of combos and landed on a setup that disappears into the "
              "background so you can focus on the work."),
    dict(id=5, slug="ereader-vs-tablet", title="E-reader vs tablet: which should you buy?",
         author="Maya Chen", date="Oct 30, 2026", tag="Opinion", cover="📖",
         body="If you read for hours, e-ink wins every time. If you want video "
              "and colour, a tablet is the better tool. We break down battery, "
              "eye strain, weight and price so you can pick."),
    dict(id=6, slug="warranty-explained", title="Our 2-year warranty, explained",
         author="Priya Rao", date="Oct 21, 2026", tag="Support", cover="🛡️",
         body="What's covered, what isn't, and how to file a claim in under two "
              "minutes. Spoiler: accidental damage is not covered, but defects "
              "always are — no receipts needed."),
    dict(id=7, slug="xss-characters", title="XSS characters: <, >, \", ', /, and friends",
         author="Nova Security", date="Oct 12, 2026", tag="Security", cover="🧪",
         body="XSS lives in characters. The ones that matter: < and > open and "
              "close tags (<script>, <img>, <svg>); \" and ' break out of "
              "attributes (value=\"…\"); / arms the close-tag and self-closing "
              "forms (</script>, <svg/>); = separates an attribute from its "
              "value (onerror=alert(1)); and ( ) call a function. A classic "
              "payload assembles them: <img src=x onerror=alert(1)>. The fix is "
              "never to blacklist a character, but to encode output for the "
              "context it lands in."),
    dict(id=8, slug="csp-in-plain-english", title="Content-Security-Policy in plain English",
         author="Nova Security", date="Oct 3, 2026", tag="Security", cover="🛡️",
         body="CSP is a masthead header that tells the browser which scripts to "
              "trust. 'unsafe-inline' defeats it. A static nonce is as bad as "
              "none. 'self' is only as strong as your own scripts — one JSONP "
              "endpoint or analytics gadget and it falls. And without base-uri, "
              "a <base> tag can move every relative script to an attacker."),
]

# seeded comments per post id
POST_COMMENTS = {
    1: [("Jamie", "Battery life really is as good as claimed."),
        ("Noor", "Trade-in offer ends when?")],
    2: [("Alex", "The EQ tip changed my Aurora completely.")],
    3: [("Rin", "2FA saved me last year, good reminder.")],
    4: [("Sam", "Minimal is the way. Less clutter, more focus.")],
    5: [("Maya", "E-ink for the win if you read a lot.")],
    6: [("Priya", "Filed a claim in 90 seconds, can confirm.")],
    7: [("Dev", "Bookmarking this character cheat sheet.")],
    8: [("Ops", "The JSONP point is underrated.")],
}

# seeded reviews for products (used when a product isn't the review challenge)
REVIEWS = [
    dict(author="Alex", stars=5, text="Exactly as advertised. Build quality is superb."),
    dict(author="Sam", stars=4, text="Great value, wish the cable was longer."),
    dict(author="Rin", stars=5, text="Bought as a gift, recipient loved it."),
]

COMMENTS = [
    dict(author="Jamie", text="The tuning guide worked wonders on my Aurora."),
    dict(author="Noor", text="How long does the trade-in offer last?"),
]
