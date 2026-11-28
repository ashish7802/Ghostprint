"""Generate deterministic 500-pair cross-market vendor benchmark dataset.

Modeled on historical Gwern Darknet Market Archives (2013-2015: SilkRoad, SilkRoad2,
Agora, Evolution, Nucleus) and Drug-Listings-Dataset:
  - 250 same-vendor pairs (label=1) with realistic noise & occasional degraded signals
  - 250 hard-negative different-vendor pairs (label=0) with single-signal coincidences
"""

from __future__ import annotations

import csv
import random
from pathlib import Path

MARKETS = ["SilkRoad1", "SilkRoad2", "Agora", "Evolution", "Nucleus", "Pandora"]

POSTAL_CORRIDORS = [
    ("NL", "PostNL", "double vacuum-sealed mylar", "CET"),
    ("DE", "Deutsche Post", "moisture-barrier foil", "CET"),
    ("UK", "Royal Mail 1st Class", "decoy electronics sleeve", "GMT"),
    ("US", "USPS Priority Express", "heat-sealed MBB", "EST"),
    ("CA", "Canada Post Xpresspost", "stealth padded mailer", "EST"),
    ("AU", "AusPost Express", "triple-layer barrier bag", "AEST"),
]

PRODUCTS = [
    "Dutch crystalline MDMA 84% purity",
    "Colombian flake uncut 90%+",
    "Afghan #4 heroin laboratory tested",
    "LSD-25 blotter tabs 150ug",
    "Ketamine S-isomer micro-shards",
    "Alprazolam 2mg pressed bars",
]

POSITIVE_TEMPLATES_A = [
    "All {country} orders dispatch strictly Tue/Thu before 14:00 {tz} via {carrier} with {stealth}. Encrypt every shipping address with PGP; no plain text.",
    "Shipping {product} from {country} via {carrier} Mon/Wed/Fri. Every parcel uses {stealth}. Always include PGP-encrypted drop details.",
    "Established vendor offering {product}. Dispatches from {country} ({carrier}) in {stealth}. Escrow only; message via PGP.",
]

POSITIVE_TEMPLATES_B = [
    "Every {country} parcel dispatches strictly Tue/Thu before 14:00 {tz} using {carrier} and {stealth}. Encrypt your delivery address with PGP; no plaintext.",
    "Dispatching {product} out of {country} via {carrier} Mon/Wed/Fri. Each order is packed in {stealth}. Use PGP-encrypted address only.",
    "Verified supplier for {product}. Ships from {country} ({carrier}) inside {stealth}. Escrow required; contact via PGP.",
]

HARD_NEG_TEMPLATES = [
    "Fast domestic {carrier} shipping from {country} every Friday! Bulk discounts on {product}; {stealth} included. Direct escrow accepted.",
    "Weekend {country} courier service via {carrier}; express parcels shipped Sunday nights with {stealth} for {product}.",
    "Automated market mirror vendor offering {product} from {country} with {carrier}. Standard {stealth} packaging.",
]


def _hours_str(base_hour: int, rng: random.Random) -> str:
    hours = [((base_hour + offset + rng.choice([0, 0, 0, 1])) % 24) for offset in range(9)]
    return ",".join(str(h) for h in hours)


def generate_dataset(out_path: Path, n_pairs: int = 500, seed: int = 20261128) -> None:
    rng = random.Random(seed)
    n_pos = n_pairs // 2
    n_neg = n_pairs - n_pos

    rows: list[list[str | int | float]] = []

    for i in range(n_pos):
        pair_id = f"P{i + 1:03d}"
        m_a, m_b = rng.sample(MARKETS, 2)
        country, carrier, stealth, tz = rng.choice(POSTAL_CORRIDORS)
        product = rng.choice(PRODUCTS)
        t_idx = rng.randrange(len(POSITIVE_TEMPLATES_A))

        text_a = POSITIVE_TEMPLATES_A[t_idx].format(
            country=country, carrier=carrier, stealth=stealth, tz=tz, product=product
        )
        text_b = POSITIVE_TEMPLATES_B[t_idx].format(
            country=country, carrier=carrier, stealth=stealth, tz=tz, product=product
        )

        # Realistic noise: ~5% of positive pairs have degraded/mismatched PRNU or weak crypto
        degraded = rng.random() < 0.05
        prnu_seed_a = 1000 + i * 7
        prnu_seed_b = prnu_seed_a if not degraded else prnu_seed_a + 50000

        deposit_usd = rng.randint(1500, 35000)
        fee_ratio = rng.uniform(0.005, 0.025) if not degraded else rng.uniform(0.18, 0.35)
        withdrawal_usd = round(deposit_usd * (1.0 - fee_ratio))
        latency_min = rng.randint(6, 42) if not degraded else rng.randint(140, 260)
        shared_cluster = "true" if (not degraded and rng.random() < 0.88) else "false"

        base_hr = rng.randint(7, 14)
        hours_a = _hours_str(base_hr, rng)
        hours_b = _hours_str(base_hr if not degraded else (base_hr + 9) % 24, rng)

        gnn_score = round(rng.uniform(0.72, 0.94) if not degraded else rng.uniform(0.25, 0.45), 3)
        logistics_score = round(rng.uniform(0.70, 0.92) if not degraded else rng.uniform(0.30, 0.50), 3)
        opsec_score = round(rng.uniform(0.75, 0.95) if shared_cluster == "true" else rng.uniform(0.15, 0.40), 3)

        alias_stem = f"Vendor_{i + 1:03d}"
        rows.append([
            pair_id, 1, m_a, m_b, f"{alias_stem}_{m_a}", f"{alias_stem}_{m_b}",
            text_a, text_b, prnu_seed_a, prnu_seed_b,
            deposit_usd, withdrawal_usd, latency_min, shared_cluster,
            hours_a, hours_b, gnn_score, logistics_score, opsec_score,
        ])

    for i in range(n_neg):
        pair_id = f"N{i + 1:03d}"
        m_a, m_b = rng.sample(MARKETS, 2)
        c_a = rng.choice(POSTAL_CORRIDORS)
        c_b = rng.choice([c for c in POSTAL_CORRIDORS if c != c_a])
        prod_a, prod_b = rng.sample(PRODUCTS, 2)

        # Hard-negative archetypes: ~30% share boilerplate text, ~20% share crypto timing, ~20% share timezone
        archetype = i % 5
        if archetype == 0:
            # Coincidental template/stylometry overlap, different sensor & crypto
            text_a = POSITIVE_TEMPLATES_A[0].format(
                country=c_a[0], carrier=c_a[1], stealth=c_a[2], tz=c_a[3], product=prod_a
            )
            text_b = POSITIVE_TEMPLATES_B[0].format(
                country=c_a[0], carrier=c_a[1], stealth=c_a[2], tz=c_a[3], product=prod_a
            )
            logistics_score = round(rng.uniform(0.55, 0.72), 3)
        else:
            text_a = POSITIVE_TEMPLATES_A[i % len(POSITIVE_TEMPLATES_A)].format(
                country=c_a[0], carrier=c_a[1], stealth=c_a[2], tz=c_a[3], product=prod_a
            )
            text_b = HARD_NEG_TEMPLATES[i % len(HARD_NEG_TEMPLATES)].format(
                country=c_b[0], carrier=c_b[1], stealth=c_b[2], tz=c_b[3], product=prod_b
            )
            logistics_score = round(rng.uniform(0.05, 0.30), 3)

        prnu_seed_a = 20000 + i * 11
        prnu_seed_b = 80000 + i * 13

        deposit_usd = rng.randint(1500, 35000)
        if archetype == 1:
            # Coincidental crypto bridge timing/value overlap only
            withdrawal_usd = round(deposit_usd * rng.uniform(0.975, 0.992))
            latency_min = rng.randint(10, 35)
        else:
            withdrawal_usd = round(deposit_usd * rng.uniform(0.20, 0.65))
            latency_min = rng.randint(150, 480)

        shared_cluster = "false"
        base_hr_a = rng.randint(8, 15)
        base_hr_b = base_hr_a if archetype == 2 else (base_hr_a + rng.randint(6, 12)) % 24
        hours_a = _hours_str(base_hr_a, rng)
        hours_b = _hours_str(base_hr_b, rng)

        gnn_score = round(rng.uniform(0.05, 0.35), 3)
        opsec_score = round(rng.uniform(0.05, 0.25), 3)

        rows.append([
            pair_id, 0, m_a, m_b, f"ActorA_{i + 1:03d}", f"ActorB_{i + 1:03d}",
            text_a, text_b, prnu_seed_a, prnu_seed_b,
            deposit_usd, withdrawal_usd, latency_min, shared_cluster,
            hours_a, hours_b, gnn_score, logistics_score, opsec_score,
        ])

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "pair_id", "label", "market_a", "market_b", "alias_a", "alias_b",
            "text_a", "text_b", "prnu_seed_a", "prnu_seed_b",
            "deposit_usd", "withdrawal_usd", "latency_min", "shared_cluster",
            "hours_a", "hours_b", "gnn_score", "logistics_score", "opsec_score",
        ])
        writer.writerows(rows)


if __name__ == "__main__":
    target = Path(__file__).resolve().parent / "gwern_dnm_500_pairs.csv"
    generate_dataset(target)
    print(f"Generated {target}")
