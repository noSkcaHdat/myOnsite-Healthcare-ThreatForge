"""Step 1 test: print the generated mock streams.

Run:
    .venv/Scripts/python.exe scripts/show_mock_data.py
    .venv/Scripts/python.exe scripts/show_mock_data.py --seed 7 --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.mocks.generators import generate_mock_dataset, scenario_labels  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--json", action="store_true", help="dump one full record from each stream")
    args = parser.parse_args()

    data = generate_mock_dataset(seed=args.seed)
    internal = data["internal_transaction_logs"]
    external = data["external_threat_feeds"]
    labels = scenario_labels()

    print(f"seed={args.seed}  internal={len(internal)} records  external={len(external)} records\n")

    print("=" * 108)
    print("INTERNAL TRANSACTION LOGS")
    print("=" * 108)
    print(f"{'entity_id':<12} {'anomaly_type':<26} {'score':>6} {'amount':>10} "
          f"{'route':<8} {'prec30d':>8} {'priors':>7}")
    print("-" * 108)
    for s in internal:
        route = f"{s.customer_home_country}->{s.merchant_country}"
        print(f"{s.entity_id:<12} {s.anomaly_type:<26} {s.anomaly_score:>6.3f} "
              f"{s.amount:>10,.2f} {route:<8} {s.detector_precision_30d:>8.2f} "
              f"{s.prior_confirmed_fraud_30d:>7}")

    print()
    print("=" * 108)
    print("EXTERNAL THREAT FEEDS")
    print("=" * 108)
    print(f"{'entity_id':<12} {'feed_name':<22} {'indicator_type':<22} {'threat':>7} "
          f"{'prec30d':>8} {'fp_rate':>8} {'corrob':>7}")
    print("-" * 108)
    for s in external:
        print(f"{s.entity_id:<12} {s.feed_name:<22} {s.indicator_type:<22} "
              f"{s.threat_level:>7.3f} {s.feed_precision_30d:>8.2f} "
              f"{s.feed_false_positive_rate_30d:>8.2f} {s.corroborating_sources:>7}")

    print()
    print("=" * 108)
    print("SCENARIO COVERAGE (what each entity is here to prove)")
    print("=" * 108)
    int_ids = {s.entity_id for s in internal}
    ext_ids = {s.entity_id for s in external}
    for entity_id, label in labels.items():
        present = []
        if entity_id in int_ids:
            present.append("internal")
        if entity_id in ext_ids:
            present.append("external")
        print(f"  {entity_id}  [{'+'.join(present):<17}]  {label}")

    print()
    print(f"  paired in both streams : {sorted(int_ids & ext_ids)}")
    print(f"  internal only          : {sorted(int_ids - ext_ids)}")
    print(f"  external only          : {sorted(ext_ids - int_ids)}")

    if args.json:
        print()
        print("=" * 108)
        print("FULL RECORD SHAPE -- one from each stream")
        print("=" * 108)
        print(json.dumps(json.loads(internal[0].model_dump_json()), indent=2))
        print()
        print(json.dumps(json.loads(external[0].model_dump_json()), indent=2))


if __name__ == "__main__":
    main()
