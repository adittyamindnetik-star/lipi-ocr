"""Compute internal APCER/BPCER summaries from a CSV export; not a PAD engine."""
from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from pathlib import Path


def evaluate(path: Path) -> list[dict[str, str | int | float]]:
    groups: dict[str, list[dict[str, str]]] = defaultdict(list)
    with path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        required = {"species", "presentation", "decision"}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError("CSV needs species,presentation,decision columns")
        for row in reader:
            if row["presentation"] not in {"attack", "bona_fide"} or row["decision"] not in {"accept", "reject", "review"}:
                raise ValueError("Use presentation=attack|bona_fide and decision=accept|reject|review")
            groups[row["species"]].append(row)
    output = []
    for species, rows in sorted(groups.items()):
        attacks = [r for r in rows if r["presentation"] == "attack"]
        bona_fide = [r for r in rows if r["presentation"] == "bona_fide"]
        apcer = sum(r["decision"] == "accept" for r in attacks) / len(attacks) if attacks else None
        bpcer = sum(r["decision"] == "reject" for r in bona_fide) / len(bona_fide) if bona_fide else None
        output.append({"species": species, "attack_trials": len(attacks), "bona_fide_trials": len(bona_fide), "apcer": apcer, "bpcer": bpcer, "manual_review": sum(r["decision"] == "review" for r in rows)})
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    args = parser.parse_args()
    results = evaluate(args.csv)
    print("INTERNAL HARNESS CALCULATION ONLY — supplied labels; no PAD model result")
    print("species | attack_trials | bona_fide_trials | APCER | BPCER | manual_review")
    for row in results:
        apcer = "n/a" if row["apcer"] is None else f"{row['apcer']:.3f}"
        bpcer = "n/a" if row["bpcer"] is None else f"{row['bpcer']:.3f}"
        print(f"{row['species']} | {row['attack_trials']} | {row['bona_fide_trials']} | {apcer} | {bpcer} | {row['manual_review']}")


if __name__ == "__main__":
    main()
