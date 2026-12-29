"""Validate all 10 YAML prioritization policies against schema, MITRE, and +/- fixtures."""

from __future__ import annotations

import json
import sys

from app.engine.policy_engine import (
    POLICIES_DIR,
    export_policy_sigma,
    load_all_policies,
    matches_policy,
)

VALID_SSVC = {"Act", "Attend", "Track*", "Track"}


def validate_all() -> int:
    policies = load_all_policies()
    if len(policies) != 10:
        print(f"ERROR: Expected 10 YAML policies, found {len(policies)}.", file=sys.stderr)
        return 1

    fixtures_path = POLICIES_DIR / "fixtures" / "sv_pol_fixtures.json"
    fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))

    for pol in policies:
        if pol.ssvc_outcome not in VALID_SSVC:
            print(f"ERROR: {pol.id} has invalid ssvc_outcome {pol.ssvc_outcome!r}", file=sys.stderr)
            return 1
        if not pol.mitre_technique.startswith("T"):
            print(f"ERROR: {pol.id} missing MITRE technique ID", file=sys.stderr)
            return 1
        if pol.id not in fixtures:
            print(f"ERROR: Missing fixture entry for {pol.id}", file=sys.stderr)
            return 1

        pos = fixtures[pol.id]["positive"]
        neg = fixtures[pol.id]["negative"]
        if not matches_policy(pol, pos):
            print(f"ERROR: {pol.id} failed to match its positive fixture.", file=sys.stderr)
            return 1
        if matches_policy(pol, neg):
            print(f"ERROR: {pol.id} falsely matched its negative fixture.", file=sys.stderr)
            return 1

        sigma_yaml = export_policy_sigma(pol)
        if "detection:" not in sigma_yaml:
            print(f"ERROR: {pol.id} Sigma export malformed.", file=sys.stderr)
            return 1

    print(f"OK: Validated {len(policies)} YAML prioritization policies (positive + negative fixtures + Sigma export).")
    return 0


if __name__ == "__main__":
    raise SystemExit(validate_all())
