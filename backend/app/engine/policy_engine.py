"""YAML Policy-as-Code loader, evaluator, and Sigma-style exporter for Sieve."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

POLICIES_DIR = Path(__file__).resolve().parent / "policies"


@dataclass(frozen=True)
class PrioritizationPolicy:
    id: str
    name: str
    status: str
    ssvc_outcome: str
    sla_days: int
    mitre_tactic: str
    mitre_technique: str
    description: str
    conditions: dict[str, Any]
    recommended_action: str
    raw_yaml: str


@lru_cache(maxsize=1)
def load_all_policies() -> list[PrioritizationPolicy]:
    policies: list[PrioritizationPolicy] = []
    for path in sorted(POLICIES_DIR.glob("sv_pol_*.yaml")):
        raw_text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(raw_text)
        mitre = doc.get("mitre_attack") or {}
        policies.append(
            PrioritizationPolicy(
                id=str(doc["id"]),
                name=str(doc["name"]),
                status=str(doc.get("status", "stable")),
                ssvc_outcome=str(doc["ssvc_outcome"]),
                sla_days=int(doc["sla_days"]),
                mitre_tactic=str(mitre.get("tactic", "")),
                mitre_technique=str(mitre.get("technique", "")),
                description=str(doc["description"]),
                conditions=dict(doc.get("conditions") or {}),
                recommended_action=str(doc["recommended_action"]),
                raw_yaml=raw_text,
            )
        )
    return policies


def matches_policy(policy: PrioritizationPolicy, ctx: dict[str, Any]) -> bool:
    cond = policy.conditions
    for key, expected in cond.items():
        if key == "epss_min":
            score = ctx.get("epss_score")
            if score is None or float(score) < float(expected):
                return False
        elif key == "epss_max":
            score = ctx.get("epss_score")
            if score is None or float(score) > float(expected):
                return False
        elif key == "cvss_min":
            if float(ctx.get("cvss_score", 0.0)) < float(expected):
                return False
        elif key == "scanner_count_min":
            if int(ctx.get("scanner_count", 1)) < int(expected):
                return False
        elif key == "ssvc_tier_in":
            if ctx.get("ssvc_tier") not in expected:
                return False
        else:
            if ctx.get(key) != expected:
                return False
    return True


def evaluate_policies(
    ctx: dict[str, Any],
    enabled_map: dict[str, bool] | None = None,
) -> list[str]:
    matched: list[str] = []
    for pol in load_all_policies():
        if enabled_map is not None and not enabled_map.get(pol.id, True):
            continue
        if matches_policy(pol, ctx):
            matched.append(pol.id)
    return matched


def export_policy_sigma(policy: PrioritizationPolicy) -> str:
    """Render a Sigma-compatible detection rule representation of a YAML prioritization policy."""
    sigma_doc = {
        "title": f"Sieve Vulnerability Governance — {policy.name}",
        "id": policy.id.lower(),
        "status": policy.status,
        "description": policy.description,
        "logsource": {
            "category": "vulnerability_scan",
            "product": "sieve_normalizer",
        },
        "detection": {
            "selection": policy.conditions,
            "condition": "selection",
        },
        "level": (
            "critical"
            if policy.ssvc_outcome == "Act"
            else ("high" if policy.ssvc_outcome == "Attend" else "low")
        ),
        "tags": [
            f"attack.{policy.mitre_tactic.lower().replace(' ', '_')}",
            f"attack.{policy.mitre_technique.lower()}",
            f"ssvc.{policy.ssvc_outcome.lower().replace('*', '_star')}",
        ],
    }
    return yaml.safe_dump(sigma_doc, sort_keys=False)
