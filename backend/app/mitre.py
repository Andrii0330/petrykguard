from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.models import MitreMatch

TACTIC_ORDER: list[str] = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "stealth",
    "defense-impairment",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]

TACTIC_LABELS: dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation",
    "defense-evasion": "Defense Evasion",
    "stealth": "Defense Evasion (Stealth)",
    "defense-impairment": "Defense Impairment",
    "credential-access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement",
    "collection": "Collection",
    "command-and-control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


class MitreCatalog:
    """Verified MITRE ATT&CK Enterprise lookup backed by indexed STIX data."""

    def __init__(self, index_data: dict[str, Any]) -> None:
        self._tactics: dict[str, dict[str, Any]] = index_data.get("tactics", {})
        self._techniques: dict[str, dict[str, Any]] = index_data.get("techniques", {})

    @classmethod
    def load_default(cls) -> MitreCatalog:
        repo_root = Path(__file__).resolve().parents[2]
        index_path = repo_root / "data" / "mitre" / "enterprise_index.json"
        with index_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        return cls(data)

    def get_technique(self, technique_id: str) -> dict[str, Any] | None:
        return self._techniques.get(technique_id.strip().upper())

    def tactic_order(self, tactic: str) -> int:
        slug = tactic.strip().lower()
        try:
            return TACTIC_ORDER.index(slug)
        except ValueError:
            return len(TACTIC_ORDER)

    def tactic_label(self, tactic: str) -> str:
        slug = tactic.strip().lower()
        if slug in TACTIC_LABELS:
            return TACTIC_LABELS[slug]
        tactic_obj = self._tactics.get(slug)
        if tactic_obj and tactic_obj.get("name"):
            return str(tactic_obj["name"])
        return slug.replace("-", " ").title()

    def build_match(
        self,
        technique_id: str,
        preferred_tactic: str | None = None,
        confidence: float = 0.85,
    ) -> MitreMatch:
        tech = self.get_technique(technique_id)
        if tech is None:
            raise ValueError(f"Unverified MITRE ATT&CK technique ID: {technique_id}")

        tactics: list[str] = tech.get("tactics") or ["execution"]
        chosen_tactic = (
            preferred_tactic
            if preferred_tactic and preferred_tactic in tactics
            else tactics[0]
        )
        return MitreMatch(
            technique_id=tech["id"],
            technique_name=tech["name"],
            tactic=chosen_tactic,
            tactic_label=self.tactic_label(chosen_tactic),
            url=tech["url"],
            confidence=confidence,
        )
