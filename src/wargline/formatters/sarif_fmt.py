import json
from collections.abc import Mapping
from typing import Any

from wargline.core.models import Finding, ScanReport, Severity
from wargline.core.registry import RuleRegistry
from wargline.i18n import translate
from wargline.rules.base import BaseRule

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_SECURITY_SEVERITY: dict[Severity, str] = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "info": "0.0",
}

_SARIF_LEVEL: dict[Severity, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _to_file_uri(path: str) -> str:
    if path.startswith("file://"):
        return path
    if path.startswith("/"):
        return f"file://{path}"
    return f"file:///{path}"


def _locale_prefix_for_rule(rule: BaseRule) -> str | None:
    notes_key = rule.blast_radius.notes_key
    suffix = ".blast_radius"
    if notes_key.endswith(suffix):
        return notes_key[: -len(suffix)]
    return None


def _build_rule_descriptor(
    rule_id: str,
    *,
    finding: Finding | None,
    rule: BaseRule | None,
    lang: str,
) -> dict[str, Any]:
    severity: Severity
    tags: list[str]
    short_text: str
    full_text: str

    if finding is not None:
        severity = finding.severity
        tags = [finding.layer, *finding.mitre_attack]
        short_text = finding.title
        if finding.explanation is not None and finding.explanation.risk:
            full_text = finding.explanation.risk
        else:
            full_text = finding.summary
    elif rule is not None:
        severity = rule.severity
        tags = [rule.layer, *rule.mitre_attack]
        prefix = _locale_prefix_for_rule(rule)
        if prefix is not None:
            title_key = f"{prefix}.title"
            risk_key = f"{prefix}.risk"
            resolved_title = translate(title_key, lang=lang)
            resolved_risk = translate(risk_key, lang=lang)
            short_text = resolved_title if resolved_title != title_key else rule_id
            full_text = (
                resolved_risk
                if resolved_risk != risk_key
                else ((rule.__doc__ or "").strip() or short_text)
            )
        else:
            short_text = rule_id
            full_text = (rule.__doc__ or "").strip() or rule_id
    else:
        severity = "info"
        tags = []
        short_text = rule_id
        full_text = rule_id

    return {
        "id": rule_id,
        "shortDescription": {"text": short_text},
        "fullDescription": {"text": full_text},
        "properties": {
            "tags": tags,
            "security-severity": _SECURITY_SEVERITY[severity],
        },
    }


def build_sarif_dict(
    report: ScanReport,
    *,
    rules: Mapping[str, BaseRule] | None = None,
) -> dict[str, Any]:
    """Construct a SARIF 2.1.0 document dictionary from a ScanReport."""
    rule_lookup: Mapping[str, BaseRule]
    if rules is not None:
        rule_lookup = rules
    else:
        registry = RuleRegistry.discover()
        rule_lookup = {r.rule_id: r for r in registry.list_rules()}

    findings_by_rule: dict[str, Finding] = {}
    for finding in report.findings:
        findings_by_rule.setdefault(finding.rule_id, finding)

    ordered_rule_ids: list[str] = list(dict.fromkeys(report.rules_evaluated))
    for finding in report.findings:
        if finding.rule_id not in ordered_rule_ids:
            ordered_rule_ids.append(finding.rule_id)

    sarif_rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}
    for idx, rule_id in enumerate(ordered_rule_ids):
        rule_indices[rule_id] = idx
        sarif_rules.append(
            _build_rule_descriptor(
                rule_id,
                finding=findings_by_rule.get(rule_id),
                rule=rule_lookup.get(rule_id),
                lang=report.lang,
            )
        )

    results: list[dict[str, Any]] = []
    for finding in report.findings:
        entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "ruleIndex": rule_indices[finding.rule_id],
            "level": _SARIF_LEVEL[finding.severity],
            "message": {"text": finding.summary},
        }
        if finding.related_paths:
            entry["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": _to_file_uri(path)}}}
                for path in finding.related_paths
            ]
        else:
            entry["logicalLocations"] = [
                {"name": report.host.hostname, "kind": "module"},
            ]
        results.append(entry)

    notifications: list[dict[str, Any]] = [
        {
            "descriptor": {"id": rule_id},
            "level": "error",
            "message": {"text": err_msg},
        }
        for rule_id, err_msg in sorted(report.errors.items())
    ]

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "wargline",
                        "version": report.version,
                        "rules": sarif_rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": len(report.errors) == 0,
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "results": results,
            }
        ],
    }


def format_sarif(
    report: ScanReport,
    *,
    rules: Mapping[str, BaseRule] | None = None,
) -> str:
    """Serialize a ScanReport as SARIF 2.1.0 JSON."""
    return json.dumps(build_sarif_dict(report, rules=rules), indent=2)
