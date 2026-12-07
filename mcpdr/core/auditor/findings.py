from __future__ import annotations

from ..rules import rule_catalog
from ..schema import AuditFinding, stable_id


def make_finding(
    rule_id: str,
    *,
    description: str,
    evidence: str,
    evidence_key: str,
    host: str | None = None,
    user: str | None = None,
    harness: str | None = None,
    server_name: str | None = None,
) -> AuditFinding:
    meta = rule_catalog()[rule_id]
    return AuditFinding(
        finding_id=stable_id(rule_id, host, server_name, evidence_key),
        rule_id=rule_id,
        severity=meta.severity,
        category=meta.category,
        title=meta.title,
        description=description,
        host=host,
        user=user,
        harness=harness,
        server_name=server_name,
        evidence=evidence,
        remediation=meta.remediation,
    )
