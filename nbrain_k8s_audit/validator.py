"""Offline Kubernetes Pod spec auditor enforcing NCA ECC-2, SAMA CSF & SDAIA PDPL controls."""
from __future__ import annotations
from typing import Any

APPROVED_SOVEREIGN_REGIONS = {"me-central2", "me-central1", "me-south-1", "cairo-onprem-1", "riyadh-onprem-1"}


def audit_pod_spec(pod: dict[str, Any]) -> dict[str, Any]:
    violations: list[str] = []
    meta = pod.get("metadata") or {}
    labels = meta.get("labels") or {}
    spec = pod.get("spec") or {}

    region = labels.get("topology.kubernetes.io/region") or (spec.get("nodeSelector") or {}).get("topology.kubernetes.io/region")
    if region not in APPROVED_SOVEREIGN_REGIONS:
        violations.append(f"NCA-ECC-2-4: Missing or unapproved sovereign region `{region}`")

    if spec.get("automountServiceAccountToken", True) is not False:
        violations.append("SAMA-CSF-K8S-02: automountServiceAccountToken must be false")

    for c in spec.get("containers") or []:
        img = str(c.get("image") or "")
        if img.endswith(":latest") or (":" not in img and "@sha256:" not in img):
            violations.append(f"NCA-ECC-4-1: Mutable container tag `{img}` prohibited; pin digest or immutable release")
        sc = c.get("securityContext") or {}
        if sc.get("runAsNonRoot") is not True:
            violations.append(f"SAMA-CSF-K8S-05: Container `{c.get('name')}` must set runAsNonRoot=true")

    return {"compliant": len(violations) == 0, "violations": violations}
