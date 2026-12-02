"""Combines the ML prediction with simple rules to produce an explainable assessment."""
import pandas as pd

from .data_generator import FEATURES
from .model import RISK_LABELS

RECOMMENDATIONS = [
    (lambda a: a["mfa_enabled"] == 0, "Enable multi-factor authentication."),
    (lambda a: a["encryption_enabled"] == 0, "Enable encryption for data at rest."),
    (lambda a: a["max_cvss"] >= 7.0, "Patch high-severity vulnerabilities (CVSS >= 7) immediately."),
    (lambda a: a["unpatched_vulns"] > 5, "Reduce the backlog of unpatched vulnerabilities."),
    (lambda a: a["days_since_patch"] > 90, "Run a patch cycle - last patch was over 90 days ago."),
    (lambda a: a["open_ports"] > 20, "Close unnecessary open ports / tighten firewall rules."),
    (lambda a: a["failed_logins_24h"] > 20, "Investigate excessive failed logins (possible brute force)."),
    (lambda a: a["internet_facing"] == 1 and a["data_sensitivity"] >= 4,
     "Place sensitive internet-facing asset behind a WAF / reverse proxy."),
]


def assess_asset(model, asset: dict) -> dict:
    """Return risk level, confidence and recommendations for one asset."""
    row = pd.DataFrame([asset])[FEATURES]
    proba = model.predict_proba(row)[0]
    level = int(model.classes_[proba.argmax()])
    return {
        "risk_level": RISK_LABELS[level],
        "confidence": round(float(proba.max()), 3),
        "probabilities": {RISK_LABELS[int(c)]: round(float(p), 3) for c, p in zip(model.classes_, proba)},
        "recommendations": [msg for rule, msg in RECOMMENDATIONS if rule(asset)],
    }
