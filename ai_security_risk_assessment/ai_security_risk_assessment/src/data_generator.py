"""Generates a synthetic asset/security-posture dataset for training the base model."""
import numpy as np
import pandas as pd

FEATURES = [
    "open_ports",              # number of exposed ports
    "unpatched_vulns",         # known unpatched vulnerabilities
    "max_cvss",                # highest CVSS score among vulns (0-10)
    "days_since_patch",        # days since last patch cycle
    "failed_logins_24h",       # failed login attempts in last 24h
    "mfa_enabled",             # 1 if MFA is enabled else 0
    "internet_facing",         # 1 if asset is internet facing
    "data_sensitivity",        # 1 (public) .. 5 (highly confidential)
    "encryption_enabled",      # 1 if data at rest is encrypted
]


def generate_dataset(n_samples: int = 2000, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    df = pd.DataFrame({
        "open_ports": rng.integers(0, 40, n_samples),
        "unpatched_vulns": rng.poisson(3, n_samples),
        "max_cvss": np.clip(rng.normal(5.5, 2.5, n_samples), 0, 10).round(1),
        "days_since_patch": rng.integers(0, 365, n_samples),
        "failed_logins_24h": rng.poisson(8, n_samples),
        "mfa_enabled": rng.integers(0, 2, n_samples),
        "internet_facing": rng.integers(0, 2, n_samples),
        "data_sensitivity": rng.integers(1, 6, n_samples),
        "encryption_enabled": rng.integers(0, 2, n_samples),
    })

    # Rule-based "ground truth" risk score used to label synthetic data.
    score = (
        0.04 * df["open_ports"]
        + 0.15 * df["unpatched_vulns"]
        + 0.25 * df["max_cvss"]
        + 0.004 * df["days_since_patch"]
        + 0.03 * df["failed_logins_24h"]
        + 1.0 * (1 - df["mfa_enabled"])
        + 1.2 * df["internet_facing"]
        + 0.4 * df["data_sensitivity"]
        + 0.8 * (1 - df["encryption_enabled"])
        + rng.normal(0, 0.4, n_samples)
    )
    # Bucket into 0=Low, 1=Medium, 2=High, 3=Critical using quantiles
    df["risk_level"] = pd.qcut(score, q=[0, 0.4, 0.75, 0.93, 1.0], labels=[0, 1, 2, 3]).astype(int)
    return df
