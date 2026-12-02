import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from src.data_generator import generate_dataset, FEATURES
from src.model import train_model
from src.risk_scorer import assess_asset


def test_pipeline():
    df = generate_dataset(500)
    assert set(FEATURES).issubset(df.columns)
    model, _ = train_model(df)
    risky = dict(open_ports=35, unpatched_vulns=12, max_cvss=9.8, days_since_patch=300,
                 failed_logins_24h=60, mfa_enabled=0, internet_facing=1,
                 data_sensitivity=5, encryption_enabled=0)
    result = assess_asset(model, risky)
    assert result["risk_level"] in ("High", "Critical")
    assert result["recommendations"]
