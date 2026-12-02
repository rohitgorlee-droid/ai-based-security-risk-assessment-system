# AI-Based Security Risk Assessment System (Base Project)

A simple base project that uses machine learning (Random Forest) to classify the
security risk level of IT assets (Low / Medium / High / Critical) and generate
actionable recommendations.

## Structure
```
main.py                  Entry point (train + assess)
src/data_generator.py    Synthetic dataset generator
src/model.py             Train / save / load the model
src/risk_scorer.py       ML prediction + rule-based recommendations
src/report.py            Text / JSON reporting
tests/test_basic.py      Basic pipeline test
```

## Setup & Run
```bash
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Assess your own assets:
```bash
python main.py --asset-file assets.json
```
`assets.json` format: `{"my-server": {"open_ports": 12, "unpatched_vulns": 3, "max_cvss": 7.5,
"days_since_patch": 45, "failed_logins_24h": 5, "mfa_enabled": 1, "internet_facing": 1,
"data_sensitivity": 4, "encryption_enabled": 1}}`

Run tests: `pytest`

## Next steps
Replace the synthetic data with real scanner/SIEM data (Nessus, Qualys, CloudTrail),
add a REST API (FastAPI) and a dashboard.
