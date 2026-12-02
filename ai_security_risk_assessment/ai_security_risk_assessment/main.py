"""AI-Based Security Risk Assessment System - entry point.

Usage:
    python main.py                 # train model + assess sample assets
    python main.py --asset-file assets.json   # assess your own assets (JSON list/dict)
"""
import argparse
import json
import os

from src.data_generator import generate_dataset
from src.model import train_model, save_model, load_model, feature_importances
from src.report import format_report, save_json
from src.risk_scorer import assess_asset

SAMPLE_ASSETS = {
    "web-server-prod": dict(open_ports=25, unpatched_vulns=9, max_cvss=9.1, days_since_patch=200,
                            failed_logins_24h=40, mfa_enabled=0, internet_facing=1,
                            data_sensitivity=5, encryption_enabled=0),
    "internal-hr-db": dict(open_ports=3, unpatched_vulns=1, max_cvss=4.2, days_since_patch=20,
                           failed_logins_24h=2, mfa_enabled=1, internet_facing=0,
                           data_sensitivity=5, encryption_enabled=1),
    "dev-test-vm": dict(open_ports=10, unpatched_vulns=4, max_cvss=6.5, days_since_patch=120,
                        failed_logins_24h=10, mfa_enabled=0, internet_facing=0,
                        data_sensitivity=2, encryption_enabled=1),
}


def main():
    parser = argparse.ArgumentParser(description="AI-Based Security Risk Assessment System")
    parser.add_argument("--asset-file", help="JSON file: {name: {feature: value, ...}, ...}")
    parser.add_argument("--retrain", action="store_true", help="Force model retraining")
    args = parser.parse_args()

    os.makedirs("data", exist_ok=True)
    model_path = "data/model.joblib"

    if args.retrain or not os.path.exists(model_path):
        print("Training model on synthetic data...")
        model, report = train_model(generate_dataset())
        save_model(model, model_path)
        print(report)
        print("Top features:")
        for name, imp in feature_importances(model)[:5]:
            print(f"  {name}: {imp:.3f}")
    else:
        model = load_model(model_path)

    assets = SAMPLE_ASSETS
    if args.asset_file:
        with open(args.asset_file) as f:
            assets = json.load(f)

    results = {}
    for name, asset in assets.items():
        result = assess_asset(model, asset)
        results[name] = result
        print("\n" + format_report(name, asset, result))

    save_json(results)
    print("\nSaved report to data/report.json")


if __name__ == "__main__":
    main()
