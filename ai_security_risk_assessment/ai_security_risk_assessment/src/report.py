"""Plain-text and JSON report helpers."""
import json


def format_report(name: str, asset: dict, result: dict) -> str:
    lines = [
        f"=== Security Risk Assessment: {name} ===",
        f"Risk Level : {result['risk_level']} (confidence {result['confidence']:.0%})",
        "Probabilities: " + ", ".join(f"{k}={v:.2f}" for k, v in result["probabilities"].items()),
        "Recommendations:",
    ]
    lines += [f"  - {r}" for r in result["recommendations"]] or ["  - No immediate actions."]
    return "\n".join(lines)


def save_json(results: dict, path: str = "data/report.json"):
    with open(path, "w") as f:
        json.dump(results, f, indent=2)
