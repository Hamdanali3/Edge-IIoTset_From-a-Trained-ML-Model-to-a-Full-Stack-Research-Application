"""Export model metadata to JSON for the PHP backend to read at startup."""
import json
import argparse
from pathlib import Path
import joblib

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    bundle = joblib.load(args.model)
    meta = {
        "features": bundle["features"],
        "class_names": bundle.get("class_names", []),
        "task": bundle.get("task", "classification"),
    }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Exported model metadata to {out}")

if __name__ == "__main__":
    main()
