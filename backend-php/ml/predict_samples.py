import sys
import json
import argparse
import joblib
import pandas as pd

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--csv", required=True)
    args = parser.parse_args()

    bundle = joblib.load(args.model)
    model = bundle["pipeline"]
    features = bundle["features"]
    class_names = bundle.get("class_names", [])

    df = pd.read_csv(args.csv)
    preds = model.predict(df[features])
    probs = model.predict_proba(df[features])

    results = []
    for i in range(len(df)):
        p_idx = int(preds[i])
        label = class_names[p_idx] if 0 <= p_idx < len(class_names) else str(p_idx)
        conf = float(probs[i][p_idx])
        results.append({
            "class_index": p_idx,
            "label": label,
            "confidence": conf,
        })

    print(json.dumps({"predictions": results}))

if __name__ == "__main__":
    main()
