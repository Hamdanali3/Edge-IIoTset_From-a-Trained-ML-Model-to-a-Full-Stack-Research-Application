import sys
import json
import argparse
import joblib
import pandas as pd

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--input", required=True)
    args = parser.parse_args()

    bundle = joblib.load(args.model)
    model = bundle["pipeline"]
    features = bundle["features"]
    class_names = bundle.get("class_names", [])
    task = bundle.get("task", "classification")

    with open(args.input, "r") as f:
        data = json.load(f)

    frame = pd.DataFrame([[data[feat] for feat in features]], columns=features)

    raw_pred = model.predict(frame)[0]
    pred_idx = raw_pred.item() if hasattr(raw_pred, "item") else raw_pred
    prediction_label = (
        class_names[int(pred_idx)]
        if isinstance(pred_idx, (int, float)) and 0 <= int(pred_idx) < len(class_names)
        else pred_idx
    )

    result = {
        "prediction": prediction_label,
        "predicted_class_index": pred_idx,
        "task": task,
        "disclaimer": "Research/teaching prototype only. Edge-IIoTset 15-class intrusion detection.",
    }

    if task == "classification" and hasattr(model, "predict_proba"):
        probs = [round(float(p), 6) for p in model.predict_proba(frame)[0].tolist()]
        result["probabilities"] = probs
        if len(class_names) == len(probs):
            result["class_probabilities"] = {
                class_names[i]: probs[i] for i in range(len(probs))
            }

    print(json.dumps(result))

if __name__ == "__main__":
    main()
