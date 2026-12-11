import pandas as pd
import joblib
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(__file__))

sys.path.append(BASE_DIR)

from preprocessing.preprocess import preprocess_data

rf_model = joblib.load(
    os.path.join(BASE_DIR, "models", "random_forest.pkl")
)

isolation_model = joblib.load(
    os.path.join(BASE_DIR, "models", "isolation_forest.pkl")
)


def analyze_network_data(raw_data):

    processed_data = preprocess_data(raw_data)

    rf_predictions = rf_model.predict(processed_data)
    attack_probabilities = rf_model.predict_proba(processed_data)[:, 1]

    if_predictions = isolation_model.predict(processed_data)

    results = pd.DataFrame({
        "Random_Forest": [
            "ATTACK" if p == 1 else "BENIGN"
            for p in rf_predictions
        ],
        "Attack_Probability": attack_probabilities,
        "Isolation_Forest": [
            "ANOMALY" if p == -1 else "NORMAL"
            for p in if_predictions
        ]
    })



        # Hybrid threat assessment

    def classify_threat(rf_prediction, if_prediction):

        if rf_prediction == "ATTACK" and if_prediction == "ANOMALY":
            return "BOTH_MODELS_FLAGGED"

        elif rf_prediction == "ATTACK":
            return "ML_ATTACK"

        elif if_prediction == "ANOMALY":
            return "POTENTIAL_UNKNOWN_THREAT"

        else:
            return "NORMAL"


    results["Threat_Status"] = results.apply(
        lambda row: classify_threat(
            row["Random_Forest"],
            row["Isolation_Forest"]
        ),
        axis=1
    )

    

    # Generate security summary
    summary = {
        "total_records": len(results),
        "attacks_detected": int(
            (results["Random_Forest"] == "ATTACK").sum()
        ),
        "anomalies_detected": int(
            (results["Isolation_Forest"] == "ANOMALY").sum()
        ),
        "both_flagged": int(
            (
                (results["Random_Forest"] == "ATTACK") &
                (results["Isolation_Forest"] == "ANOMALY")
            ).sum()
        ),
        "model_disagreements": int(
            (
                (results["Random_Forest"] == "ATTACK") !=
                (results["Isolation_Forest"] == "ANOMALY")
            ).sum()
        )
    }

    return results, summary