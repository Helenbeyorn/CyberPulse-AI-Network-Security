import ollama


def generate_shap_summary(evidence):

    summary = []

    for item in evidence["shap_explanations"]:

        if item["shap_value"] > 0:
            contribution = "Supports ATTACK"

        elif item["shap_value"] < 0:
            contribution = "Supports BENIGN"

        else:
            contribution = "No directional contribution"

        summary.append({
            "feature": item["feature"],
            "actual_value": item["actual_value"],
            "shap_value": item["shap_value"],
            "contribution": contribution
        })

    return summary


def generate_verified_summary(evidence):

    prediction = evidence["random_forest_prediction"]
    probability = evidence["attack_probability"]
    isolation = evidence["isolation_forest_prediction"]

    if prediction == "ATTACK" and isolation == "ANOMALY":
        comparison = "Both models flagged the record."

    elif prediction == "ATTACK" and isolation == "NORMAL":
        comparison = (
            "Models disagree: Random Forest predicted ATTACK, "
            "while Isolation Forest classified the record as NORMAL."
        )

    elif prediction == "BENIGN" and isolation == "ANOMALY":
        comparison = (
            "Models disagree: Random Forest predicted BENIGN, "
            "while Isolation Forest flagged an anomaly."
        )

    else:
        comparison = "Both models classified the record as non-suspicious."

    return {
        "random_forest": prediction,
        "attack_probability": probability,
        "isolation_forest": isolation,
        "model_comparison": comparison
    }

def generate_llm_explanation(evidence):

    summary = generate_verified_summary(evidence)
    shap_summary = generate_shap_summary(evidence)

    shap_text = ""

    for item in shap_summary[:3]:
        shap_text += (
            f"- **{item['feature']}**: "
            f"SHAP = {item['shap_value']:.5f} "
            f"({item['contribution']})\n"
        )

    report = f"""
### 1. Model Results

- **Random Forest:** {summary['random_forest']}
- **Attack Probability:** {summary['attack_probability']:.2%}
- **Isolation Forest:** {summary['isolation_forest']}

### 2. SHAP Explanation

{shap_text}

Positive SHAP values support the ATTACK prediction, while negative
values support the BENIGN prediction.

### 3. Overall Interpretation

{summary['model_comparison']}

### 4. Limitations

These are model predictions, not confirmed attacks.
False positives and false negatives are possible.
SHAP explains model behaviour, not actual attack causes.
"""

    return report