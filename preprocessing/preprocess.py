import pandas as pd
import numpy as np
import json
import os

BASE_DIR = os.path.dirname(__file__)

with open(os.path.join(BASE_DIR, "feature_columns.json"), "r") as f:
    FEATURE_COLUMNS = json.load(f)

with open(os.path.join(BASE_DIR, "imputation_values.json"), "r") as f:
    IMPUTATION_VALUES = json.load(f)


def preprocess_data(df):

    df = df.copy()
    df.columns = df.columns.str.strip()

    missing_features = [
        col for col in FEATURE_COLUMNS
        if col not in df.columns
    ]

    if missing_features:
        raise ValueError(
            f"Missing required features: {missing_features}"
        )

    df = df[FEATURE_COLUMNS].copy()

    for col in FEATURE_COLUMNS:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    negative_features = [
        "Flow Duration",
        "Flow Bytes/s",
        "Flow Packets/s"
    ]

    for col in negative_features:
        df.loc[df[col] < 0, col] = np.nan

    df.fillna(IMPUTATION_VALUES, inplace=True)

    return df