"""
Train the phishing URL detection model.

This script reads a CSV of URLs labelled as 0 (legitimate) or 1 (phishing),
extracts numeric features from each URL using feature_extraction.py, trains
a Random Forest classifier, evaluates it, and saves the trained model to
the model/ directory so the Flask app can load it for predictions.

Run this once before starting the Flask app:
    python train_model.py

Re-run any time you change the dataset or the feature list.
"""

import os
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)

from feature_extraction import extract_features, FEATURE_NAMES

# ---------- File paths ----------
DATA_PATH = os.path.join("data", "urls.csv")
MODEL_DIR = "model"
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.pkl")


def load_dataset(path: str) -> pd.DataFrame:
    """Load the labelled URL dataset from CSV."""
    print(f"[1/5] Loading dataset from {path} ...")
    df = pd.read_csv(path)
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError(
            "CSV must contain 'url' and 'label' columns. "
            "label = 0 for legitimate, 1 for phishing."
        )
    df = df.dropna(subset=["url", "label"])
    df["label"] = df["label"].astype(int)
    print(f"      Loaded {len(df)} rows "
          f"({(df['label'] == 1).sum()} phishing, "
          f"{(df['label'] == 0).sum()} legitimate)")
    return df


def build_feature_matrix(df: pd.DataFrame):
    """Apply feature extraction to every URL and return X, y arrays."""
    print("[2/5] Extracting features from URLs ...")
    feature_rows = [extract_features(u) for u in df["url"]]
    X = pd.DataFrame(feature_rows, columns=FEATURE_NAMES)
    y = df["label"].values
    print(f"      Built feature matrix of shape {X.shape}")
    return X, y


def train_and_evaluate(X, y):
    """Split data, train a Random Forest, and print evaluation metrics."""
    print("[3/5] Splitting data into train/test sets (80/20) ...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("[4/5] Training Random Forest classifier ...")
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_split=2,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    # Evaluate on test set
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)

    print("\n----- Evaluation -----")
    print(f"Test accuracy: {accuracy:.4f}")
    print("\nClassification report:")
    print(classification_report(
        y_test, y_pred, target_names=["legitimate (0)", "phishing (1)"]
    ))
    print("Confusion matrix [rows = actual, cols = predicted]:")
    print(confusion_matrix(y_test, y_pred))

    # Top features by importance — useful to understand the model
    importances = pd.Series(
        model.feature_importances_, index=FEATURE_NAMES
    ).sort_values(ascending=False)
    print("\nTop 10 most important features:")
    for name, score in importances.head(10).items():
        print(f"  {name:<22} {score:.4f}")

    return model


def save_model(model, path: str):
    """Persist the trained model to disk."""
    print(f"\n[5/5] Saving model to {path} ...")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    joblib.dump(model, path)
    print("      Done. The Flask app will load this file on startup.")


def main():
    df = load_dataset(DATA_PATH)
    X, y = build_feature_matrix(df)
    model = train_and_evaluate(X, y)
    save_model(model, MODEL_PATH)


if __name__ == "__main__":
    main()
