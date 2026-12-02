"""Train, evaluate, save and load the AI risk classification model."""
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

from .data_generator import FEATURES

RISK_LABELS = {0: "Low", 1: "Medium", 2: "High", 3: "Critical"}


def train_model(df, test_size: float = 0.2, seed: int = 42):
    X, y = df[FEATURES], df["risk_level"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=seed, stratify=y
    )
    model = RandomForestClassifier(n_estimators=200, max_depth=10, random_state=seed)
    model.fit(X_train, y_train)
    report = classification_report(
        y_test, model.predict(X_test),
        target_names=list(RISK_LABELS.values()), zero_division=0,
    )
    return model, report


def save_model(model, path: str = "data/model.joblib"):
    joblib.dump(model, path)


def load_model(path: str = "data/model.joblib"):
    return joblib.load(path)


def feature_importances(model):
    return sorted(zip(FEATURES, model.feature_importances_), key=lambda x: -x[1])
