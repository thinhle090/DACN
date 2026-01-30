# models.py
import os
import numpy as np
import joblib
from sklearn.ensemble import GradientBoostingClassifier
import xgboost as xgb
from tensorflow.keras import layers, models, losses
from tensorflow.keras.models import load_model
import shap

MODEL_DIR = "models"
os.makedirs(MODEL_DIR, exist_ok=True)

class XGBoostModel:
    def __init__(self):
        self.model_path = os.path.join(MODEL_DIR, "xgb.joblib")
        if os.path.exists(self.model_path):
            self.model = joblib.load(self.model_path)
        else:
            self.model = self._train_dummy()
            joblib.dump(self.model, self.model_path)

    def _train_dummy(self):
        # Train a tiny xgboost on synthetic data so inference can run.
        X = np.random.rand(200, 20)
        y = (X.sum(axis=1) > 10).astype(int)
        clf = xgb.XGBClassifier(use_label_encoder=False, eval_metric="logloss")
        clf.fit(X, y)
        return clf

    def prepare_vector(self, precomp):
        # convert precomp dict to fixed-length vector (20 features)
        vec = np.zeros(20, dtype=float)
        vec[0] = precomp.get("perm_count", 0)
        vec[1] = precomp.get("avg_size", 0) / (1024*1024)  # MB
        mf = precomp.get("mfcc_summary", [0]*13)
        vec[2:15] = np.array(mf)[:13]
        vec[15] = precomp.get("lsb_avg", 0)
        vec[16] = precomp.get("trailing_data_flag", 0)
        # rest are zeros
        return vec.reshape(1, -1)

    def predict_proba(self, xvec):
        proba = self.model.predict_proba(xvec)[0][1]
        return float(proba)

class CNNModel:
    def __init__(self):
        # For demo: simple CNN placeholder. In practice use trained model for images/spectrograms
        self.model_path = os.path.join(MODEL_DIR, "cnn.h5")
        if os.path.exists(self.model_path):
            self.model = load_model(self.model_path)
        else:
            self.model = self._build_small_model()
            self.model.save(self.model_path)

    def _build_small_model(self):
        inp = layers.Input(shape=(64,64,1))
        x = layers.Conv2D(8, 3, activation="relu")(inp)
        x = layers.MaxPool2D()(x)
        x = layers.Flatten()(x)
        x = layers.Dense(16, activation="relu")(x)
        out = layers.Dense(1, activation="sigmoid")(x)
        m = models.Model(inp, out)
        m.compile(optimizer="adam", loss="binary_crossentropy")
        return m

    def score_resources(self, resources):
        # For demo, produce a pseudo-score by hashing resource filenames
        if not resources:
            return 0.0
        scores = []
        import hashlib
        for r in resources:
            h = hashlib.sha256(r.encode()).hexdigest()
            val = int(h[:6], 16) % 1000 / 1000.0
            scores.append(val)
        return float(np.mean(scores))

class AutoencoderModel:
    def __init__(self):
        self.model_path = os.path.join(MODEL_DIR, "ae.h5")
        if os.path.exists(self.model_path):
            self.model = load_model(self.model_path)
        else:
            self.model = self._build_small_ae()
            self.model.save(self.model_path)

    def _build_small_ae(self):
        inp = layers.Input(shape=(128,))
        x = layers.Dense(64, activation="relu")(inp)
        x = layers.Dense(32, activation="relu")(x)
        x = layers.Dense(64, activation="relu")(x)
        out = layers.Dense(128, activation="sigmoid")(x)
        m = models.Model(inp, out)
        m.compile(optimizer="adam", loss="mse")
        return m

    def score_resources(self, resources):
        # For demo, compute pseudo anomaly score
        if not resources:
            return 0.0
        import random
        return float(np.mean([random.random() for _ in resources]))

def shap_explain(model, xvec):
    # Try to run SHAP explanation for xgboost
    try:
        explainer = shap.Explainer(model)
        vals = explainer(xvec)
        # return top features
        df = {}
        for i, v in enumerate(vals.values[0]):
            df[f"f{i}"] = float(v)
        return {"shap": df}
    except Exception as e:
        return {"shap_error": str(e)}
