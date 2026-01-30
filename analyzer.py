# analyzer.py
import os
import time
import shutil
import json
import joblib
import numpy as np
from utils import unpack_apk, quick_rules_prescan, extract_static_features, extract_resources, compute_precomputed_features, save_metadata
from models import XGBoostModel, CNNModel, AutoencoderModel, shap_explain
from pathlib import Path
import requests

class APKAnalyzer:
    def __init__(self, task_id, task_record, sandbox_enabled=False, sandbox_api=None):
        self.task_id = task_id
        self.task = task_record
        self.sandbox_enabled = sandbox_enabled
        self.sandbox_api = sandbox_api
        self.workdir = Path("work") / task_id
        self.workdir.mkdir(parents=True, exist_ok=True)

        # thresholds
        self.high_th = 0.8
        self.low_th = 0.3

        # load models (these will train/load as needed)
        self.xgb = XGBoostModel()
        self.cnn = CNNModel()
        self.ae = AutoencoderModel()

    def update(self, step_name, msg=None):
        entry = {"step": step_name, "msg": msg or ""}
        self.task["status"].append(entry)
        self.task["completed_steps"] = len(self.task["status"])

    def run(self, apk_path):
        t0 = time.time()
        self.update("Ingest APK", f"Saved to {apk_path}")
        # Step 1: ingest (already saved). Copy to working dir
        local_apk = self.workdir / Path(apk_path).name
        shutil.copy(apk_path, local_apk)

        # Step 2: quick prescan rule/signature
        self.update("Pre-scan quick rules", "running")
        rules_result = quick_rules_prescan(str(local_apk))
        if rules_result.get("reject"):
            self.update("Pre-scan result", "reject/quarantine")
            verdict = {
                "label": "malicious",
                "score": 1.0,
                "explanation": "matched static blacklist/rule"
            }
            save_metadata(self.workdir, "verdict.json", verdict)
            return verdict
        self.update("Pre-scan result", "passed")

        # Step 3: Unpack & resource extractors
        self.update("Unpack & extract resources", "running")
        unpack_dir = self.workdir / "unpacked"
        unpack_dir.mkdir(exist_ok=True)
        unpack_apk(str(local_apk), str(unpack_dir))
        resources = extract_resources(unpack_dir)  # returns list of extracted images/audio paths
        static_feats = extract_static_features(unpack_dir)
        save_metadata(self.workdir, "static_features.json", static_feats)

        # Step 4: Feature precompute (cheap features)
        self.update("Feature precompute", "running")
        precomp = compute_precomputed_features(unpack_dir, resources, static_feats)
        save_metadata(self.workdir, "precomputed.json", precomp)

        # Step 5: XGBoost inference on feature fusion
        self.update("XGBoost inference", "running")
        xvec = self.xgb.prepare_vector(precomp)  # vector fusion
        x_score = self.xgb.predict_proba(xvec)
        self.update("XGBoost score", f"{x_score:.4f}")

        # Step 6 Decision routing
        self.update("Decision routing", "running")
        if x_score >= self.high_th:
            label = "malicious"
            reason = "xgboost >= high_th"
            final_score = x_score
            explanation = shap_explain(self.xgb.model, xvec)
        elif x_score <= self.low_th:
            label = "benign"
            reason = "xgboost <= low_th"
            final_score = x_score
            explanation = shap_explain(self.xgb.model, xvec)
        else:
            # uncertain -> run CNN +/- Autoencoder
            self.update("Uncertain: running CNN/Autoencoder", "running")
            # prepare image/spectrogram inputs
            cnn_score = self.cnn.score_resources(resources)
            ae_score = self.ae.score_resources(resources)
            self.update("CNN score", f"{cnn_score:.4f}")
            self.update("Autoencoder score", f"{ae_score:.4f}")
            # meta-fusion (simple stacking: weighted average)
            w_x = 0.5
            w_c = 0.35
            w_a = 0.15
            final_score = x_score * w_x + cnn_score * w_c + ae_score * w_a
            explanation = {
                "x_score": x_score,
                "cnn_score": cnn_score,
                "ae_score": ae_score,
                "weights": {"xgb": w_x, "cnn": w_c, "ae": w_a}
            }
            if final_score >= 0.5:
                label = "malicious"
                reason = "meta-fusion >= 0.5"
            else:
                label = "benign"
                reason = "meta-fusion < 0.5"

        # Step 7 meta-fusion already handled above if needed
        self.update("Meta-fusion / stacking", reason)

        # Step 8 runtime sandbox if still suspicious or runtime triggers
        if label == "malicious" or final_score > 0.6:
            if self.sandbox_enabled and self.sandbox_api:
                self.update("Pushing to sandbox", "submitting")
                try:
                    files = {'file': open(local_apk, 'rb')}
                    r = requests.post(self.sandbox_api, files=files, timeout=30)
                    self.update("Sandbox response", r.text[:200])
                except Exception as e:
                    self.update("Sandbox error", str(e))
            else:
                self.update("Sandbox", "not enabled - skipped")

        # Step 9: Final verdict and report (include SHAP if available)
        verdict = {
            "label": label,
            "score": float(final_score),
            "explanation": explanation,
            "xgboost_score": float(x_score)
        }
        save_metadata(self.workdir, "verdict.json", verdict)
        t1 = time.time()
        self.update("Final verdict", f"{label} (score={final_score:.4f}) - elapsed {t1-t0:.2f}s")
        return verdict
