# Kế hoạch triển khai hệ thống đa phương thức phát hiện mã độc

## Phase 1: Feature Extraction Enhancement

### 1.1 Image Features
```python
def extract_image_features(apk_path):
    """
    Trích xuất features từ images trong APK:
    - Entropy (Shannon)
    - LSB uniformity score
    - File size và resolution
    - Trailing data signatures (PK, dex, ELF)
    - EXIF metadata flags
    - Color histogram stats (mean, std)
    - Magic header vs extension mismatch
    """
    features = {
        'img_count': 0,
        'img_total_size': 0,
        'img_avg_entropy': 0.0,
        'img_max_entropy': 0.0,
        'img_avg_lsb_score': 0.0,
        'img_polyglot_count': 0,
        'img_oversized_count': 0,
        'img_exif_suspicious': 0,
        'img_magic_mismatch': 0
    }
    return features
```

### 1.2 Audio Features
```python
def extract_audio_features(apk_path):
    """
    Trích xuất features từ audio files:
    - MFCC summary (mean, std của 13 coefficients)
    - Spectral centroid, rolloff stats
    - Entropy
    - LSB score
    - Duration và bitrate
    - Trailing data flags
    - Metadata abuse flags (ID3 URLs)
    """
    features = {
        'audio_count': 0,
        'audio_total_duration': 0.0,
        'audio_avg_entropy': 0.0,
        'audio_avg_lsb_score': 0.0,
        'audio_polyglot_count': 0,
        'audio_oversized_count': 0,
        'audio_metadata_suspicious': 0
    }
    return features
```

### 1.3 Static Features
```python
def extract_static_features(apk_path):
    """
    Trích xuất features từ static analysis:
    - Permission one-hot vector (top 50 dangerous permissions)
    - Exported components count (Activity, Service, etc.)
    - Reflection/API call counts
    - String entropy (avg, max)
    - Hardcoded URLs/keys count
    - Native libraries count
    - Certificate debug flag
    - Dynamic loading indicators
    """
    features = {
        'perm_count': 0,
        'perm_dangerous_count': 0,
        'exported_components': 0,
        'reflection_count': 0,
        'native_libs_count': 0,
        'hardcoded_urls': 0,
        'hardcoded_keys': 0,
        'string_avg_entropy': 0.0,
        'cert_debug': 0,
        'dynamic_loading': 0
    }
    return features
```

## Phase 2: XGBoost Classifier

### 2.1 Feature Fusion
```python
def fuse_features(img_features, audio_features, static_features):
    """
    Hợp nhất features từ 3 kênh thành 1 vector cho XGBoost
    """
    fused = {}
    # Image features
    for k, v in img_features.items():
        fused[f'img_{k}'] = v
    # Audio features
    for k, v in audio_features.items():
        fused[f'audio_{k}'] = v
    # Static features
    for k, v in static_features.items():
        fused[f'static_{k}'] = v
    return fused
```

### 2.2 Model Training Structure
```python
import xgboost as xgb
import numpy as np
from sklearn.model_selection import train_test_split

# Load training data
X = np.array([fuse_features(...) for apk in training_apks])
y = np.array([1 if malicious else 0 for apk in training_apks])

# Train XGBoost
model = xgb.XGBClassifier(
    n_estimators=200,
    max_depth=6,
    learning_rate=0.1,
    subsample=0.8,
    colsample_bytree=0.8,
    objective='binary:logistic',
    eval_metric='auc'
)
model.fit(X_train, y_train)
```

## Phase 3: Decision Routing

### 3.1 Threshold-based Routing
```python
def route_decision(xgb_score, img_features, audio_features, static_features):
    """
    Quyết định routing dựa trên XGBoost score
    """
    LOW_TH = 0.15
    HIGH_TH = 0.85
    
    if xgb_score >= HIGH_TH:
        return 'MALICIOUS', xgb_score, 'XGBoost high confidence'
    elif xgb_score <= LOW_TH:
        return 'BENIGN', xgb_score, 'XGBoost low confidence'
    else:
        # UNCERTAIN - trigger deep analysis
        return 'UNCERTAIN', xgb_score, 'Requires deep analysis'
```

### 3.2 Deep Analysis Trigger
```python
def deep_analysis(apk_path, img_features, audio_features, static_features):
    """
    Chạy CNN models khi uncertain
    """
    results = {}
    
    # Image CNN (nếu có images suspicious)
    if img_features['img_max_entropy'] > 7.0:
        results['img_cnn_score'] = run_image_cnn(apk_path)
    
    # Audio Spectrogram CNN (nếu có audio suspicious)
    if audio_features['audio_avg_entropy'] > 7.0:
        results['audio_cnn_score'] = run_spectrogram_cnn(apk_path)
    
    # Autoencoder anomaly (optional)
    results['anomaly_score'] = run_autoencoder(apk_path)
    
    return results
```

## Phase 4: Meta-Fusion

### 4.1 Stacking Classifier
```python
from sklearn.linear_model import LogisticRegression

def meta_fusion(xgb_score, cnn_scores, rule_scores):
    """
    Kết hợp scores từ nhiều nguồn
    """
    # Feature vector cho meta-classifier
    meta_features = np.array([
        xgb_score,
        cnn_scores.get('img_cnn_score', 0.5),
        cnn_scores.get('audio_cnn_score', 0.5),
        cnn_scores.get('anomaly_score', 0.5),
        rule_scores.get('rule_score', 0.5)
    ]).reshape(1, -1)
    
    # Meta-classifier (trained separately)
    meta_model = LogisticRegression()
    final_score = meta_model.predict_proba(meta_features)[0][1]
    
    return final_score
```

## Phase 5: SHAP Explainability

### 5.1 Feature Importance
```python
import shap

def explain_prediction(model, features):
    """
    Giải thích prediction bằng SHAP
    """
    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(features)
    
    # Top contributing features
    feature_names = list(features.keys())
    contributions = list(zip(feature_names, shap_values[0]))
    contributions.sort(key=lambda x: abs(x[1]), reverse=True)
    
    return contributions[:10]  # Top 10 features
```

## Phase 6: Performance Optimization

### 6.1 Caching Strategy
```python
import pickle
import hashlib

def cache_key(apk_path):
    """Generate cache key from APK hash"""
    with open(apk_path, 'rb') as f:
        return hashlib.md5(f.read()).hexdigest()

def get_cached_features(apk_path):
    """Retrieve cached features"""
    key = cache_key(apk_path)
    cache_file = f'cache/{key}.pkl'
    if os.path.exists(cache_file):
        return pickle.load(open(cache_file, 'rb'))
    return None

def cache_features(apk_path, features):
    """Cache extracted features"""
    key = cache_key(apk_path)
    os.makedirs('cache', exist_ok=True)
    pickle.dump(features, open(f'cache/{key}.pkl', 'wb'))
```

### 6.2 Batch Processing
```python
def batch_inference(model, feature_batch):
    """
    Xử lý nhiều APK cùng lúc
    """
    X = np.array([fuse_features(*f) for f in feature_batch])
    scores = model.predict_proba(X)[:, 1]
    return scores
```

## Dependencies cần cài đặt

```bash
pip install xgboost scikit-learn shap
pip install pillow opencv-python
pip install librosa soundfile  # cho audio analysis
pip install androguard  # cho static analysis
pip install tensorflow  # cho CNN models (optional)
```

## Cấu trúc thư mục đề xuất

```
malware_checker/
├── malware_checker.py          # Main GUI application
├── feature_extractors/
│   ├── image_extractor.py      # Image feature extraction
│   ├── audio_extractor.py      # Audio feature extraction
│   └── static_extractor.py     # Static feature extraction
├── models/
│   ├── xgboost_model.pkl       # Trained XGBoost model
│   ├── meta_classifier.pkl     # Meta-fusion model
│   └── cnn_models/             # CNN models (optional)
├── fusion/
│   ├── feature_fusion.py       # Feature fusion logic
│   ├── decision_routing.py     # Decision routing
│   └── meta_fusion.py          # Meta-classifier
├── explainability/
│   └── shap_explainer.py       # SHAP integration
├── cache/                       # Feature cache
└── utils/
    ├── entropy.py               # Entropy calculations
    ├── lsb_analysis.py          # LSB analysis
    └── polyglot_detector.py     # Polyglot detection
```

