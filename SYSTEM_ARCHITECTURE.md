# Hệ thống đa phương thức phát hiện mã độc trong file APK

## Tổng quan kiến trúc

Hệ thống sử dụng 3 kênh phân tích chính:
1. **Image Analysis** - Phát hiện mã độc nhúng trong ảnh
2. **Audio Analysis** - Phát hiện mã độc nhúng trong âm thanh  
3. **Static Analysis** - Phân tích tĩnh APK (manifest, permissions, API calls)

## Luồng xử lý (Pipeline)

```
APK Input
    ↓
[1] Pre-scan (Rule-based/Signature) → Fast reject/quarantine
    ↓
[2] Extract Resources
    ├─ Static: Manifest, DEX, Strings, Permissions
    ├─ Images: PNG, JPG, GIF, WebP
    └─ Audio: MP3, WAV, OGG
    ↓
[3] Feature Extraction (Cheap features)
    ├─ Image: Entropy, LSB, size, metadata, trailing data
    ├─ Audio: MFCC summary, entropy, LSB, duration, metadata
    └─ Static: Permission vector, API counts, entropy, native libs
    ↓
[4] XGBoost Inference (Primary Classifier)
    └─ Feature-level fusion vector → Score [0-1]
    ↓
[5] Decision Routing
    ├─ Score >= 0.85 → MALICIOUS
    ├─ Score <= 0.15 → BENIGN
    └─ 0.15 < Score < 0.85 → UNCERTAIN
    ↓
[6] Deep Analysis (On-demand)
    ├─ CNN (Image) - MobileNet/EfficientNet
    ├─ Spectrogram CNN (Audio)
    └─ Autoencoder Anomaly Detector
    ↓
[7] Meta-Fusion / Stacking
    └─ Combine XGBoost + CNN + Rules → Final verdict
    ↓
[8] Sandbox (Optional - for flagged cases)
    └─ Dynamic behavioral analysis
    ↓
[9] Final Verdict + SHAP Explanation
```

## Các module chính

### 1. Image Analysis Module

#### Lỗ hổng phát hiện:
- [1] Image-based malware embedding (steganography)
- [2] Polyglot files (ảnh + thực thi)
- [3] Integer overflow / parsing bugs
- [4] Excessive resource abuse (DoS)
- [5] Tampering / Overlay attacks
- [6] Dynamic image loading
- [7] Misconfigured permissions
- [8] Obfuscation & evasion

#### Phương pháp khắc phục (thứ tự ưu tiên):

**1. Rule-based / Signature checks [32]**
- Kiểm tra header, kích thước, trailing data (PK, dex, ELF)
- Phát hiện excessive resolution, EXIF suspicious
- Phát hiện polyglot files, oversized images

**2. Entropy + LSB statistics [33]**
- Shannon entropy
- LSB uniformity tests
- Phát hiện steganography cơ bản, encrypted content

**3. XGBoost trên feature vector [34]**
- Features: color histogram, entropy, LSB-score, file-size ratios, metadata flags
- Primary classifier - nhanh và mạnh

**4. Lightweight CNN [35]**
- MobileNet/EfficientNet-lite
- Chỉ chạy khi XGBoost uncertain

**5. SHAP explainability [36]**
- Giải thích lý do báo động

### 2. Audio Analysis Module

#### Lỗ hổng phát hiện:
- [9] Steganography trong audio
- [10] Audio as polyglot
- [11] Malformed audio files
- [12] Oversized / high-bitrate audio
- [13] Covert channel / ultrasonic commands
- [14] Metadata abuse
- [15] Remote audio loading
- [16] Native libraries / JNI
- [17] Tampering via external storage
- [18] Evasion bằng noise

#### Phương pháp khắc phục (thứ tự ưu tiên):

**1. Rule-based / Container checks [37]**
- Header, duration/size ratio, trailing signatures
- Suspicious metadata (ID3 URLs)

**2. Entropy + LSB / bit-plane tests [38]**
- LSB steganography detection
- Entropy spike detection

**3. XGBoost trên tabular audio-features [39]**
- Features: MFCC summary, spectral stats, entropy, LSB-score, metadata flags

**4. Spectrogram-CNN [40]**
- Chỉ chạy khi uncertain/flagged
- Phát hiện ultrasonic commands, echo/phase stego

**5. Autoencoder / One-Class [41]**
- Anomaly detection cho unlabeled samples

### 3. Static Analysis Module

#### Lỗ hổng phát hiện:
- [19] Permissions quá rộng
- [20] Components export lỏng lẻo
- [21] Hardcoded secrets/keys
- [22] Dynamic code loading
- [23] Native libraries vulnerabilities
- [24] Insecure WebView
- [25] Insecure file handling
- [26] Insecure crypto
- [27] Debuggable/backupEnabled flags
- [28] Third-party SDKs outdated
- [29] Obfuscation & packing
- [30] Certificate/signature issues
- [31] High-risk APIs

#### Phương pháp khắc phục (thứ tự ưu tiên):

**1. Rule-based static scanner [42]**
- Manifest checks: exported components, debuggable, allowBackup
- Strings/regex: hardcoded keys, suspicious API names

**2. XGBoost trên tabular static-features [43]**
- Features: permission one-hot, exported components count, reflection/API calls, string entropy

**3. Static binary signature/YARA rules [44]**
- Phát hiện appended dex, packing signatures

**4. Lightweight graph-based model [45]**
- API-call sequences analysis (optional)

**5. SHAP explainability [46]**
- Forensic analysis, reduce false positives

## Chiến lược Fusion

### Feature-level Fusion
- Hợp nhất features từ 3 kênh thành 1 vector
- XGBoost inference trên vector này
- Nhanh, hiệu quả trên CPU

### Threshold Triage
- `low_th = 0.15` → BENIGN
- `high_th = 0.85` → MALICIOUS
- `0.15 < score < 0.85` → UNCERTAIN → Deep analysis

### Meta-Fusion / Stacking
- Kết hợp scores từ XGBoost + CNN + Rules
- Meta-classifier (logistic / small XGBoost)
- Final decision

## Tối ưu hiệu năng

1. **Precompute & Cache**: Cache features, CNN embeddings
2. **Batch Inference**: Xử lý nhiều APK cùng lúc
3. **Lazy Deep Inference**: Chỉ chạy deep models khi cần (<20% samples)
4. **Parallel Extractors**: Extract image/audio/static song song
5. **Resource Quotas**: CPU, memory, time limits
6. **Model Quantization**: ONNX/TensorRT cho latency thấp

## Công cụ / Thư viện

- **Unpack & Static**: apktool, Androguard, jadx
- **Image**: Pillow, OpenCV, MobileNet
- **Audio**: ffprobe, librosa, scipy
- **Rules**: YARA, custom regex
- **ML**: xgboost, scikit-learn, TensorFlow/PyTorch
- **Orchestration**: Celery + Redis / Kubernetes
- **Sandbox**: Cuckoo, DroidBox
- **Explainability**: SHAP

## Mapping với mã hiện tại

File `malware_checker.py` hiện có:
- ✅ Một số rule-based checks (Polyglot, Entropy, LSB, File-Structure)
- ✅ Signature scanning cơ bản
- ✅ Permission checking heuristic
- ❌ Thiếu XGBoost model
- ❌ Thiếu CNN models
- ❌ Thiếu MFCC/spectrogram analysis
- ❌ Thiếu proper feature extraction
- ❌ Thiếu fusion logic
- ❌ Thiếu decision routing

## Kế hoạch triển khai

1. **Phase 1**: Cải thiện feature extraction cho 3 kênh
2. **Phase 2**: Implement XGBoost classifier với feature fusion
3. **Phase 3**: Implement decision routing và threshold triage
4. **Phase 4**: Thêm CNN models (on-demand)
5. **Phase 5**: Meta-fusion và SHAP explainability
6. **Phase 6**: Tối ưu hiệu năng và caching

