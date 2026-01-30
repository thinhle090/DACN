# Hệ thống đa phương thức phát hiện mã độc trong file APK

## Tổng quan

Hệ thống này triển khai phương pháp đa phương thức để phát hiện mã độc trong file APK Android, sử dụng 3 kênh phân tích:
1. **Image Analysis** - Phát hiện mã độc nhúng trong ảnh
2. **Audio Analysis** - Phát hiện mã độc nhúng trong âm thanh
3. **Static Analysis** - Phân tích tĩnh APK (manifest, permissions, API calls)

## Cấu trúc dự án

```
malware_checker/
├── malware_checker.py              # Version gốc (27 algorithms)
├── malware_checker_enhanced.py     # Version enhanced với feature extractors
├── feature_extractors/
│   ├── image_extractor.py          # Image feature extraction [32-36]
│   ├── audio_extractor.py          # Audio feature extraction [37-41]
│   └── static_extractor.py         # Static feature extraction [42-46]
├── fusion/
│   ├── feature_fusion.py           # Feature fusion [34,39,43]
│   └── decision_routing.py         # Decision routing [5]
├── SYSTEM_ARCHITECTURE.md           # Tài liệu kiến trúc hệ thống
├── IMPLEMENTATION_PLAN.md          # Kế hoạch triển khai chi tiết
└── README.md                       # File này
```

## Cài đặt

### Dependencies

```bash
pip install pillow
# Optional (cho audio analysis nâng cao):
# pip install librosa soundfile
# Optional (cho static analysis nâng cao):
# pip install androguard
# Optional (cho ML models):
# pip install xgboost scikit-learn shap
# pip install tensorflow  # cho CNN models
```

### Chạy chương trình

**Version gốc:**
```bash
python malware_checker.py
```

**Version enhanced (khuyến nghị):**
```bash
python malware_checker_enhanced.py
```

## Luồng xử lý

1. **Pre-scan**: Rule-based checks nhanh (polyglot, signatures)
2. **Feature Extraction**: Trích xuất features từ 3 kênh
3. **Feature Fusion**: Hợp nhất features thành vector
4. **XGBoost Inference**: Primary classifier
5. **Decision Routing**: Threshold-based routing (0.15, 0.85)
6. **Deep Analysis** (on-demand): CNN models cho uncertain cases
7. **Meta-Fusion**: Kết hợp scores từ nhiều nguồn
8. **Final Verdict**: Kết luận + SHAP explanation

## Features được trích xuất

### Image Features
- Entropy (Shannon)
- LSB uniformity score
- Polyglot detection (trailing PK/dex/ELF)
- Oversized images
- EXIF metadata suspicious
- Magic header mismatch

### Audio Features
- Entropy
- LSB score
- Polyglot detection
- Oversized audio
- Metadata suspicious (ID3 URLs)
- High bitrate detection

### Static Features
- Permission count (dangerous permissions)
- Exported components count
- Native libraries count
- Hardcoded URLs/keys
- String entropy
- Debug certificate
- Dynamic loading indicators

## Thresholds

- **LOW_THRESHOLD = 0.15**: Dưới threshold này → BENIGN
- **HIGH_THRESHOLD = 0.85**: Trên threshold này → MALICIOUS
- **0.15 < score < 0.85**: UNCERTAIN → Trigger deep analysis

## Tài liệu tham khảo

Xem `SYSTEM_ARCHITECTURE.md` và `IMPLEMENTATION_PLAN.md` để biết chi tiết về:
- Kiến trúc hệ thống
- Các lỗ hổng bảo mật được phát hiện
- Phương pháp khắc phục
- Kế hoạch triển khai

## Lưu ý

- XGBoost model hiện tại là placeholder (heuristic scoring)
- CNN models chưa được triển khai (cần trained models)
- SHAP explainability chưa được tích hợp (cần XGBoost model trained)
- Sandbox dynamic analysis chưa được triển khai

## Phát triển tiếp theo

1. Train XGBoost model trên dataset APK
2. Train CNN models cho image/audio analysis
3. Tích hợp SHAP cho explainability
4. Triển khai sandbox dynamic analysis
5. Tối ưu hiệu năng (caching, batch processing)

## Tác giả

Hệ thống được phát triển dựa trên nghiên cứu khoa học về đa phương thức phát hiện mã độc trong file APK.

