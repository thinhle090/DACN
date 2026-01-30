# 📋 Danh sách file cần thiết

## Khi chạy `run.bat` (Desktop GUI - malware_checker_enhanced.py)

### File chính:
- ✅ `run.bat` - Script chạy
- ✅ `malware_checker_enhanced.py` - File chính (Desktop GUI)

### Thư mục và file module:
- ✅ `feature_extractors/` - Thư mục
  - ✅ `__init__.py` - Package init
  - ✅ `image_extractor.py` - Image feature extraction
  - ✅ `audio_extractor.py` - Audio feature extraction
  - ✅ `static_extractor.py` - Static feature extraction
  - ⚠️ `exe_extractor.py` - EXE extractor (không cần cho APK, nhưng có cũng được)

- ✅ `fusion/` - Thư mục
  - ✅ `__init__.py` - Package init
  - ✅ `feature_fusion.py` - Feature fusion logic
  - ✅ `decision_routing.py` - Decision routing logic

### Dependencies (cần cài đặt):
```bash
pip install Pillow
# Optional:
# pip install librosa soundfile  # cho audio analysis nâng cao
# pip install androguard  # cho static analysis nâng cao
```

### Python built-in modules (không cần cài):
- `tkinter` - GUI framework (có sẵn với Python)
- `threading`, `time`, `os`, `sys` - Standard library

---

## Khi chạy `run_web.bat` hoặc `start_web.bat` (Web Application)

### File chính:
- ✅ `run_web.bat` hoặc `start_web.bat` - Script chạy
- ✅ `app.py` - Flask backend

### Thư mục và file module (giống như trên):
- ✅ `feature_extractors/` - Tất cả các file như trên
- ✅ `fusion/` - Tất cả các file như trên

### Frontend files:
- ✅ `templates/` - Thư mục
  - ✅ `index.html` - Frontend HTML

- ✅ `static/` - Thư mục
  - ✅ `css/style.css` - Styling
  - ✅ `js/main.js` - JavaScript logic

- ✅ `uploads/` - Thư mục (tự động tạo khi chạy)

### Dependencies (cần cài đặt):
```bash
pip install Flask Werkzeug Pillow
```

---

## Tóm tắt file cần thiết tối thiểu

### Cho Desktop GUI (`run.bat`):
```
malware_checker/
├── run.bat
├── malware_checker_enhanced.py
├── feature_extractors/
│   ├── __init__.py
│   ├── image_extractor.py
│   ├── audio_extractor.py
│   └── static_extractor.py
└── fusion/
    ├── __init__.py
    ├── feature_fusion.py
    └── decision_routing.py
```

### Cho Web Application (`run_web.bat`):
```
malware_checker/
├── run_web.bat (hoặc start_web.bat)
├── app.py
├── feature_extractors/
│   ├── __init__.py
│   ├── image_extractor.py
│   ├── audio_extractor.py
│   ├── static_extractor.py
│   └── exe_extractor.py  # Cần cho EXE support
├── fusion/
│   ├── __init__.py
│   ├── feature_fusion.py
│   └── decision_routing.py
├── templates/
│   └── index.html
└── static/
    ├── css/
    │   └── style.css
    └── js/
        └── main.js
```

---

## File không cần thiết (có thể xóa)

- ❌ `malware_checker.py` - Version cũ (không dùng nữa)
- ❌ `test_gui.py` - File test
- ❌ `test_server.py` - File test
- ❌ `run_original.bat` - Script cũ
- ❌ Các file `.md` (documentation) - Không cần để chạy, chỉ để đọc

---

## Kiểm tra file có đủ không

Chạy lệnh này để kiểm tra:
```bash
python -c "from malware_checker_enhanced import *; print('OK - All files present')"
```

Hoặc cho web:
```bash
python test_server.py
```

