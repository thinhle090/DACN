# 🌐 Hướng dẫn chạy Web Application

## Cài đặt

### 1. Cài đặt dependencies

```bash
pip install -r requirements.txt
```

Hoặc cài đặt thủ công:
```bash
pip install Flask Werkzeug Pillow
```

### 2. Chạy ứng dụng

**Windows:**
```bash
run_web.bat
```

**Linux/Mac:**
```bash
python app.py
```

### 3. Truy cập web

Mở trình duyệt và truy cập:
```
http://localhost:5000
```

## Tính năng

- ✅ Upload file APK qua drag & drop hoặc click chọn
- ✅ Phân tích đa phương thức với 19 thuật toán
- ✅ Hiển thị kết quả chi tiết với bảng kết quả
- ✅ XGBoost scoring và decision routing
- ✅ Giao diện đẹp, responsive

## Cấu trúc

```
malware_checker/
├── app.py                    # Flask backend
├── templates/
│   └── index.html            # Frontend HTML
├── static/
│   ├── css/
│   │   └── style.css         # Styling
│   └── js/
│       └── main.js           # JavaScript logic
├── uploads/                  # Thư mục tạm cho file upload (tự động tạo)
└── requirements.txt          # Dependencies
```

## API Endpoints

### POST /api/upload

Upload và phân tích file APK

**Request:**
- Method: POST
- Content-Type: multipart/form-data
- Body: file (APK file)

**Response:**
```json
{
  "success": true,
  "results": [...],
  "summary": {
    "total_algorithms": 19,
    "safe_count": 10,
    "dangerous_count": 9,
    "avg_danger": 45,
    "xgb_score": 0.523,
    "verdict": "UNCERTAIN",
    "verdict_reason": "...",
    "elapsed_time": "0 phút 5 giây"
  },
  "features": {
    "image": {...},
    "audio": {...},
    "static": {...}
  }
}
```

## Lưu ý

- File upload tối đa: 100MB
- File sẽ được xóa tự động sau khi phân tích
- XGBoost model hiện tại là placeholder (heuristic scoring)
- Cần train model thực tế để có độ chính xác cao hơn

## Troubleshooting

### Lỗi "Module not found"
```bash
pip install -r requirements.txt
```

### Lỗi port đã được sử dụng
Sửa port trong `app.py`:
```python
app.run(debug=True, host='0.0.0.0', port=5001)  # Đổi port
```

### Lỗi upload file
- Kiểm tra file có phải định dạng APK không
- Kiểm tra kích thước file (< 100MB)
- Kiểm tra quyền ghi trong thư mục `uploads/`



