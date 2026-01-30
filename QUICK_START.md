# 🚀 Hướng dẫn chạy nhanh Web Application

## Cách 1: Chạy bằng file .bat (Khuyến nghị)

Double-click vào file:
```
run_server.bat
```

## Cách 2: Chạy bằng PowerShell

```powershell
C:\Users\nhath\AppData\Local\Programs\Python\Python312\python.exe app.py
```

## Cách 3: Chạy bằng Python (nếu đã thêm vào PATH)

```bash
python app.py
```

## Sau khi chạy

1. Mở trình duyệt
2. Truy cập: **http://localhost:5000**
3. Upload file APK và bắt đầu kiểm tra

## Nếu gặp lỗi "Connection refused"

1. Kiểm tra xem server có đang chạy không:
   - Xem cửa sổ terminal/command prompt
   - Tìm dòng "Server dang chay tai: http://localhost:5000"

2. Kiểm tra port 5000 có bị chiếm không:
   ```powershell
   netstat -an | findstr :5000
   ```

3. Thử đổi port trong `app.py`:
   ```python
   app.run(debug=True, host='0.0.0.0', port=5001)  # Đổi sang port 5001
   ```

4. Kiểm tra firewall có chặn port không

## Lưu ý

- Server phải chạy liên tục trong terminal
- Không đóng cửa sổ terminal khi đang sử dụng
- Nhấn Ctrl+C để dừng server



