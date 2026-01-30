# PowerShell script to run Flask web server
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "🛡️  Hệ thống đa phương thức phát hiện mã độc" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Try to find Python
$pythonPaths = @(
    "python",
    "python3",
    "py",
    "C:\Users\$env:USERNAME\AppData\Local\Programs\Python\Python*\python.exe",
    "C:\Python*\python.exe"
)

$pythonExe = $null
foreach ($path in $pythonPaths) {
    try {
        if (Test-Path $path) {
            $pythonExe = $path
            break
        }
        # Try to execute
        $result = & $path --version 2>&1
        if ($LASTEXITCODE -eq 0 -or $result -match "Python") {
            $pythonExe = $path
            break
        }
    } catch {
        continue
    }
}

if (-not $pythonExe) {
    Write-Host "❌ Không tìm thấy Python!" -ForegroundColor Red
    Write-Host "Vui lòng cài đặt Python hoặc thêm Python vào PATH" -ForegroundColor Yellow
    pause
    exit 1
}

Write-Host "✅ Tìm thấy Python: $pythonExe" -ForegroundColor Green
Write-Host ""

# Check if Flask is installed
Write-Host "Đang kiểm tra Flask..." -ForegroundColor Yellow
$flaskCheck = & $pythonExe -c "import flask; print('OK')" 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Flask chưa được cài đặt!" -ForegroundColor Red
    Write-Host "Đang cài đặt Flask..." -ForegroundColor Yellow
    & $pythonExe -m pip install Flask Werkzeug Pillow
    if ($LASTEXITCODE -ne 0) {
        Write-Host "❌ Lỗi khi cài đặt Flask!" -ForegroundColor Red
        pause
        exit 1
    }
}

Write-Host "✅ Flask đã sẵn sàng" -ForegroundColor Green
Write-Host ""
Write-Host "📡 Đang khởi động web server..." -ForegroundColor Cyan
Write-Host "Mở trình duyệt tại: http://localhost:5000" -ForegroundColor Yellow
Write-Host "Nhấn Ctrl+C để dừng server" -ForegroundColor Gray
Write-Host ""

# Run Flask app
try {
    & $pythonExe app.py
} catch {
    Write-Host "❌ Lỗi khi chạy server: $_" -ForegroundColor Red
    pause
    exit 1
}



