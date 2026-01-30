"""
Test script để kiem tra xem server co the chay duoc khong
"""
import sys
import os
import io

# Set UTF-8 encoding for Windows console
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

print("=" * 60)
print("Kiem tra moi truong...")
print("=" * 60)

# Check Python version
print(f"\n[OK] Python version: {sys.version}")

# Check current directory
print(f"[OK] Current directory: {os.getcwd()}")

# Check imports
print("\n[Dang kiem tra imports...]")
try:
    from flask import Flask
    print("[OK] Flask imported successfully")
except ImportError as e:
    print(f"[ERROR] Loi import Flask: {e}")
    sys.exit(1)

try:
    from feature_extractors.image_extractor import extract_image_features
    print("[OK] Image extractor imported successfully")
except ImportError as e:
    print(f"[ERROR] Loi import image_extractor: {e}")
    sys.exit(1)

try:
    from feature_extractors.audio_extractor import extract_audio_features
    print("[OK] Audio extractor imported successfully")
except ImportError as e:
    print(f"[ERROR] Loi import audio_extractor: {e}")
    sys.exit(1)

try:
    from feature_extractors.static_extractor import extract_static_features
    print("[OK] Static extractor imported successfully")
except ImportError as e:
    print(f"[ERROR] Loi import static_extractor: {e}")
    sys.exit(1)

try:
    from fusion.feature_fusion import fuse_features
    print("[OK] Feature fusion imported successfully")
except ImportError as e:
    print(f"[ERROR] Loi import feature_fusion: {e}")
    sys.exit(1)

try:
    from fusion.decision_routing import route_decision
    print("[OK] Decision routing imported successfully")
except ImportError as e:
    print(f"[ERROR] Loi import decision_routing: {e}")
    sys.exit(1)

# Try to create Flask app
print("\n[Dang tao Flask app...]")
try:
    from app import app
    print("[OK] Flask app created successfully")
    print("\n" + "=" * 60)
    print("[OK] Tat ca kiem tra deu thanh cong!")
    print("=" * 60)
    print("\nBan co the chay server bang lenh: python app.py")
except Exception as e:
    print(f"[ERROR] Loi khi tao Flask app: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

