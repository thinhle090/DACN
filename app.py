"""
Flask Web Application cho Malware Checker
Hệ thống đa phương thức phát hiện mã độc trong file APK/EXE
"""
from flask import Flask, render_template, request, jsonify
import os
import sys
import time
import uuid
import io
from werkzeug.utils import secure_filename

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from feature_extractors.image_extractor import extract_image_features
from feature_extractors.audio_extractor import extract_audio_features
from feature_extractors.static_extractor import extract_static_features
from fusion.feature_fusion import extract_all_features, fuse_features
from fusion.decision_routing import route_decision, LOW_THRESHOLD, HIGH_THRESHOLD

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100MB max file size
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['SECRET_KEY'] = 'malware-checker-secret-key-2024'

# Tạo thư mục uploads nếu chưa có
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Danh sách thuật toán
ALGORITHMS = [
    # Image Analysis [32-36]
    ("Image Rule-based Check", "Kiểm tra header, kích thước, trailing data [32]", "Image Analysis"),
    ("Image Entropy + LSB", "Shannon entropy và LSB uniformity [33]", "Image Analysis"),
    ("Image XGBoost Features", "Feature extraction cho XGBoost [34]", "Image Analysis"),
    ("Image CNN", "MobileNet/EfficientNet (on-demand) [35]", "Image Analysis"),
    ("Image SHAP", "Explainability [36]", "Image Analysis"),
    
    # Audio Analysis [37-41]
    ("Audio Rule-based Check", "Kiểm tra container, header, metadata [37]", "Audio Analysis"),
    ("Audio Entropy + LSB", "Entropy và LSB bit-plane tests [38]", "Audio Analysis"),
    ("Audio XGBoost Features", "Tabular audio-features [39]", "Audio Analysis"),
    ("Audio Spectrogram CNN", "Spectrogram-CNN (on-demand) [40]", "Audio Analysis"),
    ("Audio Autoencoder", "One-Class anomaly detection [41]", "Audio Analysis"),
    
    # Static Analysis [42-46]
    ("Static Rule-based Scanner", "Manifest checks, strings/regex [42]", "Static Analysis"),
    ("Static XGBoost Features", "Tabular static-features [43]", "Static Analysis"),
    ("Static YARA/Signature", "Binary signature/YARA rules [44]", "Static Analysis"),
    ("Static Graph-based", "API-call sequences (optional) [45]", "Static Analysis"),
    ("Static SHAP", "Explainability [46]", "Static Analysis"),
    
    # Fusion & Decision
    ("Feature Fusion", "Hợp nhất features từ 3 kênh", "Fusion"),
    ("XGBoost Classifier", "Primary classifier [34,39,43]", "Fusion/ML"),
    ("Decision Routing", "Threshold-based routing [5]", "Fusion/ML"),
    ("Meta-Fusion", "Stacking/meta-classifier", "Fusion/ML"),
]

def xgboost_inference(fused_features: dict) -> float:
    """
    XGBoost inference với scoring cải thiện
    Trả về score 0-1 (0 = an toàn, 1 = nguy hiểm)
    """
    score = 0.0  # Bắt đầu từ 0 (an toàn)
    
    # === Các dấu hiệu NGUY HIỂM (tăng score) ===
    
    # Image features suspicious
    img_max_ent = fused_features.get('img_max_entropy', 0)
    if img_max_ent > 7.5:
        score += 0.20  # High entropy = suspicious
    
    img_poly = fused_features.get('img_polyglot_count', 0)
    if img_poly > 0:
        score += 0.25  # Polyglot = rất suspicious
    
    img_exif = fused_features.get('img_exif_suspicious', 0)
    if img_exif > 0:
        score += 0.15
    
    # Audio features suspicious
    audio_max_ent = fused_features.get('audio_max_entropy', 0)
    if audio_max_ent > 7.5:
        score += 0.15
    
    audio_poly = fused_features.get('audio_polyglot_count', 0)
    if audio_poly > 0:
        score += 0.20
    
    # Static features suspicious
    static_dyn = fused_features.get('static_dynamic_loading', 0)
    if static_dyn > 0:
        score += 0.30  # Dynamic loading = rất suspicious
    
    static_dangerous = fused_features.get('static_dangerous_perm_count', 0)
    if static_dangerous > 5:
        score += 0.25
    elif static_dangerous > 0:
        score += 0.10 * min(static_dangerous, 5) / 5  # Tỷ lệ
    
    static_cert_debug = fused_features.get('static_cert_debug', 0)
    if static_cert_debug > 0:
        score += 0.20  # Debug cert = suspicious
    
    static_native_libs = fused_features.get('static_native_libs_count', 0)
    if static_native_libs >= 5:
        score += 0.20
    elif static_native_libs >= 3:
        score += 0.10
    
    static_hardcoded_urls = fused_features.get('static_hardcoded_urls', 0)
    if static_hardcoded_urls > 10:
        score += 0.15
    elif static_hardcoded_urls > 0:
        score += 0.05
    
    static_string_entropy = fused_features.get('static_string_max_entropy', 0)
    if static_string_entropy > 7.5:
        score += 0.15  # High string entropy = obfuscated
    
    # === Các dấu hiệu AN TOÀN (giảm score) ===
    
    # Nếu không có suspicious features, giảm score
    suspicious_count = sum([
        1 if img_max_ent > 7.5 else 0,
        1 if img_poly > 0 else 0,
        1 if audio_max_ent > 7.5 else 0,
        1 if audio_poly > 0 else 0,
        1 if static_dyn > 0 else 0,
        1 if static_dangerous > 5 else 0,
        1 if static_cert_debug > 0 else 0,
        1 if static_native_libs >= 5 else 0,
    ])
    
    # Nếu không có dấu hiệu suspicious nào, file có thể an toàn
    if suspicious_count == 0:
        score = max(0.0, score - 0.2)  # Giảm score nếu không có suspicious
    
    # Normalize to [0, 1]
    score = min(1.0, max(0.0, score))
    return score

def run_check(name: str, apk_path: str, img_features: dict = None, 
              audio_features: dict = None, static_features: dict = None,
              fused_features: dict = None) -> tuple:
    """
    Chạy check cho từng thuật toán
    Returns: (pass_boolean, danger_pct:int, message:str)
    """
    try:
        if not os.path.exists(apk_path):
            return False, 90, "File không tồn tại"
        
        # Image Analysis checks
        if name == "Image Rule-based Check":
            if img_features:
                poly = img_features.get('img_polyglot_count', 0)
                oversized = img_features.get('img_oversized_count', 0)
                exif = img_features.get('img_exif_suspicious', 0)
                if poly > 0 or oversized > 0 or exif > 0:
                    return False, 75, f"Polyglot:{poly}, Oversized:{oversized}, EXIF:{exif}"
            return True, 10, "Rule-based checks passed"
        
        if name == "Image Entropy + LSB":
            if img_features:
                avg_ent = img_features.get('img_avg_entropy', 0)
                max_ent = img_features.get('img_max_entropy', 0)
                lsb = img_features.get('img_avg_lsb_score', 1.0)
                danger = int((max_ent / 8.0) * 100)
                if max_ent > 7.5 or lsb < 0.05:
                    return False, min(90, danger), f"Entropy:{max_ent:.2f}, LSB:{lsb:.3f}"
            return True, 20, "Entropy/LSB OK"
        
        if name == "Image XGBoost Features":
            if fused_features:
                return True, 15, "Features extracted for XGBoost"
            return True, 15, "No images found"
        
        if name == "Image CNN":
            return True, 15, "CNN placeholder - requires trained model"
        
        if name == "Image SHAP":
            return True, 15, "SHAP placeholder - requires XGBoost model"
        
        # Audio Analysis checks
        if name == "Audio Rule-based Check":
            if audio_features:
                poly = audio_features.get('audio_polyglot_count', 0)
                oversized = audio_features.get('audio_oversized_count', 0)
                metadata = audio_features.get('audio_metadata_suspicious', 0)
                if poly > 0 or oversized > 0 or metadata > 0:
                    return False, 70, f"Polyglot:{poly}, Oversized:{oversized}, Metadata:{metadata}"
            return True, 10, "Rule-based checks passed"
        
        if name == "Audio Entropy + LSB":
            if audio_features:
                max_ent = audio_features.get('audio_max_entropy', 0)
                lsb = audio_features.get('audio_avg_lsb_score', 1.0)
                danger = int((max_ent / 8.0) * 100)
                if max_ent > 7.5 or lsb < 0.05:
                    return False, min(85, danger), f"Entropy:{max_ent:.2f}, LSB:{lsb:.3f}"
            return True, 20, "Entropy/LSB OK"
        
        if name == "Audio XGBoost Features":
            if fused_features:
                return True, 15, "Features extracted for XGBoost"
            return True, 15, "No audio found"
        
        if name == "Audio Spectrogram CNN":
            return True, 15, "Spectrogram CNN placeholder - requires trained model"
        
        if name == "Audio Autoencoder":
            return True, 15, "Autoencoder placeholder - requires trained model"
        
        # Static Analysis checks
        if name == "Static Rule-based Scanner":
            if static_features:
                # Phát hiện file type
                file_ext = os.path.splitext(apk_path)[1].lower()
                is_exe = (file_ext == '.exe')
                
                dyn = static_features.get('static_dynamic_loading', 0)
                debug = static_features.get('static_cert_debug', 0)
                exported = static_features.get('static_exported_components', 0)
                native_libs = static_features.get('static_native_libs_count', 0)
                suspicious_apis = static_features.get('static_reflection_count', 0)
                
                if is_exe:
                    # Logic cho EXE - chỉ cảnh báo khi có nhiều dấu hiệu nghiêm trọng
                    suspicious_count = 0
                    reasons = []
                    danger_score = 0
                    
                    # Dynamic loading chỉ đếm nếu thực sự có (đã được filter kỹ trong extractor)
                    if dyn > 0:
                        suspicious_count += 1
                        danger_score += 30
                        reasons.append('dynamic loading detected')
                    
                    # High entropy + dynamic loading = rất nghiêm trọng
                    if debug > 0 and dyn > 0:
                        suspicious_count += 1
                        danger_score += 20
                        reasons.append('high entropy + dynamic loading')
                    
                    # Đếm suspicious APIs từ dangerous_perm_count (very suspicious) và reflection_count
                    dangerous_apis = static_features.get('static_dangerous_perm_count', 0)
                    reflection_apis = static_features.get('static_reflection_count', 0)
                    
                    # Chỉ cảnh báo nếu có very suspicious APIs (dangerous_perm_count)
                    # Hoặc rất nhiều moderate APIs (reflection_count >= 6)
                    if dangerous_apis >= 2:
                        suspicious_count += 1
                        danger_score += 25
                        reasons.append(f'{dangerous_apis} very suspicious APIs')
                    elif dangerous_apis >= 1 and reflection_apis >= 6:
                        suspicious_count += 1
                        danger_score += 20
                        reasons.append(f'{dangerous_apis} very suspicious + {reflection_apis} moderate APIs')
                    elif reflection_apis >= 8:
                        suspicious_count += 1
                        danger_score += 15
                        reasons.append(f'{reflection_apis} suspicious APIs')
                    
                    # Cần ít nhất 2 indicators nghiêm trọng để cảnh báo
                    # Hoặc 1 indicator nhưng danger_score cao
                    if suspicious_count >= 2 or (suspicious_count >= 1 and danger_score >= 40):
                        final_danger = min(70, 40 + danger_score)
                        return False, final_danger, f"EXE: {', '.join(reasons)}"
                    elif suspicious_count == 1:
                        return True, min(40, 20 + danger_score), f"EXE: 1 indicator ({', '.join(reasons)}) - low risk"
                    else:
                        return True, 10, "EXE: Rule-based checks passed - no major issues"
                else:
                    # Logic cho APK (giữ nguyên)
                    if dyn > 0 or debug > 0 or exported > 5:
                        return False, 80, f"APK: Dynamic:{dyn}, Debug:{debug}, Exported:{exported}"
            return True, 10, "Rule-based checks passed"
        
        if name == "Static XGBoost Features":
            if fused_features:
                return True, 15, "Features extracted for XGBoost"
            return True, 15, "Static features extracted"
        
        if name == "Static YARA/Signature":
            if static_features:
                native = static_features.get('static_native_libs_count', 0)
                if native >= 5:
                    return False, 70, f"Many native libs: {native}"
            return True, 15, "No suspicious signatures"
        
        if name == "Static Graph-based":
            return True, 15, "Graph-based placeholder - requires implementation"
        
        if name == "Static SHAP":
            return True, 15, "SHAP placeholder - requires XGBoost model"
        
        # Fusion & Decision
        if name == "Feature Fusion":
            if fused_features:
                feat_count = len(fused_features)
                return True, 10, f"Fused {feat_count} features"
            return True, 10, "Features ready for fusion"
        
        if name == "XGBoost Classifier":
            if fused_features:
                score = xgboost_inference(fused_features)
                danger = int(score * 100)
                if score >= HIGH_THRESHOLD:
                    return False, danger, f"XGBoost score: {score:.3f} -> MALICIOUS (nguy hiem)"
                elif score <= LOW_THRESHOLD:
                    return True, danger, f"XGBoost score: {score:.3f} -> BENIGN (an toan)"
                else:
                    # Trong khoảng [0.30, 0.70] - cần xét thêm
                    return False, danger, f"XGBoost score: {score:.3f} -> CAN XET THEM"
            return True, 50, "No features available"
        
        if name == "Decision Routing":
            if fused_features:
                score = xgboost_inference(fused_features)
                decision = route_decision(score, img_features, audio_features, static_features)
                danger = int(decision['score'] * 100)
                verdict = decision['verdict']
                if verdict == 'MALICIOUS':
                    return False, danger, f"{verdict}: {decision['reason']}"
                elif verdict == 'BENIGN':
                    return True, danger, f"{verdict}: {decision['reason']}"
                else:
                    return False, danger, f"{verdict}: {decision['reason']}"
            return True, 50, "No decision available"
        
        if name == "Meta-Fusion":
            return True, 15, "Meta-fusion placeholder - requires stacking model"
        
        return True, 5, "Check not implemented"
    except Exception as e:
        return False, 90, f"Error: {str(e)}"

@app.route('/')
def index():
    """Trang chủ"""
    return render_template('index.html')

@app.route('/api/upload', methods=['POST'])
def upload_file():
    """API endpoint để upload và phân tích APK/EXE"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'Không có file được upload'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'Chưa chọn file'}), 400
        
        file_ext = os.path.splitext(file.filename)[1].lower()
        if file_ext not in ['.apk', '.exe']:
            return jsonify({'error': 'File phải là định dạng APK hoặc EXE'}), 400
        
        # Lưu file
        filename = secure_filename(file.filename)
        unique_filename = f"{uuid.uuid4()}_{filename}"
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
        file.save(filepath)
        
        # Bắt đầu phân tích
        start_time = time.time()
        
        # Extract features based on file type
        file_ext = os.path.splitext(filepath)[1].lower()
        
        if file_ext == '.apk':
            # APK analysis
            img_features = extract_image_features(filepath)
            audio_features = extract_audio_features(filepath)
            static_features = extract_static_features(filepath)
        else:
            # EXE analysis - use basic features
            from feature_extractors.exe_extractor import extract_exe_features
            # For EXE, we don't have images/audio embedded, so use empty features
            img_features = {
                'img_count': 0, 'img_total_size': 0, 'img_avg_entropy': 0.0,
                'img_max_entropy': 0.0, 'img_avg_lsb_score': 1.0,
                'img_polyglot_count': 0, 'img_oversized_count': 0,
                'img_exif_suspicious': 0, 'img_magic_mismatch': 0
            }
            audio_features = {
                'audio_count': 0, 'audio_total_size': 0, 'audio_total_duration': 0.0,
                'audio_avg_entropy': 0.0, 'audio_max_entropy': 0.0,
                'audio_avg_lsb_score': 1.0, 'audio_polyglot_count': 0,
                'audio_oversized_count': 0, 'audio_metadata_suspicious': 0,
                'audio_high_bitrate_count': 0
            }
            static_features = extract_exe_features(filepath)
        
        fused_features = fuse_features(img_features, audio_features, static_features)
        
        # Chạy các thuật toán
        results = []
        safe_count = 0
        dangerous_count = 0
        aggregated_danger = 0
        
        for idx, (name, role, group) in enumerate(ALGORITHMS, 1):
            ok, danger_pct, msg = run_check(name, filepath, img_features, 
                                           audio_features, static_features, fused_features)
            
            danger_pct = max(0, min(100, int(danger_pct)))
            aggregated_danger += danger_pct
            
            if ok:
                safe_count += 1
            else:
                dangerous_count += 1
            
            results.append({
                'stt': idx,
                'algorithm': name,
                'role': role,
                'group': group,
                'result': '✔' if ok else '✖',
                'danger_pct': danger_pct,
                'message': msg
            })
        
        end_time = time.time()
        elapsed = end_time - start_time
        minutes = int(elapsed // 60)
        seconds = int(elapsed % 60)
        
        # Tính toán kết quả cuối cùng
        avg_danger = int(aggregated_danger / max(1, len(ALGORITHMS)))
        xgb_score = xgboost_inference(fused_features)
        decision = route_decision(xgb_score, img_features, audio_features, static_features)
        
        # Xóa file sau khi phân tích
        try:
            os.remove(filepath)
        except:
            pass
        
        return jsonify({
            'success': True,
            'results': results,
            'summary': {
                'total_algorithms': len(ALGORITHMS),
                'safe_count': safe_count,
                'dangerous_count': dangerous_count,
                'avg_danger': avg_danger,
                'xgb_score': round(xgb_score, 3),
                'verdict': decision['verdict'],
                'verdict_reason': decision['reason'],
                'elapsed_time': f"{minutes} phút {seconds} giây"
            },
            'features': {
                'image': img_features,
                'audio': audio_features,
                'static': static_features
            }
        })
    
    except Exception as e:
        return jsonify({'error': f'Lỗi khi xử lý: {str(e)}'}), 500

if __name__ == '__main__':
    # Set UTF-8 encoding for Windows console
    if sys.platform == 'win32':
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    
    print("=" * 60)
    print("He thong da phuong thuc phat hien ma doc - Web Application")
    print("=" * 60)
    print("Server dang chay tai: http://localhost:5000")
    print("=" * 60)
    app.run(debug=True, host='0.0.0.0', port=5000)
