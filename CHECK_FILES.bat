@echo off
echo ========================================
echo Kiem tra file can thiet cho run.bat
echo ========================================
echo.

set COUNT=0

echo [1] File chinh:
if exist "run.bat" (
    echo   [OK] run.bat
    set /a COUNT+=1
) else (
    echo   [MISSING] run.bat
)

if exist "malware_checker_enhanced.py" (
    echo   [OK] malware_checker_enhanced.py
    set /a COUNT+=1
) else (
    echo   [MISSING] malware_checker_enhanced.py
)

echo.
echo [2] feature_extractors/:
if exist "feature_extractors\__init__.py" (
    echo   [OK] feature_extractors/__init__.py
    set /a COUNT+=1
) else (
    echo   [MISSING] feature_extractors/__init__.py
)

if exist "feature_extractors\image_extractor.py" (
    echo   [OK] feature_extractors/image_extractor.py
    set /a COUNT+=1
) else (
    echo   [MISSING] feature_extractors/image_extractor.py
)

if exist "feature_extractors\audio_extractor.py" (
    echo   [OK] feature_extractors/audio_extractor.py
    set /a COUNT+=1
) else (
    echo   [MISSING] feature_extractors/audio_extractor.py
)

if exist "feature_extractors\static_extractor.py" (
    echo   [OK] feature_extractors/static_extractor.py
    set /a COUNT+=1
) else (
    echo   [MISSING] feature_extractors/static_extractor.py
)

echo.
echo [3] fusion/:
if exist "fusion\__init__.py" (
    echo   [OK] fusion/__init__.py
    set /a COUNT+=1
) else (
    echo   [MISSING] fusion/__init__.py
)

if exist "fusion\feature_fusion.py" (
    echo   [OK] fusion/feature_fusion.py
    set /a COUNT+=1
) else (
    echo   [MISSING] fusion/feature_fusion.py
)

if exist "fusion\decision_routing.py" (
    echo   [OK] fusion/decision_routing.py
    set /a COUNT+=1
) else (
    echo   [MISSING] fusion/decision_routing.py
)

echo.
echo ========================================
echo Tong so file: %COUNT%
echo ========================================
echo.
if %COUNT% GEQ 9 (
    echo [OK] Du file de chay run.bat
) else (
    echo [ERROR] Thieu file!
)
echo.
pause

