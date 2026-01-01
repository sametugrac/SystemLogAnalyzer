@echo off
chcp 65001 >nul
echo ================================================================================
echo SİSTEM LOG ANALİZİ - KURULUM VE ÇALIŞTIRMA
echo ================================================================================
echo.

REM Yönetici kontrolü
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo ❌ HATA: Bu programı yönetici olarak çalıştırmanız gerekiyor!
    echo.
    echo Sağ tıklayıp "Yönetici olarak çalıştır" seçeneğini kullanın.
    echo.
    pause
    exit /b 1
)

echo ✓ Yönetici yetkileri kontrol edildi
echo.

REM Python kontrolü
python --version >nul 2>&1
if %errorLevel% neq 0 (
    echo ❌ HATA: Python yüklü değil!
    echo.
    echo Python 3.7 veya üzerini yükleyin: https://www.python.org/downloads/
    echo.
    pause
    exit /b 1
)

echo ✓ Python bulundu
python --version
echo.

REM Gerekli kütüphaneyi yükle
echo 📦 Gerekli kütüphaneler yükleniyor...
pip install pywin32 >nul 2>&1
if %errorLevel% equ 0 (
    echo ✓ Kütüphaneler yüklendi
) else (
    echo ⚠️  Kütüphane yükleme hatası - devam ediliyor...
)
echo.

REM Doğru dizine git
cd /d "%~dp0"
echo 📂 Çalışma dizini: %CD%
echo.

REM Programı çalıştır
echo 🚀 Program başlatılıyor...
echo.
python "%~dp0system_log_analyzer.py"

echo.
echo ================================================================================
pause
