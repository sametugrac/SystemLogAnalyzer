# Sistem Log Analizi ve Tahmin Programı

## 📋 Açıklama

Bu program Windows sistem loglarını analiz eder ve gelecekteki potansiyel problemleri tahmin eder. Makine öğrenimi benzeri kalıp tanıma ve istatistiksel analiz yöntemleri kullanarak sistem sağlığını değerlendirir.

## 🎯 Özellikler

### 1. **Log Toplama**
- System, Application ve Security loglarını okur
- Son 1000 kaydı (değiştirilebilir) analiz eder
- Event ID, kaynak, zaman ve mesajları toplar

### 2. **Kalıp Tanıma**
Program aşağıdaki problem türlerini tespit eder:
- 💾 **Disk Sorunları**: Bad sector, volume hataları
- 🧠 **Bellek Problemleri**: RAM hataları, page fault
- 🌐 **Ağ Sorunları**: Bağlantı kesintileri, TCP/IP hataları
- 🔥 **CPU Sorunları**: Aşırı ısınma, yüksek kullanım
- ⚙️ **Servis Hataları**: Başlatma sorunları, timeout
- 🔌 **Sürücü Sorunları**: Driver uyumsuzlukları
- 🔒 **Güvenlik Tehditleri**: Yetkisiz erişim girişimleri
- 🔄 **Güncelleme Sorunları**: Başarısız yüklemeler

### 3. **Gelecek Tahminleri**
- **Kalıp Bazlı**: Tekrarlayan hata kalıplarından tahmin
- **Frekans Bazlı**: Sık görülen hatalardan risk analizi
- **Zaman Bazlı**: Belirli saatlerdeki yoğunluk analizi
- **Kritik Analiz**: Sistem kritik seviye değerlendirmesi

### 4. **Raporlama**
- Konsol çıktısı ile özet rapor
- JSON formatında detaylı rapor
- Öncelikli öneriler listesi
- Güven skoru ve öneri sistemi

## 🚀 Kurulum

### Gereksinimler
- Windows işletim sistemi
- Python 3.7 veya üzeri
- Yönetici yetkileri (log okuma için gerekli)

### Adımlar

1. **Gerekli kütüphaneyi yükleyin:**
```bash
pip install -r requirements.txt
```

veya doğrudan:
```bash
pip install pywin32
```

2. **Programı çalıştırın (YÖNETİCİ OLARAK):**
```bash
python system_log_analyzer.py
```

## 📊 Kullanım

### Temel Kullanım

Program çalıştırıldığında otomatik olarak:
1. System, Application ve Security loglarını okur
2. Hataları, uyarıları ve kritik olayları analiz eder
3. Problem kalıplarını tespit eder
4. Gelecek tahminleri üretir
5. Konsol ve JSON raporu oluşturur

### Çıktı Örnekleri

**Konsol Çıktısı:**
```
================================================================================
SİSTEM LOG ANALİZİ VE TAHMİN PROGRAMI
================================================================================

📊 System logları okunuyor...
   ✓ 1000 kayıt okundu
📊 Application logları okunuyor...
   ✓ 1000 kayıt okundu
📊 Security logları okunuyor...
   ✓ 1000 kayıt okundu

✓ Toplam 3000 log kaydı toplandı

🔍 Analiz yapılıyor...

🔮 Gelecek tahminleri oluşturuluyor...

================================================================================
ANALİZ SONUÇLARI
================================================================================

📈 İSTATİSTİKLER:
   • Toplam Hata: 45
   • Toplam Uyarı: 123
   • Kritik Olay: 2
   • Tespit Edilen Kalıp: 3

🔍 TESPİT EDİLEN SORUN KALIPLARI:
   • DISK: 15 adet
   • NETWORK: 8 adet
   • SERVICE: 5 adet

⚠️  GELECEK TAHMİNLERİ (4 adet):

   1. 🔴 [CRITICAL] (Güven: %100)
      Tahmin: Disk arızası riski - Veri kaybı olabilir
      Öneri: CHKDSK çalıştırın, disk alanını temizleyin ve yedekleme yapın

   2. 🟡 [MEDIUM] (Güven: %80)
      Tahmin: Ağ bağlantı sorunları - İnternet kesintileri olabilir
      Öneri: Ağ sürücülerini güncelleyin, router/modem yeniden başlatın
```

**JSON Raporu (log_analysis_report.json):**
```json
{
  "analysis_date": "2026-01-01T13:34:00.000000",
  "summary": {
    "total_errors": 45,
    "total_warnings": 123,
    "total_critical": 2,
    "patterns_detected": 3
  },
  "detected_patterns": {
    "disk": 15,
    "network": 8,
    "service": 5
  },
  "predictions": [
    {
      "category": "disk",
      "severity": "critical",
      "prediction": "Disk arızası riski - Veri kaybı olabilir",
      "occurrence_count": 15,
      "confidence": 100,
      "recommendation": "CHKDSK çalıştırın, disk alanını temizleyin ve yedekleme yapın"
    }
  ]
}
```

## 🎛️ Özelleştirme

### Analiz Edilen Log Sayısını Değiştirme

`system_log_analyzer.py` dosyasında `main()` fonksiyonundaki parametreyi değiştirin:

```python
# Varsayılan: 1000 kayıt
report = analyzer.run_analysis(max_records_per_log=1000)

# Daha fazla kayıt için:
report = analyzer.run_analysis(max_records_per_log=5000)
```

### Yeni Kalıp Ekleme

`_load_error_patterns()` metoduna yeni kalıplar ekleyebilirsiniz:

```python
'yeni_kalip': {
    'keywords': ['keyword1', 'keyword2'],
    'severity': 'high',  # critical, high, medium, low
    'prediction': 'Tahmin açıklaması'
}
```

## 📈 Tahmin Güvenilirliği

Program şu faktörlere göre güven skoru hesaplar:
- **Tekrar sayısı**: Daha fazla tekrar = daha yüksek güven
- **Kalıp eşleşmesi**: Bilinen kalıplar daha güvenilir
- **Zaman yoğunluğu**: Yoğun aktivite = daha yüksek risk

**Güven Skorları:**
- 90-100%: Çok yüksek olasılık, acil önlem alın
- 70-89%: Yüksek olasılık, yakında önlem alın
- 50-69%: Orta olasılık, izlemeye devam edin
- <50%: Düşük olasılık, dikkat edin

## ⚠️ Önemli Notlar

1. **Yönetici Yetkisi**: Program mutlaka yönetici olarak çalıştırılmalıdır
2. **Performans**: Çok fazla log kaydı analizi zaman alabilir
3. **Yedekleme**: Kritik tahminler alırsanız mutlaka yedekleme yapın
4. **Düzenli Çalıştırma**: Haftada bir çalıştırmanız önerilir

## 🔧 Sorun Giderme

### "PermissionError" Hatası
- Programı yönetici olarak çalıştırın
- Sağ tık → "Yönetici olarak çalıştır"

### "Module not found" Hatası
```bash
pip install pywin32
```

### Loglar Okunamıyor
- Windows Event Log servisinin çalıştığından emin olun
- Güvenlik yazılımı izinleri kontrol edin

## 📞 Destek

Sorularınız veya önerileriniz için GitHub issues kullanabilirsiniz.

## 📝 Lisans

Bu proje MIT lisansı altında lisanslanmıştır.

---

**Uyarı**: Bu program tahmin aracıdır ve %100 doğruluk garantisi vermez. Sistem bakımı ve profesyonel IT desteğinin yerini almaz.
