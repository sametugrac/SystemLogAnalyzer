"""
Sistem Log Analizi ve Tahmin Programı
Windows sistem loglarını analiz eder ve gelecekteki potansiyel problemleri tahmin eder.
"""

import win32evtlog
import win32evtlogutil
import win32con
import datetime
import json
import os
from collections import defaultdict, Counter
from typing import Dict, List, Tuple
import re

class SystemLogAnalyzer:
    def __init__(self):
        self.log_types = ['System', 'Application', 'Security']
        self.analysis_results = {
            'errors': [],
            'warnings': [],
            'critical': [],
            'patterns': {},
            'predictions': []
        }
        self.error_patterns = self._load_error_patterns()
        
    def _load_error_patterns(self) -> Dict:
        """Bilinen hata kalıpları ve bunların tahminleri"""
        return {
            'disk': {
                'keywords': ['disk', 'volume', 'storage', 'ntfs', 'bad sector'],
                'severity': 'critical',
                'prediction': 'Disk arızası riski - Veri kaybı olabilir'
            },
            'memory': {
                'keywords': ['memory', 'ram', 'page fault', 'pool'],
                'severity': 'high',
                'prediction': 'Bellek problemi - Sistem yavaşlaması veya çökme riski'
            },
            'network': {
                'keywords': ['network', 'ethernet', 'wifi', 'connection', 'tcp'],
                'severity': 'medium',
                'prediction': 'Ağ bağlantı sorunları - İnternet kesintileri olabilir'
            },
            'cpu': {
                'keywords': ['processor', 'cpu', 'thermal', 'temperature'],
                'severity': 'high',
                'prediction': 'İşlemci aşırı ısınma veya yük - Performans düşüşü'
            },
            'service': {
                'keywords': ['service', 'failed to start', 'timeout'],
                'severity': 'medium',
                'prediction': 'Servis başlatma sorunları - Bazı özellikler çalışmayabilir'
            },
            'driver': {
                'keywords': ['driver', 'device', 'hardware'],
                'severity': 'medium',
                'prediction': 'Sürücü uyumluluk sorunları - Donanım çalışmayabilir'
            },
            'security': {
                'keywords': ['security', 'unauthorized', 'attack', 'breach'],
                'severity': 'critical',
                'prediction': 'Güvenlik tehdidi - Yetkisiz erişim girişimleri'
            },
            'update': {
                'keywords': ['update', 'patch', 'installation failed'],
                'severity': 'medium',
                'prediction': 'Güncelleme sorunları - Sistem güvenlik açıkları devam edebilir'
            }
        }
    
    def read_event_logs(self, log_type: str, max_records: int = 1000) -> List[Dict]:
        """Sistem loglarını okur"""
        events = []
        try:
            hand = win32evtlog.OpenEventLog(None, log_type)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            
            total = 0
            while total < max_records:
                records = win32evtlog.ReadEventLog(hand, flags, 0)
                if not records:
                    break
                    
                for record in records:
                    event = {
                        'log_type': log_type,
                        'event_id': record.EventID & 0xFFFF,
                        'event_type': record.EventType,
                        'time': record.TimeGenerated,
                        'source': record.SourceName,
                        'category': record.EventCategory,
                        'strings': record.StringInserts if record.StringInserts else []
                    }
                    events.append(event)
                    total += 1
                    if total >= max_records:
                        break
            
            win32evtlog.CloseEventLog(hand)
        except Exception as e:
            print(f"Log okuma hatası ({log_type}): {str(e)}")
        
        return events
    
    def analyze_events(self, events: List[Dict]):
        """Olayları analiz eder ve kategorize eder"""
        error_count = Counter()
        warning_count = Counter()
        time_patterns = defaultdict(list)
        
        for event in events:
            event_type = event['event_type']
            event_text = ' '.join([str(s) for s in event['strings']]).lower()
            
            # Hata türlerine göre kategorize et
            if event_type == win32con.EVENTLOG_ERROR_TYPE:
                self.analysis_results['errors'].append(event)
                error_count[event['source']] += 1
                
            elif event_type == win32con.EVENTLOG_WARNING_TYPE:
                self.analysis_results['warnings'].append(event)
                warning_count[event['source']] += 1
                
            elif event_type in [win32con.EVENTLOG_AUDIT_FAILURE, 5]:  # Critical
                self.analysis_results['critical'].append(event)
            
            # Zaman bazlı kalıpları tespit et
            time_key = event['time'].strftime('%Y-%m-%d %H')
            time_patterns[time_key].append(event)
            
            # Bilinen hata kalıplarını kontrol et
            for pattern_name, pattern_info in self.error_patterns.items():
                if any(keyword in event_text for keyword in pattern_info['keywords']):
                    if pattern_name not in self.analysis_results['patterns']:
                        self.analysis_results['patterns'][pattern_name] = []
                    self.analysis_results['patterns'][pattern_name].append(event)
        
        return error_count, warning_count, time_patterns
    
    def predict_future_problems(self, error_count: Counter, warning_count: Counter, 
                               time_patterns: Dict) -> List[Dict]:
        """Gelecekteki problemleri tahmin eder"""
        predictions = []
        
        # 1. Kalıp bazlı tahminler
        for pattern_name, events in self.analysis_results['patterns'].items():
            if len(events) > 3:  # Eğer bir kalıp 3'ten fazla görülmüşse
                pattern_info = self.error_patterns[pattern_name]
                predictions.append({
                    'category': pattern_name,
                    'severity': pattern_info['severity'],
                    'prediction': pattern_info['prediction'],
                    'occurrence_count': len(events),
                    'confidence': min(100, len(events) * 10),
                    'recommendation': self._get_recommendation(pattern_name)
                })
        
        # 2. Frekans bazlı tahminler
        for source, count in error_count.most_common(5):
            if count > 10:
                predictions.append({
                    'category': 'frequent_error',
                    'severity': 'high',
                    'prediction': f'{source} kaynağından sık hata - Sistem kararsızlığı',
                    'source': source,
                    'occurrence_count': count,
                    'confidence': min(100, count * 5),
                    'recommendation': f'{source} servisini yeniden başlatın veya güncelleyin'
                })
        
        # 3. Zaman bazlı tahminler
        peak_times = sorted(time_patterns.items(), key=lambda x: len(x[1]), reverse=True)[:3]
        for time_key, events in peak_times:
            if len(events) > 50:
                predictions.append({
                    'category': 'time_pattern',
                    'severity': 'medium',
                    'prediction': f'{time_key} saatlerinde yoğun hata aktivitesi',
                    'occurrence_count': len(events),
                    'confidence': 70,
                    'recommendation': 'Bu saatlerde sistem yükünü azaltın veya görevler planlayın'
                })
        
        # 4. Kritik sistem bileşenleri analizi
        critical_errors = len(self.analysis_results['critical'])
        if critical_errors > 5:
            predictions.append({
                'category': 'critical_system',
                'severity': 'critical',
                'prediction': 'Sistem kritik seviyede hata üretiyor - Acil müdahale gerekli',
                'occurrence_count': critical_errors,
                'confidence': 95,
                'recommendation': 'Sistem yedeklemesi yapın ve IT desteği alın'
            })
        
        return predictions
    
    def _get_recommendation(self, pattern_name: str) -> str:
        """Kalıp türüne göre öneri verir"""
        recommendations = {
            'disk': 'CHKDSK çalıştırın, disk alanını temizleyin ve yedekleme yapın',
            'memory': 'Bellek testleri yapın (Windows Memory Diagnostic), gereksiz programları kapatın',
            'network': 'Ağ sürücülerini güncelleyin, router/modem yeniden başlatın',
            'cpu': 'Sistem soğutmasını kontrol edin, gereksiz arka plan işlemlerini kapatın',
            'service': 'Sorunlu servisleri yeniden başlatın, bağımlılıkları kontrol edin',
            'driver': 'Sürücüleri güncelleyin veya önceki sürüme geri dönün',
            'security': 'Antivirüs taraması yapın, şifreleri değiştirin, güvenlik güncellemelerini yükleyin',
            'update': 'Windows Update sorun gidericisini çalıştırın, manuel güncelleme deneyin'
        }
        return recommendations.get(pattern_name, 'Sistem yöneticisine danışın')
    
    def generate_report(self, output_file: str = 'log_analysis_report.json'):
        """Analiz raporunu oluşturur"""
        report = {
            'analysis_date': datetime.datetime.now().isoformat(),
            'summary': {
                'total_errors': len(self.analysis_results['errors']),
                'total_warnings': len(self.analysis_results['warnings']),
                'total_critical': len(self.analysis_results['critical']),
                'patterns_detected': len(self.analysis_results['patterns'])
            },
            'detected_patterns': {
                name: len(events) for name, events in self.analysis_results['patterns'].items()
            },
            'predictions': self.analysis_results['predictions'],
            'top_errors': self._get_top_errors(10),
            'recommendations': self._get_priority_recommendations()
        }
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        return report
    
    def _get_top_errors(self, limit: int) -> List[Dict]:
        """En sık görülen hataları listeler"""
        error_sources = Counter()
        for error in self.analysis_results['errors']:
            error_sources[error['source']] += 1
        
        return [
            {'source': source, 'count': count} 
            for source, count in error_sources.most_common(limit)
        ]
    
    def _get_priority_recommendations(self) -> List[str]:
        """Öncelikli önerileri sıralar"""
        recommendations = []
        
        # Kritik tahminler varsa onları önceliklendir
        for pred in sorted(self.analysis_results['predictions'], 
                          key=lambda x: (x['severity'], x['confidence']), reverse=True):
            if pred['confidence'] > 60:
                recommendations.append(
                    f"[{pred['severity'].upper()}] {pred['prediction']} - {pred['recommendation']}"
                )
        
        return recommendations[:10]  # En önemli 10 öneri
    
    def run_analysis(self, max_records_per_log: int = 1000):
        """Tam analiz çalıştırır"""
        print("=" * 80)
        print("SİSTEM LOG ANALİZİ VE TAHMİN PROGRAMI")
        print("=" * 80)
        print()
        
        all_events = []
        
        # Tüm log türlerini oku
        for log_type in self.log_types:
            print(f"📊 {log_type} logları okunuyor...")
            events = self.read_event_logs(log_type, max_records_per_log)
            all_events.extend(events)
            print(f"   ✓ {len(events)} kayıt okundu")
        
        print(f"\n✓ Toplam {len(all_events)} log kaydı toplandı")
        print("\n🔍 Analiz yapılıyor...")
        
        # Analiz yap
        error_count, warning_count, time_patterns = self.analyze_events(all_events)
        
        print("\n🔮 Gelecek tahminleri oluşturuluyor...")
        
        # Tahminler yap
        predictions = self.predict_future_problems(error_count, warning_count, time_patterns)
        self.analysis_results['predictions'] = predictions
        
        # Rapor oluştur
        print("\n📝 Rapor oluşturuluyor...")
        report = self.generate_report()
        
        # Sonuçları ekrana yazdır
        self.print_summary(report)
        
        return report
    
    def print_summary(self, report: Dict):
        """Özet raporu ekrana yazdırır"""
        print("\n" + "=" * 80)
        print("ANALİZ SONUÇLARI")
        print("=" * 80)
        
        summary = report['summary']
        print(f"\n📈 İSTATİSTİKLER:")
        print(f"   • Toplam Hata: {summary['total_errors']}")
        print(f"   • Toplam Uyarı: {summary['total_warnings']}")
        print(f"   • Kritik Olay: {summary['total_critical']}")
        print(f"   • Tespit Edilen Kalıp: {summary['patterns_detected']}")
        
        if report['detected_patterns']:
            print(f"\n🔍 TESPİT EDİLEN SORUN KALIPLARI:")
            for pattern, count in sorted(report['detected_patterns'].items(), 
                                        key=lambda x: x[1], reverse=True):
                print(f"   • {pattern.upper()}: {count} adet")
        
        if report['predictions']:
            print(f"\n⚠️  GELECEK TAHMİNLERİ ({len(report['predictions'])} adet):")
            for i, pred in enumerate(report['predictions'][:5], 1):
                severity_icon = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🟢'
                }.get(pred['severity'], '⚪')
                
                print(f"\n   {i}. {severity_icon} [{pred['severity'].upper()}] "
                      f"(Güven: %{pred['confidence']})")
                print(f"      Tahmin: {pred['prediction']}")
                print(f"      Öneri: {pred['recommendation']}")
        
        if report['recommendations']:
            print(f"\n💡 ÖNCELİKLİ ÖNERİLER:")
            for i, rec in enumerate(report['recommendations'][:5], 1):
                print(f"   {i}. {rec}")
        
        print(f"\n📄 Detaylı rapor: log_analysis_report.json")
        print("=" * 80)


def main():
    """Ana program"""
    try:
        analyzer = SystemLogAnalyzer()
        report = analyzer.run_analysis(max_records_per_log=1000)
        
        print("\n✅ Analiz tamamlandı!")
        print("\nProgram çıkmak için Enter'a basın...")
        input()
        
    except PermissionError:
        print("\n❌ HATA: Bu programı yönetici olarak çalıştırmanız gerekiyor!")
        print("Sağ tıklayıp 'Yönetici olarak çalıştır' seçeneğini kullanın.")
        input()
    except Exception as e:
        print(f"\n❌ Beklenmeyen hata: {str(e)}")
        import traceback
        traceback.print_exc()
        input()


if __name__ == "__main__":
    main()
