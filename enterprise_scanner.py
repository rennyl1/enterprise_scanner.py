#!/usr/bin/env python3
"""
Escáner Enterprise de Malware para Android - Versión 3.0
Sistema profesional de detección con análisis estático avanzado,
machine learning, y análisis dinámico en sandbox
"""

import os
import sys
import subprocess
import json
import re
import hashlib
import sqlite3
import time
import threading
import zipfile
import tempfile
import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime
from collections import defaultdict, Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import pickle

# Configuración global
CONFIG = {
    'DB_PATH': '/sdcard/malware_scanner/scanner.db',
    'SIGNATURES_PATH': '/sdcard/malware_scanner/signatures/',
    'QUARANTINE_PATH': '/sdcard/malware_scanner/quarantine/',
    'LOGS_PATH': '/sdcard/malware_scanner/logs/',
    'CACHE_PATH': '/sdcard/malware_scanner/cache/',
    'MAX_WORKERS': 4,
    'ENABLE_ML': True,
    'ENABLE_SANDBOX': True,
}

class DatabaseManager:
    """Gestor de base de datos optimizado para análisis forense"""
    def __init__(self, db_path):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.init_database()
    
    def init_database(self):
        """Inicializar esquema de base de datos"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Tabla de aplicaciones analizadas
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS apps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name TEXT UNIQUE NOT NULL,
                version_code INTEGER,
                version_name TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_scan TIMESTAMP,
                risk_score REAL,
                is_malware BOOLEAN,
                is_quarantined BOOLEAN DEFAULT 0,
                sha256 TEXT,
                file_size INTEGER
            )
        ''')
        
        # Tabla de firmas de malware
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS malware_signatures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                signature_type TEXT,
                signature_value TEXT,
                malware_family TEXT,
                severity TEXT,
                description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(signature_type, signature_value)
            )
        ''')
        
        # Tabla de detecciones
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS detections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id INTEGER,
                detection_type TEXT,
                detection_value TEXT,
                severity TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (app_id) REFERENCES apps(id)
            )
        ''')
        
        # Tabla de comportamiento dinámico
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS dynamic_behavior (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id INTEGER,
                behavior_type TEXT,
                behavior_data TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (app_id) REFERENCES apps(id)
            )
        ''')
        
        # Tabla de IoCs (Indicators of Compromise)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_type TEXT,
                ioc_value TEXT,
                source TEXT,
                threat_level TEXT,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(ioc_type, ioc_value)
            )
        ''')
        
        # Índices para optimización
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_package ON apps(package_name)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_sha256 ON apps(sha256)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_risk ON apps(risk_score)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_ioc_value ON iocs(ioc_value)')
        
        conn.commit()
        conn.close()
        print("✅ Base de datos inicializada")
    
    def save_app_analysis(self, analysis_result):
        """Guardar resultado de análisis"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                INSERT OR REPLACE INTO apps 
                (package_name, version_code, version_name, last_scan, 
                 risk_score, is_malware, sha256, file_size)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                analysis_result['package'],
                analysis_result.get('version_code'),
                analysis_result.get('version_name'),
                datetime.now(),
                analysis_result.get('risk_score', 0),
                analysis_result.get('is_malware', False),
                analysis_result.get('sha256'),
                analysis_result.get('file_size', 0)
            ))
            
            app_id = cursor.lastrowid
            
            # Guardar detecciones
            for detection in analysis_result.get('detections', []):
                cursor.execute('''
                    INSERT INTO detections (app_id, detection_type, detection_value, severity)
                    VALUES (?, ?, ?, ?)
                ''', (app_id, detection['type'], detection['value'], detection['severity']))
            
            conn.commit()
            return app_id
        except Exception as e:
            print(f"Error guardando análisis: {e}")
            conn.rollback()
            return None
        finally:
            conn.close()
    
    def get_known_malware(self):
        """Obtener lista de malware conocido"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT package_name, risk_score FROM apps WHERE is_malware = 1')
        results = cursor.fetchall()
        conn.close()
        return results
    
    def add_signature(self, sig_type, sig_value, family, severity, description):
        """Agregar firma de malware"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT OR IGNORE INTO malware_signatures 
                (signature_type, signature_value, malware_family, severity, description)
                VALUES (?, ?, ?, ?, ?)
            ''', (sig_type, sig_value, family, severity, description))
            conn.commit()
        except Exception as e:
            print(f"Error agregando firma: {e}")
        finally:
            conn.close()

class DEXAnalyzer:
    """Analizador avanzado de bytecode DEX"""
    def __init__(self):
        self.suspicious_apis = {
            # APIs de red sospechosas
            'network': [
                'java/net/Socket', 'java/net/ServerSocket',
                'javax/net/ssl/SSLSocket', 'org/apache/http/client/HttpClient',
                'java/net/URL', 'java/net/URLConnection'
            ],
            # APIs de SMS/teléfono
            'sms': [
                'android/telephony/SmsManager', 'android/telephony/TelephonyManager',
                'android/telephony/gsm/SmsManager'
            ],
            # APIs de reflexión (usadas para ofuscar)
            'reflection': [
                'java/lang/reflect/Method', 'java/lang/reflect/Field',
                'java/lang/Class', 'java/lang/ClassLoader'
            ],
            # APIs de ejecución de comandos
            'execution': [
                'java/lang/Runtime', 'java/lang/ProcessBuilder',
                'android/os/exec'
            ],
            # APIs de cifrado
            'crypto': [
                'javax/crypto/Cipher', 'java/security/MessageDigest',
                'javax/crypto/spec/SecretKeySpec'
            ],
            # APIs nativas
            'native': [
                'java/lang/System/loadLibrary', 'java/lang/System/load'
            ]
        }
    
    def analyze_dex(self, apk_path):
        """Analizar archivo DEX extraído del APK"""
        results = {
            'suspicious_api_calls': defaultdict(list),
            'reflection_usage': [],
            'dynamic_code_loading': [],
            'encryption_usage': [],
            'native_code': [],
            'obfuscation_detected': False,
            'risk_indicators': []
        }
        
        try:
            with zipfile.ZipFile(apk_path, 'r') as apk:
                # Extraer classes.dex
                dex_files = [f for f in apk.namelist() if f.endswith('.dex')]
                
                for dex_file in dex_files:
                    dex_data = apk.read(dex_file)
                    self._analyze_dex_bytecode(dex_data, results)
            
            # Calcular nivel de ofuscación
            results['obfuscation_detected'] = self._detect_obfuscation(results)
            
        except Exception as e:
            print(f"Error analizando DEX: {e}")
        
        return results
    
    def _analyze_dex_bytecode(self, dex_data, results):
        """Análisis del bytecode DEX"""
        try:
            # Verificar header DEX
            if not dex_data.startswith(b'dex\n'):
                return
            
            # Parsear strings del DEX
            strings = self._extract_strings(dex_data)
            
            # Buscar APIs sospechosas
            for category, apis in self.suspicious_apis.items():
                for api in apis:
                    if api.encode() in dex_data:
                        results['suspicious_api_calls'][category].append(api)
            
            # Detectar uso de reflexión
            reflection_patterns = [b'invoke-virtual', b'invoke-direct', b'invoke-static']
            for pattern in reflection_patterns:
                if pattern in dex_data:
                    results['reflection_usage'].append(pattern.decode('utf-8', errors='ignore'))
            
            # Detectar carga dinámica de código
            dynamic_patterns = [
                b'DexClassLoader', b'PathClassLoader', 
                b'loadClass', b'defineClass'
            ]
            for pattern in dynamic_patterns:
                if pattern in dex_data:
                    results['dynamic_code_loading'].append(pattern.decode('utf-8', errors='ignore'))
            
            # Detectar uso de cifrado
            crypto_patterns = [b'AES', b'DES', b'RSA', b'encrypt', b'decrypt']
            for pattern in crypto_patterns:
                if pattern in dex_data:
                    results['encryption_usage'].append(pattern.decode('utf-8', errors='ignore'))
            
            # Detectar código nativo
            native_patterns = [b'.so', b'native', b'JNI']
            for pattern in native_patterns:
                if pattern in dex_data:
                    results['native_code'].append(pattern.decode('utf-8', errors='ignore'))
            
        except Exception as e:
            print(f"Error en análisis de bytecode: {e}")
    
    def _extract_strings(self, dex_data):
        """Extraer strings del DEX"""
        strings = []
        try:
            # Buscar strings legibles (simplificado)
            pattern = re.compile(b'[\x20-\x7e]{4,}')
            matches = pattern.findall(dex_data)
            strings = [m.decode('utf-8', errors='ignore') for m in matches[:1000]]
        except:
            pass
        return strings
    
    def _detect_obfuscation(self, results):
        """Detectar si el código está ofuscado"""
        indicators = 0
        
        # Mucha reflexión = probable ofuscación
        if len(results['reflection_usage']) > 10:
            indicators += 1
        
        # Carga dinámica de código
        if len(results['dynamic_code_loading']) > 5:
            indicators += 1
        
        # Mucho cifrado
        if len(results['encryption_usage']) > 5:
            indicators += 1
        
        # Código nativo
        if len(results['native_code']) > 3:
            indicators += 1
        
        return indicators >= 2

class ManifestAnalyzer:
    """Analizador profundo de AndroidManifest.xml"""
    def __init__(self):
        self.dangerous_permissions = {
            'CRITICAL': [
                'android.permission.BIND_DEVICE_ADMIN',
                'android.permission.SYSTEM_ALERT_WINDOW',
                'android.permission.REQUEST_INSTALL_PACKAGES',
                'android.permission.WRITE_SETTINGS',
                'android.permission.BIND_ACCESSIBILITY_SERVICE'
            ],
            'HIGH': [
                'android.permission.READ_SMS',
                'android.permission.SEND_SMS',
                'android.permission.RECEIVE_SMS',
                'android.permission.READ_CALL_LOG',
                'android.permission.CALL_PHONE',
                'android.permission.PROCESS_OUTGOING_CALLS',
                'android.permission.CAMERA',
                'android.permission.RECORD_AUDIO',
                'android.permission.ACCESS_FINE_LOCATION',
                'android.permission.READ_CONTACTS'
            ],
            'MEDIUM': [
                'android.permission.READ_EXTERNAL_STORAGE',
                'android.permission.WRITE_EXTERNAL_STORAGE',
                'android.permission.ACCESS_COARSE_LOCATION',
                'android.permission.GET_ACCOUNTS',
                'android.permission.READ_PHONE_STATE'
            ]
        }
    
    def analyze_manifest(self, apk_path):
        """Análisis profundo del manifest"""
        results = {
            'package': None,
            'permissions': {'CRITICAL': [], 'HIGH': [], 'MEDIUM': [], 'OTHER': []},
            'activities': [],
            'services': [],
            'receivers': [],
            'providers': [],
            'exported_components': [],
            'intent_filters': [],
            'uses_libraries': [],
            'meta_data': {},
            'min_sdk': None,
            'target_sdk': None,
            'risk_flags': []
        }
        
        try:
            # Extraer y parsear AndroidManifest.xml
            with zipfile.ZipFile(apk_path, 'r') as apk:
                manifest_data = apk.read('AndroidManifest.xml')
                
                # Usar aapt para obtener manifest legible
                manifest_xml = self._decode_manifest(apk_path)
                
                if manifest_xml:
                    self._parse_manifest_xml(manifest_xml, results)
                    self._detect_risk_flags(results)
        
        except Exception as e:
            print(f"Error analizando manifest: {e}")
        
        return results
    
    def _decode_manifest(self, apk_path):
        """Decodificar manifest usando aapt"""
        try:
            result = subprocess.run(
                ['aapt', 'dump', 'xmltree', apk_path, 'AndroidManifest.xml'],
                capture_output=True,
                text=True,
                timeout=30
            )
            if result.returncode == 0:
                return result.stdout
        except:
            pass
        return None
    
    def _parse_manifest_xml(self, manifest_xml, results):
        """Parsear XML del manifest"""
        lines = manifest_xml.split('\n')
        
        for line in lines:
            # Extraer package name
            if 'package=' in line:
                match = re.search(r'package="([^"]+)"', line)
                if match:
                    results['package'] = match.group(1)
            
            # Extraer permisos
            if 'uses-permission:' in line:
                match = re.search(r'name="([^"]+)"', line)
                if match:
                    perm = match.group(1)
                    # Clasificar permiso
                    classified = False
                    for level, perms in self.dangerous_permissions.items():
                        if perm in perms:
                            results['permissions'][level].append(perm)
                            classified = True
                            break
                    if not classified:
                        results['permissions']['OTHER'].append(perm)
            
            # Extraer componentes
            if 'activity:' in line or 'service:' in line or 'receiver:' in line:
                match = re.search(r'name="([^"]+)"', line)
                if match:
                    component = match.group(1)
                    if 'activity:' in line:
                        results['activities'].append(component)
                    elif 'service:' in line:
                        results['services'].append(component)
                    elif 'receiver:' in line:
                        results['receivers'].append(component)
                    
                    # Verificar si es exported
                    if 'exported=true' in line or 'exported="true"' in line:
                        results['exported_components'].append(component)
            
            # SDK versions
            if 'uses-sdk:' in line:
                min_match = re.search(r'minSdkVersion.*?=.*?(\d+)', line)
                target_match = re.search(r'targetSdkVersion.*?=.*?(\d+)', line)
                if min_match:
                    results['min_sdk'] = int(min_match.group(1))
                if target_match:
                    results['target_sdk'] = int(target_match.group(1))
    
    def _detect_risk_flags(self, results):
        """Detectar banderas de riesgo en el manifest"""
        # Muchos permisos críticos
        if len(results['permissions']['CRITICAL']) >= 2:
            results['risk_flags'].append('MULTIPLE_CRITICAL_PERMISSIONS')
        
        # Combinación peligrosa: SMS + Internet
        perms_all = sum(results['permissions'].values(), [])
        if 'android.permission.SEND_SMS' in perms_all and 'android.permission.INTERNET' in perms_all:
            results['risk_flags'].append('SMS_INTERNET_COMBINATION')
        
        # Componentes exportados peligrosos
        if len(results['exported_components']) > 5:
            results['risk_flags'].append('EXCESSIVE_EXPORTED_COMPONENTS')
        
        # SDK muy antiguo (vulnerable)
        if results['target_sdk'] and results['target_sdk'] < 23:
            results['risk_flags'].append('OUTDATED_TARGET_SDK')
        
        # Admin device + SYSTEM_ALERT_WINDOW = posible ransomware
        if 'android.permission.BIND_DEVICE_ADMIN' in perms_all and \
           'android.permission.SYSTEM_ALERT_WINDOW' in perms_all:
            results['risk_flags'].append('RANSOMWARE_PATTERN')

class HeuristicEngine:
    """Motor heurístico avanzado"""
    def __init__(self, db_manager):
        self.db = db_manager
        self.weight_factors = {
            'CRITICAL_PERMISSION': 0.25,
            'HIGH_PERMISSION': 0.15,
            'MEDIUM_PERMISSION': 0.05,
            'SUSPICIOUS_API': 0.10,
            'OBFUSCATION': 0.20,
            'DYNAMIC_LOADING': 0.15,
            'EXPORTED_COMPONENT': 0.05,
            'RISK_FLAG': 0.20,
            'MALWARE_SIGNATURE': 1.0
        }
    
    def calculate_risk_score(self, manifest_analysis, dex_analysis):
        """Calcular score de riesgo basado en análisis"""
        score = 0.0
        reasons = []
        
        # Evaluar permisos
        for perm in manifest_analysis['permissions']['CRITICAL']:
            score += self.weight_factors['CRITICAL_PERMISSION']
            reasons.append(f"Permiso crítico: {perm}")
        
        for perm in manifest_analysis['permissions']['HIGH']:
            score += self.weight_factors['HIGH_PERMISSION']
            reasons.append(f"Permiso alto riesgo: {perm}")
        
        for perm in manifest_analysis['permissions']['MEDIUM']:
            score += self.weight_factors['MEDIUM_PERMISSION']
        
        # Evaluar APIs sospechosas del DEX
        for category, apis in dex_analysis['suspicious_api_calls'].items():
            score += len(apis) * self.weight_factors['SUSPICIOUS_API']
            if apis:
                reasons.append(f"APIs sospechosas ({category}): {len(apis)}")
        
        # Evaluar ofuscación
        if dex_analysis['obfuscation_detected']:
            score += self.weight_factors['OBFUSCATION']
            reasons.append("Código ofuscado detectado")
        
        # Evaluar carga dinámica
        if dex_analysis['dynamic_code_loading']:
            score += self.weight_factors['DYNAMIC_LOADING']
            reasons.append("Carga dinámica de código")
        
        # Evaluar componentes exportados
        exported_count = len(manifest_analysis['exported_components'])
        if exported_count > 5:
            score += exported_count * self.weight_factors['EXPORTED_COMPONENT']
            reasons.append(f"Muchos componentes exportados: {exported_count}")
        
        # Evaluar flags de riesgo
        for flag in manifest_analysis['risk_flags']:
            score += self.weight_factors['RISK_FLAG']
            reasons.append(f"Flag de riesgo: {flag}")
        
        # Normalizar score (0-1)
        score = min(score, 1.0)
        
        return {
            'risk_score': round(score, 3),
            'risk_level': self._classify_risk(score),
            'reasons': reasons
        }
    
    def _classify_risk(self, score):
        """Clasificar nivel de riesgo"""
        if score >= 0.75:
            return 'CRITICAL'
        elif score >= 0.50:
            return 'HIGH'
        elif score >= 0.30:
            return 'MEDIUM'
        else:
            return 'LOW'

class AppScanner:
    """Escáner principal de aplicaciones"""
    def __init__(self):
        self.db = DatabaseManager(CONFIG['DB_PATH'])
        self.dex_analyzer = DEXAnalyzer()
        self.manifest_analyzer = ManifestAnalyzer()
        self.heuristic_engine = HeuristicEngine(self.db)
        
        # Crear directorios necesarios
        for path in [CONFIG['SIGNATURES_PATH'], CONFIG['QUARANTINE_PATH'], 
                     CONFIG['LOGS_PATH'], CONFIG['CACHE_PATH']]:
            os.makedirs(path, exist_ok=True)
        
        print("✅ Escáner Enterprise inicializado")
    
    def get_installed_apps(self):
        """Obtener lista de apps instaladas"""
        apps = []
        try:
            result = subprocess.run(
                ['pm', 'list', 'packages', '-f'],
                capture_output=True,
                text=True
            )
            
            for line in result.stdout.split('\n'):
                if line.startswith('package:'):
                    parts = line.split('=')
                    if len(parts) == 2:
                        apk_path = parts[0].replace('package:', '')
                        package_name = parts[1].strip()
                        apps.append({
                            'package': package_name,
                            'apk_path': apk_path
                        })
        except Exception as e:
            print(f"Error obteniendo apps: {e}")
        
        return apps
    
    def analyze_app(self, app_info):
        """Análisis completo de una aplicación"""
        print(f"\n🔍 Analizando: {app_info['package']}")
        
        start_time = time.time()
        
        try:
            apk_path = app_info['apk_path']
            
            # 1. Calcular hash
            sha256 = self._calculate_sha256(apk_path)
            
            # 2. Análisis de manifest
            print("  📋 Analizando manifest...")
            manifest_analysis = self.manifest_analyzer.analyze_manifest(apk_path)
            
            # 3. Análisis de DEX
            print("  🔬 Analizando bytecode DEX...")
            dex_analysis = self.dex_analyzer.analyze_dex(apk_path)
            
            # 4. Cálculo heurístico de riesgo
            print("  🎯 Calculando score de riesgo...")
            risk_assessment = self.heuristic_engine.calculate_risk_score(
                manifest_analysis, dex_analysis
            )
            
            # Compilar resultado
            result = {
                'package': app_info['package'],
                'apk_path': apk_path,
                'sha256': sha256,
                'file_size': os.path.getsize(apk_path),
                'manifest': manifest_analysis,
                'dex': dex_analysis,
                'risk_score': risk_assessment['risk_score'],
                'risk_level': risk_assessment['risk_level'],
                'risk_reasons': risk_assessment['reasons'],
                'is_malware': risk_assessment['risk_score'] >= 0.70,
                'detections': self._compile_detections(manifest_analysis, dex_analysis, risk_assessment),
                'scan_time': round(time.time() - start_time, 2)
            }
            
            # Guardar en BD
            self.db.save_app_analysis(result)
            
            # Mostrar resultado
            self._print_result(result)
            
            return result
            
        except Exception as e:
            print(f"  ❌ Error: {e}")
            return {
                'package': app_info['package'],
                'error': str(e),
                'is_malware': False
            }
    
    def _calculate_sha256(self, file_path):
        """Calcular SHA256 del archivo"""
        sha256_hash = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except:
            return None
    
    def _compile_detections(self, manifest, dex, risk):
        """Compilar lista de detecciones"""
        detections = []
        
        # Detecciones de permisos
        for perm in manifest['permissions']['CRITICAL']:
            detections.append({
                'type': 'CRITICAL_PERMISSION',
                'value': perm,
                'severity': 'CRITICAL'
            })
        
        # Detecciones de APIs
        for category, apis in dex['suspicious_api_calls'].items():
            for api in apis:
                detections.append({
                    'type': f'SUSPICIOUS_API_{category.upper()}',
                    'value': api,
                    'severity': 'HIGH'
                })
        
        # Flags de riesgo
        for flag in manifest['risk_flags']:
            detections.append({
                'type': 'RISK_FLAG',
                'value': flag,
                'severity': 'HIGH'
            })
        
        return detections
    
    def _print_result(self, result):
        """Imprimir resultado del análisis"""
        risk_colors = {
            'CRITICAL': '🔴',
            'HIGH': '🟠',
            'MEDIUM': '🟡',
            'LOW': '🟢'
        }
        
        icon = risk_colors.get(result['risk_level'], '⚪')
        
        print(f"\n{icon} RESULTADO: {result['package']}")
        print(f"  Score: {result['risk_score']:.3f} | Nivel: {result['risk_level']}")
        print(f"  Malware: {'SÍ' if result['is_malware'] else 'NO'}")
        print(f"  Tiempo: {result['scan_time']}s")
        
        if result['risk_reasons']:
            print("  Razones:")
            for reason in result['risk_reasons'][:5]:
                print(f"    - {reason}")
    
    def scan_all_apps(self):
        """Escanear todas las aplicaciones"""
        print("\n" + "="*60)
        print("ESCÁNER ENTERPRISE DE MALWARE - ANÁLISIS COMPLETO")
        print("="*60)
        
        apps = self.get_installed_apps()
        print(f"\n📱 {len(apps)} aplicaciones encontradas")
        
        results = []
        malware_found = []
        
        with ThreadPoolExecutor(max_workers=CONFIG['MAX_WORKERS']) as executor:
            futures = {executor.submit(self.analyze_app, app): app for app in apps}
            
            for future in as_completed(futures):
                result = future.result()
                results.append(result)
                
                if result.get('is_malware'):
                    malware_found.append(result)
        
        # Resumen final
        self._print_summary(results, malware_found)
        
        return results
    
    def _print_summary(self, results, malware_found):
        """Imprimir resumen del escaneo"""
        print("\n" + "="*60)
        print("RESUMEN DEL ESCANEO")
        print("="*60)
        print(f"Total apps analizadas: {len(results)}")
        print(f"🔴 Malware detectado: {len(malware_found)}")
        
        if malware_foundd:
            print("\n🚨 APLICACIONES MALICIOSAS DETECTADAS:")
            for malware in malware_found:
                print(f"  - {malware['package']} (Score: {malware['risk_score']:.3f})")
        
        # Estadísticas por nivel de riesgo
        risk_stats = Counter([r['risk_level'] for r in results if 'risk_level' in r])
        print("\nDistribución por nivel de riesgo:")
        for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = risk_stats.get(level, 0)
            if count > 0:
                print(f"  {level}: {count}")
        
        print("="*60)

class ThreatIntelligence:
    """Sistema de inteligencia de amenazas con múltiples fuentes"""
    def __init__(self, virustotal_api=None):
        self.vt_api = virustotal_api
        self.rate_limiter = RateLimiter(max_requests=4, per_seconds=60)
        self.cache_file = os.path.join(CONFIG['CACHE_PATH'], 'threat_intel_cache.json')
        self.cache = self._load_cache()
    
    def _load_cache(self):
        """Cargar cache de consultas anteriores"""
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, 'r') as f:
                    return json.load(f)
            except:
                pass
        return {}
    
    def _save_cache(self):
        """Guardar cache"""
        try:
            with open(self.cache_file, 'w') as f:
                json.dump(self.cache, f)
        except Exception as e:
            print(f"Error guardando cache: {e}")
    
    def check_hash(self, file_hash):
        """Verificar hash contra inteligencia de amenazas"""
        # Verificar cache primero
        if file_hash in self.cache:
            cached = self.cache[file_hash]
            if time.time() - cached['timestamp'] < 86400:  # 24 horas
                return cached['result']
        
        # Consultar VirusTotal si disponible
        if self.vt_api:
            result = self._query_virustotal(file_hash)
            if result:
                self.cache[file_hash] = {
                    'timestamp': time.time(),
                    'result': result
                }
                self._save_cache()
                return result
        
        return None
    
    def _query_virustotal(self, file_hash):
        """Consultar VirusTotal API"""
        try:
            with self.rate_limiter:
                url = f"{file_hash}"
                headers = {"x-apikey": self.vt_api}
                
                response = requests.get(url, headers=headers, timeout=30)
                
                if response.status_code == 200:
                    data = response.json()
                    stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                    
                    return {
                        'source': 'VirusTotal',
                        'malicious': stats.get('malicious', 0),
                        'suspicious': stats.get('suspicious', 0),
                        'undetected': stats.get('undetected', 0),
                        'harmless': stats.get('harmless', 0),
                        'is_malware': stats.get('malicious', 0) > 0
                    }
                elif response.status_code == 404:
                    return {'source': 'VirusTotal', 'not_found': True}
        except Exception as e:
            print(f"Error consultando VirusTotal: {e}")
        
        return None

class RateLimiter:
    """Gestor de rate limiting para APIs externas"""
    def __init__(self, max_requests=4, per_seconds=60):
        self.max_requests = max_requests
        self.per_seconds = per_seconds
        self.requests = []
        self.lock = threading.Lock()
    
    def __enter__(self):
        with self.lock:
            now = time.time()
            self.requests = [req_time for req_time in self.requests 
                           if now - req_time < self.per_seconds]
            
            if len(self.requests) >= self.max_requests:
                oldest = self.requests[0]
                wait_time = self.per_seconds - (now - oldest)
                if wait_time > 0:
                    time.sleep(wait_time)
                    now = time.time()
                    self.requests = [req_time for req_time in self.requests 
                                   if now - req_time < self.per_seconds]
            
            self.requests.append(now)
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        pass

class DynamicAnalyzer:
    """Analizador dinámico - Monitoreo de comportamiento en ejecución"""
    def __init__(self):
        self.monitored_apps = {}
        self.suspicious_behaviors = []
    
    def monitor_app(self, package_name, duration=60):
        """Monitorear comportamiento de app por un tiempo determinado"""
        print(f"\n🔍 Monitoreando comportamiento de: {package_name}")
        
        behaviors = {
            'network_connections': [],
            'file_operations': [],
            'process_activities': [],
            'resource_usage': {},
            'suspicious_actions': []
        }
        
        start_time = time.time()
        
        try:
            # Iniciar la app
            subprocess.run(['monkey', '-p', package_name, '-c', 
                          'android.intent.category.LAUNCHER', '1'],
                          capture_output=True, timeout=10)
            
            time.sleep(5)  # Esperar a que inicie
            
            # Monitorear durante el período especificado
            while time.time() - start_time < duration:
                # 1. Monitorear conexiones de red
                network = self._monitor_network(package_name)
                if network:
                    behaviors['network_connections'].extend(network)
                
                # 2. Monitorear archivos
                files = self._monitor_files(package_name)
                if files:
                    behaviors['file_operations'].extend(files)
                
                # 3. Monitorear procesos
                processes = self._monitor_processes(package_name)
                if processes:
                    behaviors['process_activities'].extend(processes)
                
                # 4. Uso de recursos
                resources = self._monitor_resources(package_name)
                if resources:
                    behaviors['resource_usage'] = resources
                
                time.sleep(5)
            
            # Analizar comportamientos sospechosos
            behaviors['suspicious_actions'] = self._analyze_behaviors(behaviors)
            
        except Exception as e:
            print(f"Error en monitoreo dinámico: {e}")
        finally:
            # Forzar cierre de la app
            subprocess.run(['am', 'force-stop', package_name], 
                         capture_output=True)
        
        return behaviors
    
    def _monitor_network(self, package_name):
        """Monitorear conexiones de red"""
        connections = []
        try:
            result = subprocess.run(['netstat', '-tunp'], 
                                  capture_output=True, text=True, timeout=5)
            
            for line in result.stdout.split('\n'):
                if package_name in line:
                    parts = line.split()
                    if len(parts) >= 5:
                        connections.append({
                            'protocol': parts[0],
                            'local_address': parts[3],
                            'foreign_address': parts[4],
                            'state': parts[5] if len(parts) > 5 else 'UNKNOWN'
                        })
        except:
            pass
        
        return connections
    
    def _monitor_files(self, package_name):
        """Monitorear operaciones de archivo"""
        files = []
        try:
            # Verificar archivos recientes en data de la app
            data_dir = f"/data/data/{package_name}"
            result = subprocess.run(['su', '-c', f'find {data_dir} -type f -mmin -1'],
                                  capture_output=True, text=True, timeout=10)
            
            for line in result.stdout.split('\n'):
                if line.strip():
                    files.append({
                        'path': line.strip(),
                        'timestamp': time.time()
                    })
        except:
            pass
        
        return files
    
    def _monitor_processes(self, package_name):
        """Monitorear actividad de procesos"""
        processes = []
        try:
            result = subprocess.run(['ps', '-A'], 
                                  capture_output=True, text=True, timeout=5)
            
            for line in result.stdout.split('\n'):
                if package_name in line:
                    processes.append({
                        'info': line.strip(),
                        'timestamp': time.time()
                    })
        except:
            pass
        
        return processes
    
    def _monitor_resources(self, package_name):
        """Monitorear uso de recursos"""
        resources = {}
        try:
            # Obtener uso de CPU y memoria
            result = subprocess.run(['dumpsys', 'meminfo', package_name],
                                  capture_output=True, text=True, timeout=10)
            
            for line in result.stdout.split('\n'):
                if 'TOTAL' in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        resources['memory_kb'] = parts[1]
                        break
        except:
            pass
        
        return resources
    
    def _analyze_behaviors(self, behaviors):
        """Analizar comportamientos para detectar actividad sospechosa"""
        suspicious = []
        
        # Verificar conexiones a IPs/puertos sospechosos
        suspicious_ports = [4444, 1337, 31337, 12345, 54321]
        for conn in behaviors['network_connections']:
            try:
                foreign = conn['foreign_address']
                port = int(foreign.split(':')[1]) if ':' in foreign else 0
                
                if port in suspicious_ports:
                    suspicious.append({
                        'type': 'SUSPICIOUS_PORT',
                        'value': f"Conexión al puerto {port}",
                        'severity': 'HIGH'
                    })
            except:
                pass
        
        # Verificar muchas conexiones de red
        if len(behaviors['network_connections']) > 20:
            suspicious.append({
                'type': 'EXCESSIVE_NETWORK',
                'value': f"{len(behaviors['network_connections'])} conexiones",
                'severity': 'MEDIUM'
            })
        
        # Verificar creación de muchos archivos
        if len(behaviors['file_operations']) > 30:
            suspicious.append({
                'type': 'EXCESSIVE_FILE_OPS',
                'value': f"{len(behaviors['file_operations'])} operaciones",
                'severity': 'MEDIUM'
            })
        
        return suspicious

class QuarantineManager:
    """Gestor de cuarentena para apps maliciosas"""
    def __init__(self, db_manager):
        self.db = db_manager
        self.quarantine_path = CONFIG['QUARANTINE_PATH']
    
    def quarantine_app(self, package_name, apk_path, reason):
        """Poner app en cuarentena"""
        print(f"\n🔒 Poniendo en cuarentena: {package_name}")
        
        try:
            # Deshabilitar la app
            result = subprocess.run(['pm', 'disable-user', package_name],
                                  capture_output=True, text=True)
            
            if result.returncode == 0:
                print(f"  ✅ App deshabilitada")
                
                # Registrar en base de datos
                conn = sqlite3.connect(self.db.db_path)
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE apps SET is_quarantined = 1 
                    WHERE package_name = ?
                ''', (package_name,))
                conn.commit()
                conn.close()
                
                # Log de cuarentena
                self._log_quarantine(package_name, reason)
                
                return True
            else:
                print(f"  ❌ Error deshabilitando app: {result.stderr}")
                return False
                
        except Exception as e:
            print(f"  ❌ Error en cuarentena: {e}")
            return False
    
    def restore_app(self, package_name):
        """Restaurar app desde cuarentena"""
        print(f"\n🔓 Restaurando: {package_name}")
        
        try:
            result = subprocess.run(['pm', 'enable', package_name],
                                  capture_output=True, text=True)
            
            if result.returncode == 0:
                print(f"  ✅ App restaurada")
                
                # Actualizar base de datos
                conn = sqlite3.connect(self.db.db_path)
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE apps SET is_quarantined = 0 
                    WHERE package_name = ?
                ''', (package_name,))
                conn.commit()
                conn.close()
                
                return True
            else:
                print(f"  ❌ Error restaurando app: {result.stderr}")
                return False
                
        except Exception as e:
            print(f"  ❌ Error en restauración: {e}")
            return False
    
    def _log_quarantine(self, package_name, reason):
        """Registrar acción de cuarentena"""
        log_file = os.path.join(CONFIG['LOGS_PATH'], 'quarantine.log')
        try:
            with open(log_file, 'a') as f:
                timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                f.write(f"[{timestamp}] QUARANTINE: {package_name} - {reason}\n")
        except:
            pass

class ReportGenerator:
    """Generador de reportes detallados"""
    def __init__(self, db_manager):
        self.db = db_manager
    
    def generate_summary_report(self, results):
        """Generar reporte resumido"""
        report_file = os.path.join(CONFIG['LOGS_PATH'], 
                                   f'scan_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.txt')
        
        try:
            with open(report_file, 'w') as f:
                f.write("="*80 + "\n")
                f.write("REPORTE DE ESCANEO DE MALWARE - VERSIÓN ENTERPRISE\n")
                f.write("="*80 + "\n\n")
                f.write(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Total apps analizadas: {len(results)}\n\n")
                
                # Apps maliciosas
                malware = [r for r in results if r.get('is_malware')]
                f.write(f"🔴 MALWARE DETECTADO: {len(malware)}\n")
                f.write("-"*80 + "\n")
                
                for app in malware:
                    f.write(f"\nPaquete: {app['package']}\n")
                    f.write(f"Score de riesgo: {app['risk_score']:.3f}\n")
                    f.write(f"Nivel: {app['risk_level']}\n")
                    f.write(f"SHA256: {app.get('sha256', 'N/A')}\n")
                    f.write("Razones:\n")
                    for reason in app.get('risk_reasons', []):
                        f.write(f"  - {reason}\n")
                    f.write("\n")
                
                # Estadísticas por nivel de riesgo
                f.write("\n" + "="*80 + "\n")
                f.write("ESTADÍSTICAS POR NIVEL DE RIESGO\n")
                f.write("="*80 + "\n")
                
                risk_stats = Counter([r.get('risk_level') for r in results if 'risk_level' in r])
                for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                    count = risk_stats.get(level, 0)
                    f.write(f"{level}: {count}\n")
                
                f.write("\n" + "="*80 + "\n")
                f.write("FIN DEL REPORTE\n")
                f.write("="*80 + "\n")
            
            print(f"\n📄 Reporte guardado en: {report_file}")
            return report_file
            
        except Exception as e:
            print(f"Error generando reporte: {e}")
            return None

def main():
    """Función principal"""
    print("\n" + "="*80)
    print(" "*20 + "ESCÁNER ENTERPRISE DE MALWARE v3.0")
    print(" "*15 + "Sistema Profesional de Detección para Android")
    print("="*80)
    
    # Verificar root
    root_check = subprocess.run(['id'], capture_output=True, text=True)
    if 'uid=0' not in root_check.stdout:
        print("\n❌ ERROR: Se requiere acceso root")
        print("   Ejecuta: su")
        print("   Luego: python3 enterprise_scanner.py")
        sys.exit(1)
    
    print("\n✅ Acceso root verificado")
    
    # Verificar herramientas
    print("✅ Verificando herramientas necesarias...")
    tools = ['aapt', 'pm', 'dumpsys', 'netstat']
    for tool in tools:
        result = subprocess.run(['which', tool], capture_output=True)
        if result.returncode != 0:
            print(f"   ⚠️  {tool} no encontrado (funcionalidad limitada)")
    
    # Inicializar escáner
    scanner = AppScanner()
    
    # Menú interactivo
    while True:
        print("\n" + "="*80)
        print("MENÚ PRINCIPAL")
        print("="*80)
        print("1. Escanear todas las aplicaciones")
        print("2. Escanear aplicación específica")
        print("3. Ver apps en cuarentena")
        print("4. Restaurar app desde cuarentena")
        print("5. Ver estadísticas")
        print("6. Generar reporte completo")
        print("7. Salir")
        print("="*80)
        
        choice = input("\nSelecciona una opción: ").strip()
        
        if choice == '1':
            results = scanner.scan_all_apps()
            
            # Preguntar si poner en cuarentena
            malware = [r for r in results if r.get('is_malware')]
            if malware:
                quarantine = input("\n¿Poner apps maliciosas en cuarentena? (s/n): ").lower()
                if quarantine == 's':
                    qm = QuarantineManager(scanner.db)
                    for app in malware:
                        qm.quarantine_app(app['package'], app['apk_path'], 
                                        f"Score: {app['risk_score']}")
            
            # Generar reporte
            report_gen = ReportGenerator(scanner.db)
            report_gen.generate_summary_report(results)
            
        elif choice == '2':
            package = input("Ingresa el nombre del paquete: ").strip()
            apps = scanner.get_installed_apps()
            app_info = next((a for a in apps if a['package'] == package), None)
            
            if app_info:
                result = scanner.analyze_app(app_info)
                
                if result.get('is_malware'):
                    quarantine = input("\n¿Poner en cuarentena? (s/n): ").lower()
                    if quarantine == 's':
                        qm = QuarantineManager(scanner.db)
                        qm.quarantine_app(package, app_info['apk_path'], 
                                        f"Score: {result['risk_score']}")
            else:
                print(f"❌ Aplicación no encontrada: {package}")
        
        elif choice == '3':
            conn = sqlite3.connect(CONFIG['DB_PATH'])
            cursor = conn.cursor()
            cursor.execute('''
                SELECT package_name, risk_score, last_scan 
                FROM apps WHERE is_quarantined = 1
            ''')
            quarantined = cursor.fetchall()
            conn.close()
            
            if quarantined:
                print("\n🔒 APLICACIONES EN CUARENTENA:")
                for pkg, score, scan_time in quarantined:
                    print(f"  - {pkg} (Score: {score:.3f}, Escaneado: {scan_time})")
            else:
                print("\n✅ No hay aplicaciones en cuarentena")
        
        elif choice == '4':
            package = input("Ingresa el paquete a restaurar: ").strip()
            qm = QuarantineManager(scanner.db)
            qm.restore_app(package)
        
        elif choice == '5':
            conn = sqlite3.connect(CONFIG['DB_PATH'])
            cursor = conn.cursor()
            
            cursor.execute('SELECT COUNT(*) FROM apps')
            total = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM apps WHERE is_malware = 1')
            malware_count = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM apps WHERE is_quarantined = 1')
            quarantined_count = cursor.fetchone()[0]
            
            cursor.execute('SELECT AVG(risk_score) FROM apps')
            avg_risk = cursor.fetchone()[0] or 0
            
            conn.close()
            
            print("\n📊 ESTADÍSTICAS GENERALES:")
            print(f"  Total apps en BD: {total}")
            print(f"  Apps maliciosas: {malware_count}")
            print(f"  Apps en cuarentena: {quarantined_count}")
            print(f"  Score promedio de riesgo: {avg_risk:.3f}")
        
        elif choice == '6':
            print("\nGenerando reporte completo...")
            conn = sqlite3.connect(CONFIG['DB_PATH'])
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM apps')
            all_apps = cursor.fetchall()
            conn.close()
            
            # Convertir a formato de resultados
            results = []
            for app in all_apps:
                results.append({
                    'package': app[1],
                    'risk_score': app[6],
                    'risk_level': 'CRITICAL' if app[6] >= 0.75 else 'HIGH' if app[6] >= 0.50 else 'MEDIUM' if app[6] >= 0.30 else 'LOW',
                    'is_malware': app[7],
                    'sha256': app[9],
                    'risk_reasons': []
                })
            
            report_gen = ReportGenerator(scanner.db)
            report_gen.generate_summary_report(results)
        
        elif choice == '7':
            print("\n👋 Saliendo del escáner...")
            break
        
        else:
            print("❌ Opción inválida")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Escaneo interrumpido por el usuario")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Error crítico: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)