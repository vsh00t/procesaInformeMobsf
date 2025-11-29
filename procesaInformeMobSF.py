#!/usr/bin/env python3
"""
Script especializado para procesar informes MobSF (Mobile Security Framework) de análisis estático de aplicaciones móviles
1. Extrae y categoriza secciones específicas del informe MobSF
2. Analiza cada sección con IA especializada en seguridad móvil
3. Genera un informe consolidado markdown con análisis detallado
"""

import sys
import json
import requests
import time
import re
import pdfplumber
from pathlib import Path
from pypdf import PdfReader
from datetime import datetime
from collections import Counter

# Importar configuración
try:
    from config import PERPLEXITY_API_KEY, MAX_REINTENTOS, PAUSA_ENTRE_CONSULTAS, PAUSA_REINTENTO, LINEAS_CONTENIDO_FILTRADO
    print("✅ Configuración cargada correctamente")
except ImportError:
    print("❌ Error: No se encontró el archivo config.py")
    print("📋 Crea el archivo config.py con tu API key de Perplexity")
    sys.exit(1)

def limpiar_referencias_perplexity(texto):
    """
    Elimina las referencias de Perplexity del texto (ej: [1], [2], [1][3], etc.)
    manteniendo el formato de markdown
    """
    import re
    
    # Patrón para encontrar referencias como [1], [2], [1][3], [1][2][3], etc.
    patron_referencias = r'\[\d+\](?:\[\d+\])*'
    
    # Eliminar todas las referencias
    texto_limpio = re.sub(patron_referencias, '', texto)
    
    # Limpiar espacios extra que puedan quedar, pero conservar saltos de línea
    lineas = texto_limpio.split('\n')
    lineas_procesadas = []
    
    for linea in lineas:
        # Limpiar espacios extra en cada línea
        linea_limpia = re.sub(r'\s+', ' ', linea.strip())
        # Corregir espacios antes de signos de puntuación
        linea_limpia = re.sub(r'\s+\.', '.', linea_limpia)
        linea_limpia = re.sub(r'\s+,', ',', linea_limpia)
        linea_limpia = re.sub(r'\s+;', ';', linea_limpia)
        linea_limpia = re.sub(r'\s+:', ':', linea_limpia)
        
        lineas_procesadas.append(linea_limpia)
    
    # Reconstruir el texto manteniendo la estructura
    return '\n'.join(lineas_procesadas)

def consultar_perplexity(prompt):
    """
    Realiza una consulta a la API de Perplexity usando requests
    """
    url = "https://api.perplexity.ai/chat/completions"

    headers = {
        "Authorization": f"Bearer {PERPLEXITY_API_KEY}",
        "Content-Type": "application/json"
    }

    data = {
        "model": "sonar-pro",
        "messages": [
            {
                "role": "system",
                "content": "Eres un experto en ciberseguridad especializado en análisis estático de aplicaciones móviles usando MobSF (Mobile Security Framework). Tienes conocimiento profundo en vulnerabilidades de Android/iOS, configuraciones de seguridad, permisos de aplicaciones, análisis de certificados y mejores prácticas de desarrollo móvil seguro. Proporciona análisis detallados, precisos y COMPLETOS sin truncar ninguna sección."
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "max_tokens": 8000,
        "temperature": 0.1,
        "top_p": 0.9
    }

    try:
        response = requests.post(url, headers=headers, json=data, timeout=120)
        response.raise_for_status()

        resultado = response.json()
        if 'choices' in resultado and len(resultado['choices']) > 0:
            return resultado['choices'][0]['message']['content']
        else:
            raise Exception("Respuesta inválida de la API")

    except requests.exceptions.Timeout:
        raise Exception("Timeout en la conexión con Perplexity (120s)")
    except requests.exceptions.RequestException as e:
        raise Exception(f"Error de conexión con Perplexity: {e}")
    except json.JSONDecodeError as e:
        raise Exception(f"Error decodificando respuesta JSON: {e}")
    except Exception as e:
        raise Exception(f"Error en consulta Perplexity: {e}")

def extraer_metadata_mobsf(pdf_path):
    """
    Extrae información específica del informe MobSF
    """
    print(f"\n📱 Extrayendo metadata del informe MobSF...")
    
    metadata = {
        'app_name': None,
        'package_name': None,
        'version': None,
        'platform': None,  # Se detectará automáticamente (Android/iOS)
        'fecha_analisis': None,
        'total_paginas': 0,
        'secciones_detectadas': [],
        'niveles_severidad': {},
        'total_hallazgos': 0,
        # Información detallada del archivo
        'file_info': {
            'file_name': None,
            'size': None,
            'md5': None,
            'sha1': None,
            'sha256': None
        },
        # Información detallada de la app
        'app_info': {
            'main_activity': None,  # Android
            'bundle_id': None,      # iOS
            'app_type': None,       # iOS (Swift/Objective-C)
            'target_sdk': None,     # Android
            'min_sdk': None,        # Android
            'max_sdk': None,        # Android
            'sdk_name': None,       # iOS
            'min_os_version': None, # iOS
            'platform_version': None, # iOS
            'supported_platforms': None, # iOS
            'version_name': None,
            'build': None           # iOS
        },
        # Información específica de iOS
        'ios_info': {
            'arch': None,
            'sub_arch': None,
            'bit': None,
            'endian': None,
            'url_schemes': []
        }
    }
    
    try:
        with pdfplumber.open(pdf_path) as pdf:
            metadata['total_paginas'] = len(pdf.pages)
            
            # Extraer información de las primeras páginas
            texto_inicial = ""
            for i in range(min(10, len(pdf.pages))):
                page_text = pdf.pages[i].extract_text()
                if page_text:
                    texto_inicial += page_text + "\n"
            
            # Detectar plataforma (Android o iOS)
            if 'ANDROID STATIC ANALYSIS REPORT' in texto_inicial.upper():
                metadata['platform'] = 'Android'
            elif 'IOS STATIC ANALYSIS REPORT' in texto_inicial.upper():
                metadata['platform'] = 'iOS'
            else:
                # Intentar detectar por extensión de archivo
                if '.apk' in texto_inicial.lower():
                    metadata['platform'] = 'Android'
                elif '.ipa' in texto_inicial.lower():
                    metadata['platform'] = 'iOS'
                else:
                    metadata['platform'] = 'Unknown'
            
            # Extraer FILE INFORMATION (maneja texto con caracteres duplicados)
            file_name_match = re.search(r'F+i+l+e+\s+N+a+m+e+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
            if file_name_match:
                metadata['file_info']['file_name'] = file_name_match.group(1).strip()
            
            size_match = re.search(r'S+i+z+e+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
            if size_match:
                metadata['file_info']['size'] = size_match.group(1).strip()
            
            md5_match = re.search(r'M+D+5+:+\s*([a-fA-F0-9]{32})', texto_inicial, re.IGNORECASE)
            if md5_match:
                metadata['file_info']['md5'] = md5_match.group(1).strip()
            
            sha1_match = re.search(r'S+H+A+1+:+\s*([a-fA-F0-9]{40})', texto_inicial, re.IGNORECASE)
            if sha1_match:
                metadata['file_info']['sha1'] = sha1_match.group(1).strip()
            
            sha256_match = re.search(r'S+H+A+2+5+6+:+\s*([a-fA-F0-9]{64})', texto_inicial, re.IGNORECASE)
            if sha256_match:
                metadata['file_info']['sha256'] = sha256_match.group(1).strip()
            
            # Extraer APP INFORMATION común
            app_name_match = re.search(r'A+p+p+\s+N+a+m+e+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
            if app_name_match:
                metadata['app_name'] = app_name_match.group(1).strip()
            
            # Información específica por plataforma
            if metadata['platform'] == 'Android':
                # Información específica de Android
                package_match = re.search(r'P+a+c+k+a+g+e+\s+N+a+m+e+:+\s*([a-zA-Z0-9_.]+)', texto_inicial, re.IGNORECASE)
                if package_match:
                    metadata['package_name'] = package_match.group(1).strip()
                
                main_activity_match = re.search(r'M+a+i+n+\s+A+c+t+i+v+i+t+y+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if main_activity_match:
                    metadata['app_info']['main_activity'] = main_activity_match.group(1).strip()
                
                target_sdk_match = re.search(r'T+a+r+g+e+t+\s+S+D+K+:+\s*(\d+)', texto_inicial, re.IGNORECASE)
                if target_sdk_match:
                    metadata['app_info']['target_sdk'] = target_sdk_match.group(1).strip()
                
                min_sdk_match = re.search(r'M+i+n+\s+S+D+K+:+\s*(\d+)', texto_inicial, re.IGNORECASE)
                if min_sdk_match:
                    metadata['app_info']['min_sdk'] = min_sdk_match.group(1).strip()
                
                max_sdk_match = re.search(r'M+a+x+\s+S+D+K+:+\s*([^\n\r]*)', texto_inicial, re.IGNORECASE)
                if max_sdk_match:
                    max_sdk_value = max_sdk_match.group(1).strip()
                    metadata['app_info']['max_sdk'] = max_sdk_value if max_sdk_value else 'No especificado'
                
                version_name_match = re.search(r'A+n+d+r+o+i+d+\s+V+e+r+s+i+o+n+\s+N+a+m+e+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if version_name_match:
                    metadata['app_info']['version_name'] = version_name_match.group(1).strip()
                    metadata['version'] = version_name_match.group(1).strip()
            
            elif metadata['platform'] == 'iOS':
                # Información específica de iOS
                bundle_id_match = re.search(r'I+d+e+n+t+i+f+i+e+r+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if bundle_id_match:
                    metadata['package_name'] = bundle_id_match.group(1).strip()
                    metadata['app_info']['bundle_id'] = bundle_id_match.group(1).strip()
                
                app_type_match = re.search(r'A+p+p+\s+T+y+p+e+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if app_type_match:
                    metadata['app_info']['app_type'] = app_type_match.group(1).strip()
                
                sdk_name_match = re.search(r'S+D+K+\s+N+a+m+e+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if sdk_name_match:
                    metadata['app_info']['sdk_name'] = sdk_name_match.group(1).strip()
                
                version_match = re.search(r'V+e+r+s+i+o+n+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if version_match:
                    metadata['version'] = version_match.group(1).strip()
                    metadata['app_info']['version_name'] = version_match.group(1).strip()
                
                build_match = re.search(r'B+u+i+l+d+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if build_match:
                    metadata['app_info']['build'] = build_match.group(1).strip()
                
                platform_version_match = re.search(r'P+l+a+t+f+o+r+m+\s+V+e+r+s+i+o+n+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if platform_version_match:
                    metadata['app_info']['platform_version'] = platform_version_match.group(1).strip()
                
                min_os_match = re.search(r'M+i+n+\s+O+S+\s+V+e+r+s+i+o+n+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if min_os_match:
                    metadata['app_info']['min_os_version'] = min_os_match.group(1).strip()
                
                supported_platforms_match = re.search(r'S+u+p+p+o+r+t+e+d+\s+P+l+a+t+f+o+r+m+s+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if supported_platforms_match:
                    metadata['app_info']['supported_platforms'] = supported_platforms_match.group(1).strip()
                
                # Extraer información binaria específica de iOS
                arch_match = re.search(r'A+r+c+h+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if arch_match:
                    metadata['ios_info']['arch'] = arch_match.group(1).strip()
                
                bit_match = re.search(r'B+i+t+:+\s*([^\n\r]+)', texto_inicial, re.IGNORECASE)
                if bit_match:
                    metadata['ios_info']['bit'] = bit_match.group(1).strip()
            
            # Buscar versión alternativa si no se encontró la anterior
            if not metadata['version']:
                version_match = re.search(r'Version.*?:\s*([^\n]+)', texto_inicial, re.IGNORECASE)
                if version_match:
                    metadata['version'] = version_match.group(1).strip()
            
            # Detectar secciones del informe MobSF (Android e iOS)
            secciones_android = [
                'ANDROID STATIC ANALYSIS REPORT',
                'FINDINGS SEVERITY',
                'FILE INFORMATION', 
                'APP INFORMATION',
                'APP COMPONENTS',
                'CERTIFICATE INFORMATION',
                'APPLICATION PERMISSIONS',
                'APKID ANALYSIS',
                'BROWSABLE ACTIVITIES',
                'NETWORK SECURITY',
                'CERTIFICATE ANALYSIS',
                'MANIFEST ANALYSIS',
                'FINDINGS DETAILS'
            ]
            
            secciones_ios = [
                'IOS STATIC ANALYSIS REPORT',
                'FINDINGS SEVERITY',
                'FILE INFORMATION',
                'APP INFORMATION', 
                'BINARY INFORMATION',
                'CUSTOM URL SCHEMES',
                'APPLICATION PERMISSIONS',
                'APP TRANSPORT SECURITY',
                'IPA BINARY CODE ANALYSIS',
                'PLIST ANALYSIS',
                'ENTITLEMENTS',
                'PROVISIONING PROFILE',
                'CODE SIGNING',
                'KEYCHAIN ACCESS',
                'INFO PLIST',
                'FINDINGS DETAILS'
            ]
            
            # Usar las secciones apropiadas según la plataforma
            secciones_a_detectar = secciones_ios if metadata['platform'] == 'iOS' else secciones_android
            
            for seccion in secciones_a_detectar:
                if seccion in texto_inicial.upper():
                    metadata['secciones_detectadas'].append(seccion)
            
            # Buscar información de severidad
            severity_patterns = [
                r'HIGH:\s*(\d+)',
                r'MEDIUM:\s*(\d+)', 
                r'LOW:\s*(\d+)',
                r'WARNING:\s*(\d+)',
                r'INFO:\s*(\d+)'
            ]
            
            for pattern in severity_patterns:
                matches = re.findall(pattern, texto_inicial, re.IGNORECASE)
                if matches:
                    severity_name = pattern.split(':')[0].replace(r'\s*(\d+)', '').replace('\\', '')
                    metadata['niveles_severidad'][severity_name] = int(matches[0])
            
            # Calcular total de hallazgos
            metadata['total_hallazgos'] = sum(metadata['niveles_severidad'].values())
            
    except Exception as e:
        print(f"⚠️ Error extrayendo metadata: {e}")
    
    return metadata

def dividir_informe_por_secciones(pdf_path, metadata):
    """
    Divide el informe MobSF por secciones principales para análisis individual
    """
    print(f"\n🔪 Dividiendo informe por secciones...")
    
    secciones_extraidas = {}
    
    try:
        with pdfplumber.open(pdf_path) as pdf:
            texto_completo = ""
            pagina_actual = 1
            
            for page in pdf.pages:
                page_text = page.extract_text()
                if page_text:
                    texto_completo += f"\n--- PÁGINA {pagina_actual} ---\n" + page_text
                    pagina_actual += 1
            
            # Definir secciones según la plataforma
            if metadata.get('platform') == 'iOS':
                secciones_principales = {
                    'RESUMEN_GENERAL': ['IOS STATIC ANALYSIS REPORT', 'FINDINGS SEVERITY'],
                    'INFORMACION_APP': ['FILE INFORMATION', 'APP INFORMATION'],
                    'INFORMACION_BINARIA': ['BINARY INFORMATION'],
                    'ESQUEMAS_URL': ['CUSTOM URL SCHEMES'],
                    'PERMISOS_SEGURIDAD': ['APPLICATION PERMISSIONS'],
                    'SEGURIDAD_TRANSPORTE': ['APP TRANSPORT SECURITY'],
                    'ANALISIS_BINARIO': ['IPA BINARY CODE ANALYSIS'],
                    'ANALISIS_PLIST': ['PLIST ANALYSIS'],
                    'ENTITLEMENTS': ['ENTITLEMENTS'],
                    'PERFIL_PROVISION': ['PROVISIONING PROFILE'],
                    'FIRMA_CODIGO': ['CODE SIGNING'],
                    'ACCESO_KEYCHAIN': ['KEYCHAIN ACCESS'],
                    'INFO_PLIST': ['INFO PLIST'],
                    'DETALLES_VULNERABILIDADES': ['FINDINGS DETAILS']
                }
            else:  # Android
                secciones_principales = {
                    'RESUMEN_GENERAL': ['ANDROID STATIC ANALYSIS REPORT', 'FINDINGS SEVERITY'],
                    'INFORMACION_APP': ['FILE INFORMATION', 'APP INFORMATION', 'APP COMPONENTS'],
                    'SEGURIDAD_CERTIFICADOS': ['CERTIFICATE INFORMATION', 'CERTIFICATE ANALYSIS'],
                    'PERMISOS_SEGURIDAD': ['APPLICATION PERMISSIONS', 'APKID ANALYSIS'],
                    'CONFIGURACION_RED': ['NETWORK SECURITY', 'BROWSABLE ACTIVITIES'],
                    'ANALISIS_MANIFIESTO': ['MANIFEST ANALYSIS'],
                    'DETALLES_VULNERABILIDADES': ['FINDINGS DETAILS']
                }
            
            # Extraer contenido por sección
            for seccion_key, marcadores in secciones_principales.items():
                contenido_seccion = []
                
                for marcador in marcadores:
                    # Buscar el marcador en el texto y extraer contenido relevante
                    patron = re.compile(f'{re.escape(marcador)}.*?(?=(?:{"|".join(re.escape(m) for m in sum(secciones_principales.values(), []) if m != marcador)})|$)', 
                                      re.DOTALL | re.IGNORECASE)
                    
                    matches = patron.findall(texto_completo)
                    for match in matches:
                        # Limpiar y filtrar contenido relevante
                        lineas = match.split('\n')
                        lineas_filtradas = []
                        
                        for linea in lineas[:200]:  # Limitar para evitar contenido excesivo
                            linea_limpia = linea.strip()
                            if len(linea_limpia) > 3 and not linea_limpia.startswith('---'):
                                lineas_filtradas.append(linea_limpia)
                        
                        contenido_seccion.extend(lineas_filtradas)
                
                if contenido_seccion:
                    # Unir contenido y limitar tamaño
                    contenido_final = '\n'.join(contenido_seccion[:LINEAS_CONTENIDO_FILTRADO])
                    secciones_extraidas[seccion_key] = contenido_final
                    print(f"✅ Sección {seccion_key}: {len(contenido_final):,} caracteres")
                else:
                    print(f"⚠️ No se encontró contenido para sección: {seccion_key}")
            
    except Exception as e:
        print(f"❌ Error dividiendo por secciones: {e}")
        return {}
    
    return secciones_extraidas

def validar_completitud_analisis_mobsf(analisis, seccion_nombre):
    """
    Valida que el análisis de la sección MobSF esté completo
    """
    print(f"🔍 Validando completitud del análisis para {seccion_nombre}...")

    errores = []

    # Verificar secciones mínimas esperadas
    secciones_requeridas = [
        "### Análisis de Seguridad",
        "### Hallazgos Principales", 
        "### Recomendaciones"
    ]
    
    for seccion in secciones_requeridas:
        if seccion not in analisis:
            errores.append(f"Falta sección '{seccion}'")

    # Verificar patrones de truncamiento específicos para móvil
    patrones_truncados = [
        r"\.\.\.$",
        r"vulner$",
        r"configura$", 
        r"implement$",
        r"recomend$",
        r"actualiz$",
        r"segur$",
        r"aplicaci$",
        r"permis$"
    ]

    texto_final = analisis.strip()
    if not texto_final.endswith(('.', ':', '**', '`', '---', '- [ ]')):
        for patron in patrones_truncados:
            if re.search(patron, texto_final, re.MULTILINE):
                errores.append(f"Respuesta parece truncada (termina con patrón: {patron})")
                break

    # Verificar longitud mínima
    if len(analisis) < 1000:
        errores.append(f"El análisis es demasiado corto ({len(analisis)} caracteres, mínimo 1000)")

    if errores:
        print(f"⚠️ Errores encontrados en análisis de {seccion_nombre}:")
        for error in errores:
            print(f"   - {error}")
        return False, errores

    print(f"✅ Análisis de {seccion_nombre} validado correctamente")
    return True, []

def analizar_seccion_con_perplexity(seccion_nombre, contenido_seccion, metadata):
    """
    Analiza una sección específica del informe MobSF con IA especializada
    """
    print(f"\n🤖 Analizando sección {seccion_nombre} con IA...")

    # Prompts especializados por sección
    prompts_especializados = {
        'RESUMEN_GENERAL': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF que contiene el resumen general y niveles de severidad.

CONTEXTO DE LA APLICACIÓN:
- Aplicación: {metadata.get('app_name', 'No identificado')}
- Package: {metadata.get('package_name', 'No identificado')} 
- Plataforma: {metadata.get('platform', 'Android')}
- Total de hallazgos: {metadata.get('total_hallazgos', 0)}

ESTRUCTURA OBLIGATORIA:

## Resumen Ejecutivo del Análisis Estático

### Análisis de Seguridad
[Evaluación general del estado de seguridad de la aplicación móvil]

### Hallazgos Principales  
[Distribución y análisis de severidades: HIGH, MEDIUM, LOW, WARNING, INFO]

### Recomendaciones
[Prioridades de remediación específicas para aplicaciones móviles - usar tercera persona]

IMPORTANTE: Proporciona análisis específico para aplicaciones móviles, no genérico. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'INFORMACION_APP': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre información de la aplicación y componentes.

CONTEXTO DE LA APLICACIÓN:
- Aplicación: {metadata.get('app_name', 'No identificado')}
- Package: {metadata.get('package_name', 'No identificado')}

ESTRUCTURA OBLIGATORIA:

## Información y Componentes de la Aplicación

### Análisis de Seguridad
[Análisis de la información básica de la app, versiones, componentes expuestos]

### Hallazgos Principales
[Componentes críticos, exportados, actividades, servicios, receivers]

### Recomendaciones  
[Mejores prácticas para configuración segura de componentes móviles - usar tercera persona]

IMPORTANTE: Enfócate en componentes Android específicos y su configuración de seguridad. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'SEGURIDAD_CERTIFICADOS': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre certificados y firma de la aplicación.

ESTRUCTURA OBLIGATORIA:

## Análisis de Certificados y Firma Digital

### Análisis de Seguridad
[Estado de los certificados, validez, algoritmos de firma, cadena de confianza]

### Hallazgos Principales
[Problemas con certificados, algoritmos débiles, configuraciones inseguras]

### Recomendaciones
[Mejoras en la gestión de certificados y firma de aplicaciones móviles - usar tercera persona]

IMPORTANTE: Enfócate en seguridad específica de certificados móviles y APK signing. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'PERMISOS_SEGURIDAD': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre permisos de la aplicación y análisis APKID.

ESTRUCTURA OBLIGATORIA:

## Análisis de Permisos y Seguridad de APK

### Análisis de Seguridad  
[Evaluación de permisos solicitados, peligrosos, justificación de uso]

### Hallazgos Principales
[Permisos excesivos, peligrosos, mal configurados, análisis APKID]

### Recomendaciones
[Principio de menor privilegio, gestión segura de permisos móviles - usar tercera persona]

IMPORTANTE: Analiza permisos específicos de Android y su impacto en la privacidad. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'CONFIGURACION_RED': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre configuración de red y actividades navegables.

ESTRUCTURA OBLIGATORIA:

## Configuración de Red y Seguridad de Comunicaciones

### Análisis de Seguridad
[Network Security Config, TLS, deep links, actividades expuestas]

### Hallazgos Principales  
[Problemas de configuración de red, deep links inseguros, comunicaciones no cifradas]

### Recomendaciones
[Configuración segura de red para aplicaciones móviles, protección de deep links - usar tercera persona]

IMPORTANTE: Enfócate en seguridad de comunicaciones móviles y Network Security Config. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'ANALISIS_MANIFIESTO': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre el análisis del AndroidManifest.xml.

ESTRUCTURA OBLIGATORIA:

## Análisis del AndroidManifest.xml

### Análisis de Seguridad
[Configuraciones de seguridad en el manifiesto, flags importantes, configuraciones]

### Hallazgos Principales
[Problemas de configuración, flags inseguros, exposición innecesaria]

### Recomendaciones  
[Mejores prácticas para configuración segura del manifiesto Android - usar tercera persona]

IMPORTANTE: Analiza configuraciones específicas del AndroidManifest.xml y su impacto en seguridad. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'DETALLES_VULNERABILIDADES': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF con los detalles específicos de vulnerabilidades encontradas.

ESTRUCTURA OBLIGATORIA:

## Detalles de Vulnerabilidades y Hallazgos

### Análisis de Seguridad
[Análisis detallado de vulnerabilidades específicas encontradas]

### Hallazgos Principales
[Vulnerabilidades críticas, altas, medias con descripción específica]

### Recomendaciones
[Pasos específicos de remediación para cada tipo de vulnerabilidad móvil - usar tercera persona]

IMPORTANTE: Proporciona análisis técnico específico para cada vulnerabilidad encontrada. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        # Prompts específicos para iOS
        'INFORMACION_BINARIA': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre información binaria de la aplicación iOS.

CONTEXTO DE LA APLICACIÓN:
- Aplicación: {metadata.get('app_name', 'No identificado')}
- Bundle ID: {metadata.get('package_name', 'No identificado')}
- Plataforma: iOS

ESTRUCTURA OBLIGATORIA:

## Información Binaria de la Aplicación iOS

### Análisis de Seguridad
[Análisis de arquitectura, tipo de binario, configuraciones de compilación]

### Hallazgos Principales
[Arquitectura del procesador, configuraciones de seguridad, flags de compilación]

### Recomendaciones
[Mejores prácticas para configuración segura de binarios iOS - usar tercera persona]

IMPORTANTE: Enfócate en aspectos específicos de seguridad de binarios iOS. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'ESQUEMAS_URL': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre esquemas de URL personalizados.

ESTRUCTURA OBLIGATORIA:

## Esquemas de URL Personalizados

### Análisis de Seguridad
[Análisis de esquemas URL registrados, validación de entrada, riesgos de deep linking]

### Hallazgos Principales
[Esquemas URL expuestos, validación insuficiente, potenciales vectores de ataque]

### Recomendaciones
[Configuración segura de esquemas URL en iOS - usar tercera persona]

IMPORTANTE: Enfócate en riesgos de seguridad de deep linking y URL schemes. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'SEGURIDAD_TRANSPORTE': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre App Transport Security (ATS).

ESTRUCTURA OBLIGATORIA:

## App Transport Security (ATS)

### Análisis de Seguridad
[Configuración de ATS, excepciones, políticas de comunicación segura]

### Hallazgos Principales
[Configuraciones ATS inseguras, excepciones peligrosas, comunicaciones no cifradas]

### Recomendaciones
[Configuración segura de ATS para iOS - usar tercera persona]

IMPORTANTE: Enfócate en configuraciones específicas de ATS y seguridad de comunicaciones. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'ANALISIS_BINARIO': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre análisis de código binario IPA.

ESTRUCTURA OBLIGATORIA:

## Análisis de Código Binario IPA

### Análisis de Seguridad
[Análisis estático del binario, detección de patrones inseguros, configuraciones]

### Hallazgos Principales
[Patrones de código inseguros, configuraciones problemáticas, vulnerabilidades detectadas]

### Recomendaciones
[Mejores prácticas para desarrollo seguro en iOS - usar tercera persona]

IMPORTANTE: Enfócate en análisis específico de código binario iOS. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'ANALISIS_PLIST': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre análisis de archivos PLIST.

ESTRUCTURA OBLIGATORIA:

## Análisis de Archivos PLIST

### Análisis de Seguridad
[Configuraciones en archivos PLIST, permisos, capacidades, configuraciones de seguridad]

### Hallazgos Principales
[Configuraciones inseguras, permisos excesivos, configuraciones problemáticas]

### Recomendaciones
[Configuración segura de archivos PLIST en iOS - usar tercera persona]

IMPORTANTE: Enfócate en configuraciones específicas de PLIST y su impacto en seguridad. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'ENTITLEMENTS': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre entitlements de la aplicación.

ESTRUCTURA OBLIGATORIA:

## Entitlements de la Aplicación

### Análisis de Seguridad
[Análisis de entitlements configurados, permisos especiales, capacidades habilitadas]

### Hallazgos Principales
[Entitlements innecesarios, permisos elevados, configuraciones riesgosas]

### Recomendaciones
[Configuración mínima y segura de entitlements - usar tercera persona]

IMPORTANTE: Enfócate en el principio de mínimo privilegio para entitlements. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'PERFIL_PROVISION': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre el perfil de provisioning.

ESTRUCTURA OBLIGATORIA:

## Perfil de Provisioning

### Análisis de Seguridad
[Análisis del perfil de provisioning, validez, configuraciones, certificados]

### Hallazgos Principales
[Estado del perfil, configuraciones de distribución, problemas de validez]

### Recomendaciones
[Mejores prácticas para gestión de perfiles de provisioning - usar tercera persona]

IMPORTANTE: Enfócate en seguridad de distribución y gestión de perfiles. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'FIRMA_CODIGO': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre firma de código.

ESTRUCTURA OBLIGATORIA:

## Firma de Código

### Análisis de Seguridad
[Análisis de la firma digital, validez del certificado, integridad]

### Hallazgos Principales
[Estado de la firma, problemas de validez, configuraciones de certificado]

### Recomendaciones
[Mejores prácticas para firma segura de código iOS - usar tercera persona]

IMPORTANTE: Enfócate en integridad y autenticidad del código. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'ACCESO_KEYCHAIN': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre acceso al Keychain.

ESTRUCTURA OBLIGATORIA:

## Acceso al Keychain

### Análisis de Seguridad
[Análisis de configuraciones de Keychain, grupos de acceso, políticas de seguridad]

### Hallazgos Principales
[Configuraciones de Keychain, grupos de acceso, políticas de protección]

### Recomendaciones
[Uso seguro del Keychain en iOS - usar tercera persona]

IMPORTANTE: Enfócate en protección de datos sensibles en el Keychain. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""",

        'INFO_PLIST': f"""
Analiza COMPLETAMENTE esta sección del informe MobSF sobre el archivo Info.plist.

ESTRUCTURA OBLIGATORIA:

## Archivo Info.plist

### Análisis de Seguridad
[Análisis de configuraciones en Info.plist, permisos, metadatos, configuraciones de seguridad]

### Hallazgos Principales
[Configuraciones problemáticas, información sensible expuesta, permisos innecesarios]

### Recomendaciones
[Configuración segura del Info.plist - usar tercera persona]

IMPORTANTE: Enfócate en configuraciones de seguridad específicas del Info.plist. TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
"""
    }

    # Obtener prompt especializado o usar genérico
    prompt_base = prompts_especializados.get(seccion_nombre, f"""
Analiza COMPLETAMENTE esta sección del informe MobSF: {seccion_nombre}

ESTRUCTURA OBLIGATORIA:

## {seccion_nombre.replace('_', ' ').title()}

### Análisis de Seguridad
[Análisis específico de esta sección]

### Hallazgos Principales
[Principales hallazgos y problemas identificados]

### Recomendaciones
[Recomendaciones específicas para esta sección - usar tercera persona]

IMPORTANTE: TODAS las recomendaciones deben estar escritas en tercera persona (ej: "Se recomienda...", "Es necesario...", "La organización debe...").
""")

    prompt_completo = f"""{prompt_base}

INSTRUCCIONES CRÍTICAS:
1. DEBES completar TODAS las secciones sin excepción
2. Enfócate en seguridad móvil y análisis estático específico
3. NO uses "..." ni truncues ningún contenido  
4. Cada sección DEBE tener contenido sustancial (mínimo 150 palabras)
5. Proporciona análisis técnico específico para aplicaciones móviles
6. TODAS las recomendaciones deben estar escritas en TERCERA PERSONA (ej: "Se recomienda...", "Es necesario...", "La organización debe...", "Se sugiere...")

Contenido de la sección a analizar:
{contenido_seccion}
"""

    # Sistema de reintentos
    for intento in range(MAX_REINTENTOS):
        print(f"🔄 Intento {intento + 1}/{MAX_REINTENTOS}")

        try:
            analisis = consultar_perplexity(prompt_completo)
            
            # Limpiar referencias de Perplexity
            analisis = limpiar_referencias_perplexity(analisis)
            
            # Validar completitud
            es_valido, errores = validar_completitud_analisis_mobsf(analisis, seccion_nombre)
            
            if es_valido:
                print(f"✅ Análisis de {seccion_nombre} completado correctamente")
                time.sleep(PAUSA_ENTRE_CONSULTAS)
                return analisis
            else:
                print(f"⚠️ Análisis incompleto en intento {intento + 1}")
                if intento < MAX_REINTENTOS - 1:
                    print(f"⏳ Reintentando en {PAUSA_REINTENTO} segundos...")
                    time.sleep(PAUSA_REINTENTO)

        except Exception as e:
            print(f"❌ Error en intento {intento + 1}: {e}")
            if intento < MAX_REINTENTOS - 1:
                print(f"⏳ Reintentando en {PAUSA_REINTENTO} segundos...")
                time.sleep(PAUSA_REINTENTO)

    # Si llegamos aquí, todos los intentos fallaron
    print(f"❌ No se pudo completar análisis de {seccion_nombre} después de {MAX_REINTENTOS} intentos")
    return f"## {seccion_nombre.replace('_', ' ').title()}\n\n❌ Error: No se pudo completar el análisis de esta sección\n"

def generar_informe_consolidado_mobsf(pdf_path, metadata, analisis_secciones):
    """
    Genera el informe consolidado especializado para MobSF
    """
    print(f"\n📋 Generando informe consolidado MobSF...")

    fecha_actual = datetime.now().strftime("%d de %B de %Y")
    hora_actual = datetime.now().strftime("%H:%M")
    app_name_safe = (metadata.get('app_name') or 'unknown').replace(' ', '_').replace('.', '_')
    nombre_informe = f"informe_mobsf_{app_name_safe}_{datetime.now().strftime('%Y%m%d_%H%M')}.md"

    # Calcular métricas
    total_secciones = len(analisis_secciones)
    secciones_exitosas = sum(1 for analisis in analisis_secciones.values() if "❌ Error:" not in analisis)
    porcentaje_exito = (secciones_exitosas / total_secciones * 100) if total_secciones > 0 else 0

    # Construir informe completo
    contenido_informe = f"""# Informe de Análisis Estático de Seguridad Móvil (MobSF)

**Aplicación:** `{metadata.get('app_name', 'No identificado')}`
**Package Name:** `{metadata.get('package_name', 'No identificado')}`
**Versión:** `{metadata.get('version', 'No identificado')}`
**Plataforma:** {metadata.get('platform', 'Unknown')}
**Archivo original:** `{Path(pdf_path).name}`
**Fecha de análisis:** {fecha_actual}
**Generado:** {fecha_actual} a las {hora_actual}

---

## Información del Archivo {'IPA' if metadata.get('platform') == 'iOS' else 'APK'}

**FILE INFORMATION:**
- **Nombre del archivo:** `{metadata.get('file_info', {}).get('file_name', 'No disponible')}`
- **Tamaño:** `{metadata.get('file_info', {}).get('size', 'No disponible')}`
- **MD5:** `{metadata.get('file_info', {}).get('md5', 'No disponible')}`
- **SHA1:** `{metadata.get('file_info', {}).get('sha1', 'No disponible')}`
- **SHA256:** `{metadata.get('file_info', {}).get('sha256', 'No disponible')}`

**APP INFORMATION:**
- **Nombre de la aplicación:** `{metadata.get('app_name', 'No disponible')}`
- **{'Bundle ID' if metadata.get('platform') == 'iOS' else 'Package Name'}:** `{metadata.get('package_name', 'No disponible')}`"""
    
    # Agregar información específica por plataforma
    if metadata.get('platform') == 'iOS':
        contenido_informe += f"""
- **Tipo de aplicación:** `{metadata.get('app_info', {}).get('app_type', 'No disponible')}`
- **SDK Name:** `{metadata.get('app_info', {}).get('sdk_name', 'No disponible')}`
- **Build:** `{metadata.get('app_info', {}).get('build', 'No disponible')}`
- **Platform Version:** `{metadata.get('app_info', {}).get('platform_version', 'No disponible')}`
- **Min OS Version:** `{metadata.get('app_info', {}).get('min_os_version', 'No disponible')}`
- **Supported Platforms:** `{metadata.get('app_info', {}).get('supported_platforms', 'No disponible')}`"""
        
        # Agregar información binaria si está disponible
        if metadata.get('ios_info', {}).get('arch'):
            contenido_informe += f"""

**BINARY INFORMATION:**
- **Arquitectura:** `{metadata.get('ios_info', {}).get('arch', 'No disponible')}`
- **Bits:** `{metadata.get('ios_info', {}).get('bit', 'No disponible')}`"""
    else:
        contenido_informe += f"""
- **Actividad principal:** `{metadata.get('app_info', {}).get('main_activity', 'No disponible')}`
- **Target SDK:** `{metadata.get('app_info', {}).get('target_sdk', 'No disponible')}`
- **Min SDK:** `{metadata.get('app_info', {}).get('min_sdk', 'No disponible')}`
- **Max SDK:** `{metadata.get('app_info', {}).get('max_sdk', 'No disponible')}`
- **Versión de Android:** `{metadata.get('app_info', {}).get('version_name', 'No disponible')}`"""
    
    contenido_informe += f"""

---

## Resumen Ejecutivo

**Control de Calidad del Análisis:**
- ✅ **Secciones procesadas exitosamente**: {secciones_exitosas}/{total_secciones} ({porcentaje_exito:.1f}%)
- 📱 **Herramienta de análisis**: Mobile Security Framework (MobSF)
- 🔍 **Tipo de análisis**: Análisis estático de seguridad móvil
- 📄 **Páginas analizadas**: {metadata.get('total_paginas', 0)}

**Distribución de Hallazgos:**
{chr(10).join([f"- **{nivel}**: {cantidad}" for nivel, cantidad in metadata.get('niveles_severidad', {}).items()])}
- **Total de hallazgos**: {metadata.get('total_hallazgos', 0)}

**Secciones Analizadas:**
{chr(10).join([f"- {seccion.replace('_', ' ').title()}" for seccion in metadata.get('secciones_detectadas', [])])}

---

"""

    # Agregar análisis de cada sección
    if metadata.get('platform') == 'iOS':
        orden_secciones = [
            'RESUMEN_GENERAL',
            'INFORMACION_APP',
            'INFORMACION_BINARIA',
            'ESQUEMAS_URL',
            'PERMISOS_SEGURIDAD',
            'SEGURIDAD_TRANSPORTE',
            'ANALISIS_BINARIO',
            'ANALISIS_PLIST',
            'ENTITLEMENTS',
            'PERFIL_PROVISION',
            'FIRMA_CODIGO',
            'ACCESO_KEYCHAIN',
            'INFO_PLIST',
            'DETALLES_VULNERABILIDADES'
        ]
    else:  # Android
        orden_secciones = [
            'RESUMEN_GENERAL',
            'INFORMACION_APP', 
            'PERMISOS_SEGURIDAD',
            'SEGURIDAD_CERTIFICADOS',
            'CONFIGURACION_RED',
            'ANALISIS_MANIFIESTO',
            'DETALLES_VULNERABILIDADES'
        ]

    for seccion in orden_secciones:
        if seccion in analisis_secciones:
            contenido_informe += f"\n{analisis_secciones[seccion]}\n\n---\n"

    # Agregar resumen final
    contenido_informe += f"""
## Resumen Final del Análisis

### Métricas del Análisis
- **Aplicación analizada**: {metadata.get('app_name', 'No identificado')}
- **Package**: {metadata.get('package_name', 'No identificado')}
- **Total de hallazgos detectados**: {metadata.get('total_hallazgos', 0)}
- **Secciones analizadas**: {total_secciones}
- **Porcentaje de éxito**: {porcentaje_exito:.1f}%

### Próximos Pasos Recomendados

1. **Revisión Prioritaria:**
   - Analizar hallazgos de severidad HIGH y MEDIUM
   - Revisar configuraciones de permisos peligrosos
   - Validar configuración de Network Security

2. **Mejoras de Seguridad:**
   - Implementar mejores prácticas de desarrollo seguro
   - Actualizar componentes y librerías identificadas como vulnerables
   - {'Reforzar configuraciones de ATS y TLS' if metadata.get('platform') == 'iOS' else 'Reforzar configuraciones de certificados y firma'}
   - {'Validar configuración de entitlements y provisioning' if metadata.get('platform') == 'iOS' else 'Validar configuración de Network Security'}

3. **Verificación:**
   - Ejecutar nuevo análisis después de aplicar correcciones
   - Realizar pruebas de penetración dinámicas
   - Documentar todos los cambios realizados

### Recomendaciones Generales para Aplicaciones Móviles

- **Principio de menor privilegio**: Solicitar solo permisos necesarios
- **Cifrado en tránsito**: {'Configurar ATS correctamente' if metadata.get('platform') == 'iOS' else 'Usar TLS 1.2+ para todas las comunicaciones'}
- **Protección de datos**: {'Usar Keychain para datos sensibles' if metadata.get('platform') == 'iOS' else 'Implementar cifrado local para datos sensibles'}
- **Validación de entrada**: Sanitizar todas las entradas del usuario
- **Gestión de sesiones**: Implementar timeouts y revocación segura
- **Actualización continua**: Mantener componentes y dependencias actualizadas"""

    # Agregar recomendaciones específicas por plataforma
    if metadata.get('platform') == 'iOS':
        contenido_informe += """
- **Configuración ATS**: Evitar excepciones innecesarias en App Transport Security
- **Entitlements mínimos**: Configurar solo los entitlements necesarios
- **URL Schemes seguros**: Validar todas las entradas de deep links
- **Firma de código**: Mantener certificados válidos y actualizados
- **Binarios seguros**: Compilar con flags de seguridad habilitados"""
    else:
        contenido_informe += """
- **Network Security Config**: Configurar políticas estrictas de red
- **Manifest seguro**: Evitar exportar componentes innecesariamente
- **Permisos granulares**: Usar permisos runtime cuando sea posible
- **ProGuard/R8**: Ofuscar código y remover código no utilizado
- **App Signing**: Usar App Bundle y firma v2/v3"""
    
    # Finalizar informe
    contenido_informe += f"""

---

*Informe generado automáticamente el {fecha_actual} usando análisis de IA especializada en seguridad móvil*
*Basado en informe MobSF - Mobile Security Framework*
"""

    # Guardar informe
    try:
        with open(nombre_informe, 'w', encoding='utf-8') as f:
            f.write(contenido_informe)

        print(f"\n✅ Informe MobSF generado: {nombre_informe}")
        print(f"📊 Estadísticas finales:")
        print(f"   - Aplicación: {metadata.get('app_name', 'No identificado')}")
        print(f"   - Total hallazgos: {metadata.get('total_hallazgos', 0)}")
        print(f"   - Secciones procesadas: {secciones_exitosas}/{total_secciones}")
        print(f"   - Éxito del análisis: {porcentaje_exito:.1f}%")
        print(f"   - Tamaño del informe: {len(contenido_informe):,} caracteres")
        
        return nombre_informe

    except Exception as e:
        print(f"❌ Error guardando informe: {e}")
        return None

def main():
    """
    Función principal que ejecuta todo el proceso para análisis MobSF
    """
    # Verificar argumentos
    if len(sys.argv) < 2:
        print("❌ Debe especificar el archivo PDF a procesar.")
        print("📋 Uso: python procesaInformeMobSF.py <archivo_mobsf.pdf>")
        return

    pdf_path = sys.argv[1]

    if not Path(pdf_path).exists():
        print(f"❌ Archivo no encontrado: {pdf_path}")
        print("📋 Uso: python procesaInformeMobSF.py <archivo_mobsf.pdf>")
        return

    print("🚀 PROCESADOR DE INFORMES MOBSF (MOBILE SECURITY FRAMEWORK)")
    print("=" * 70)
    print(f"📁 Archivo: {pdf_path}")
    print(f"⏰ Inicio: {datetime.now().strftime('%H:%M:%S')}")
    print("📱 Especializado en análisis estático de aplicaciones móviles")

    # Fase 1: Extraer metadata
    print(f"\n{'='*20} FASE 1: EXTRACCIÓN DE METADATA {'='*20}")
    metadata = extraer_metadata_mobsf(pdf_path)
    
    if not metadata.get('app_name'):
        print("⚠️ No se pudo identificar claramente la aplicación, continuando...")

    print(f"📱 Aplicación: {metadata.get('app_name', 'No identificado')}")
    print(f"📦 Package: {metadata.get('package_name', 'No identificado')}")
    print(f"🏷️ Versión: {metadata.get('version', 'No identificado')}")
    print(f"📊 Total de hallazgos: {metadata.get('total_hallazgos', 0)}")
    print(f"🔍 Secciones detectadas: {len(metadata.get('secciones_detectadas', []))}")
    
    # Mostrar información detallada del archivo
    print(f"\n📄 INFORMACIÓN DEL ARCHIVO:")
    print(f"   - Archivo: {metadata.get('file_info', {}).get('file_name', 'No disponible')}")
    print(f"   - Tamaño: {metadata.get('file_info', {}).get('size', 'No disponible')}")
    print(f"   - MD5: {metadata.get('file_info', {}).get('md5', 'No disponible')}")
    
    print(f"\n📱 INFORMACIÓN DE LA APLICACIÓN:")
    print(f"   - Actividad principal: {metadata.get('app_info', {}).get('main_activity', 'No disponible')}")
    print(f"   - Target SDK: {metadata.get('app_info', {}).get('target_sdk', 'No disponible')}")
    print(f"   - Min SDK: {metadata.get('app_info', {}).get('min_sdk', 'No disponible')}")
    print(f"   - Versión Android: {metadata.get('app_info', {}).get('version_name', 'No disponible')}")

    # Fase 2: Dividir por secciones
    print(f"\n{'='*20} FASE 2: DIVISIÓN POR SECCIONES {'='*20}")
    secciones_extraidas = dividir_informe_por_secciones(pdf_path, metadata)
    
    if not secciones_extraidas:
        print("❌ No se pudieron extraer secciones del informe")
        return

    print(f"📋 Secciones extraídas para análisis: {len(secciones_extraidas)}")

    # Fase 3: Análisis con IA
    print(f"\n{'='*20} FASE 3: ANÁLISIS CON IA ESPECIALIZADA {'='*20}")
    print("⚠️ Esta fase tomará varios minutos...")
    print("🕒 Tiempo estimado: ~3-5 minutos por sección")

    analisis_secciones = {}
    
    for i, (seccion_nombre, contenido_seccion) in enumerate(secciones_extraidas.items(), 1):
        print(f"\n🔄 Procesando sección {i}/{len(secciones_extraidas)}: {seccion_nombre}")
        
        analisis = analizar_seccion_con_perplexity(seccion_nombre, contenido_seccion, metadata)
        analisis_secciones[seccion_nombre] = analisis

    # Fase 4: Generar informe final
    print(f"\n{'='*20} FASE 4: INFORME CONSOLIDADO {'='*20}")
    informe_final = generar_informe_consolidado_mobsf(pdf_path, metadata, analisis_secciones)

    if informe_final:
        print(f"\n🎉 ¡PROCESO COMPLETADO EXITOSAMENTE!")
        print(f"⏰ Finalizado: {datetime.now().strftime('%H:%M:%S')}")
        print(f"📄 Informe final: {informe_final}")
        print("\n📋 El informe incluye:")
        print("   ✅ Análisis especializado en seguridad móvil")
        print("   ✅ Evaluación de permisos y componentes Android")
        print("   ✅ Análisis de certificados y firma digital")
        print("   ✅ Configuración de seguridad de red")
        print("   ✅ Recomendaciones específicas para aplicaciones móviles")
    else:
        print("\n❌ No se pudo completar el proceso")

if __name__ == "__main__":
    main()
