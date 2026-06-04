#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
0event - Aplicación combinada para PythonAnywhere
Incluye: Bot de Vulnerabilidades (@Zeroeventbot) + Bot de Monitoreo (@0eventMon) + Bot LaroAI (@LaroAIbot)
"""

from flask import Flask, request as flask_request, jsonify
import requests
import json
import os
import logging
import socket
import ssl
import time
import uuid
from urllib.parse import urlparse
from datetime import datetime, timedelta

# Configuración de logging
logging.basicConfig(
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    level=logging.INFO
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# =============================================
# CONFIGURACIÓN GENERAL
# =============================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEBHOOK_BASE_URL = "https://laroweb3.pythonanywhere.com"

# --- Bot 1: Vulnerability Scanner ---
VULN_TOKEN = "7900446258:AAGK1nu7bRle-lYGefvFI5jK-Ya_fye904k"
VULN_API = f"https://api.telegram.org/bot{VULN_TOKEN}"

# --- Bot 2: Monitor ---
MON_TOKEN = "8543129582:AAE1Nf-OGqSNhzGNb5wTEqsFhqMKX-UC4qw"
MON_API = f"https://api.telegram.org/bot{MON_TOKEN}"

# --- Bot 3: LaroAI ---
LARO_TOKEN = "8532525825:AAF4XcW-Niz9F_rPB9co6wIa3Lr9zh4BkG0"
LARO_API = f"https://api.telegram.org/bot{LARO_TOKEN}"
LARO_BRANDING = "🤖 LaroAI - Asistente Inteligente\n\n"
MON_BRANDING = "🛡️ 0eventMon - Monitor Enterprise\n\n"

# Archivos de datos para LaroAI
LARO_SITES_FILE = os.path.join(BASE_DIR, 'laro_sites.json')
LARO_CONFIG_FILE = os.path.join(BASE_DIR, 'laro_config.json')
LARO_VISITS_FILE = os.path.join(BASE_DIR, 'laro_visits.json') # Nuevo archivo para visitas

# =============================================
# FUNCIONES COMUNES DE TELEGRAM
# =============================================

# Cola de respuestas para webhook response method
import threading
_webhook_response = threading.local()

def set_webhook_response(response_data):
    """Guarda la primera respuesta para enviarla como webhook response"""
    if not hasattr(_webhook_response, 'data') or _webhook_response.data is None:
        _webhook_response.data = response_data

def get_and_clear_webhook_response():
    """Obtiene y limpia la respuesta del webhook"""
    data = getattr(_webhook_response, 'data', None)
    _webhook_response.data = None
    return data

def clear_webhook_response():
    _webhook_response.data = None

def tg_send(api_url, chat_id, text, parse_mode='Markdown', reply_markup=None):
    payload = {'chat_id': chat_id, 'text': text, 'parse_mode': parse_mode}
    if reply_markup:
        payload['reply_markup'] = json.dumps(reply_markup)
    
    # Intentar primero via webhook response (no requiere conexión saliente)
    webhook_payload = {'method': 'sendMessage', 'chat_id': chat_id, 'text': text, 'parse_mode': parse_mode}
    if reply_markup:
        webhook_payload['reply_markup'] = reply_markup
    set_webhook_response(webhook_payload)
    
    # También intentar via API como backup (por si el webhook response ya se usó)
    try:
        r = requests.post(f"{api_url}/sendMessage", json=payload, timeout=10)
        return r.json().get('result', {})
    except Exception as e:
        logger.warning(f"API send failed (webhook response used as fallback): {e}")
        return {}

def tg_edit(api_url, chat_id, message_id, text, parse_mode='Markdown', reply_markup=None):
    payload = {'chat_id': chat_id, 'message_id': message_id, 'text': text, 'parse_mode': parse_mode}
    if reply_markup:
        payload['reply_markup'] = json.dumps(reply_markup)
    
    # Intentar via webhook response
    webhook_payload = {'method': 'editMessageText', 'chat_id': chat_id, 'message_id': message_id, 'text': text, 'parse_mode': parse_mode}
    if reply_markup:
        webhook_payload['reply_markup'] = reply_markup
    set_webhook_response(webhook_payload)
    
    try:
        requests.post(f"{api_url}/editMessageText", json=payload, timeout=10)
    except Exception as e:
        logger.warning(f"API edit failed (webhook response used as fallback): {e}")

def tg_delete(api_url, chat_id, message_id):
    try:
        requests.post(f"{api_url}/deleteMessage", json={'chat_id': chat_id, 'message_id': message_id}, timeout=10)
    except Exception as e:
        logger.warning(f"API delete failed: {e}")

def tg_answer_cb(api_url, callback_query_id):
    try:
        requests.post(f"{api_url}/answerCallbackQuery", json={'callback_query_id': callback_query_id}, timeout=10)
    except Exception as e:
        logger.warning(f"API answer_cb failed: {e}")

# =============================================
# FUNCIONES COMUNES DE DATOS (JSON)
# =============================================

def load_json(filename):
    if os.path.exists(filename):
        with open(filename, 'r') as f:
            return json.load(f)
    return {}

def save_json(filename, data):
    with open(filename, 'w') as f:
        json.dump(data, f, indent=4)

# =============================================
# BOT 1: VULNERABILITY SCANNER (@Zeroeventbot)
# =============================================

vuln_user_states = {}

# --- Funciones de Escaneo ---
def check_headers(url):
    try:
        response = requests.get(url, timeout=10)
        headers = response.headers
        security_headers = ["Content-Security-Policy", "Strict-Transport-Security",
                          "X-Content-Type-Options", "X-Frame-Options", "X-XSS-Protection"]
        found, missing = [], []
        for h in security_headers:
            (found if h in headers else missing).append(f"{'✅' if h in headers else '❌'} {h}")
        return "🛡️ *Headers de Seguridad:*\n\n" + "\n".join(found + missing)
    except Exception as e:
        return f"❌ Error al verificar headers: {str(e)}"

def check_ssl(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                subject = dict(x[0] for x in cert['subject'])
                issuer = dict(x[0] for x in cert['issuer'])
                return (f"🔒 *Verificación SSL/TLS:*\n\n✅ Certificado Válido\n"
                        f"👤 Sujeto: {subject.get('commonName')}\n"
                        f"🏢 Emisor: {issuer.get('organizationName')}\n"
                        f"📅 Expira: {cert['notAfter']}")
    except Exception as e:
        return f"❌ Error SSL: {str(e)}"

def scan_ports(hostname):
    common_ports = [21, 22, 23, 25, 53, 80, 110, 443, 3306, 3389, 8080]
    open_ports = []
    for port in common_ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            if sock.connect_ex((hostname, port)) == 0:
                open_ports.append(str(port))
            sock.close()
        except:
            pass
    res = "🔌 *Escaneo de Puertos Comunes:*\n\n"
    return res + ("Puertos abiertos: " + ", ".join(open_ports) if open_ports else "No se encontraron puertos comunes abiertos.")

def detect_tech(url):
    try:
        response = requests.get(url, timeout=10)
        techs = []
        if response.headers.get("Server"):
            techs.append(f"Servidor: {response.headers['Server']}")
        if response.headers.get("X-Powered-By"):
            techs.append(f"Tecnología: {response.headers['X-Powered-By']}")
        if "wp-content" in response.text:
            techs.append("CMS: WordPress")
        res = "💻 *Tecnologías Detectadas:*\n\n"
        return res + ("\n".join([f"🔹 {t}" for t in techs]) if techs else "No se detectaron tecnologías específicas.")
    except Exception as e:
        return f"❌ Error: {str(e)}"

def check_dns(hostname):
    res = "🌐 *Registros DNS:*\n\n"
    try:
        ips = socket.getaddrinfo(hostname, None)
        unique_ips = list(set([ip[4][0] for ip in ips]))
        res += "*A/AAAA:*\n" + "".join([f" └ {ip}\n" for ip in unique_ips])
    except:
        res += "No se pudieron resolver registros A/AAAA\n"
    try:
        for rtype in ['A', 'MX', 'NS', 'TXT']:
            dns_resp = requests.get(f"https://dns.google/resolve?name={hostname}&type={rtype}", timeout=5).json()
            if 'Answer' in dns_resp:
                res += f"\n*{rtype}:*\n" + "".join([f" └ {a.get('data', 'N/A')}\n" for a in dns_resp['Answer']])
    except:
        pass
    return res

def check_sensitive_files(url):
    files = [".env", ".git/config", "robots.txt", "sitemap.xml", "phpinfo.php", "config.php.bak"]
    found = []
    base_url = url.rstrip('/')
    for f in files:
        try:
            resp = requests.head(f"{base_url}/{f}", timeout=5, allow_redirects=False)
            if resp.status_code == 200:
                found.append(f"⚠️ Expuesto: {f}")
        except:
            continue
    res = "📂 *Archivos Sensibles:*\n\n"
    return res + ("\n".join(found) if found else "✅ No se encontraron archivos sensibles comunes expuestos.")

def get_vuln_main_menu():
    return {'inline_keyboard': [
        [{'text': '🛡️ Headers', 'callback_data': 'scan_headers'}, {'text': '🔒 SSL/TLS', 'callback_data': 'scan_ssl'}],
        [{'text': '🔌 Puertos', 'callback_data': 'scan_ports'}, {'text': '💻 Tecnologías', 'callback_data': 'scan_tech'}],
        [{'text': '🌐 DNS', 'callback_data': 'scan_dns'}, {'text': '📂 Archivos', 'callback_data': 'scan_files'}],
        [{'text': '🚀 ESCANEO COMPLETO', 'callback_data': 'scan_full'}]
    ]}

def vuln_send(chat_id, text, **kwargs):
    return tg_send(VULN_API, chat_id, text, **kwargs)

def vuln_edit(chat_id, msg_id, text, **kwargs):
    return tg_edit(VULN_API, chat_id, msg_id, text, **kwargs)

def vuln_delete(chat_id, msg_id):
    return tg_delete(VULN_API, chat_id, msg_id)

@app.route('/' + VULN_TOKEN, methods=['POST'])
def vuln_webhook():
    clear_webhook_response()
    data = flask_request.get_json()
    if not data:
        return '', 200
    try:
        if 'callback_query' not in data and 'message' not in data:
            return '', 200
        if 'callback_query' in data:
            cb = data['callback_query']
            chat_id = cb['message']['chat']['id']
            msg_id = cb['message']['message_id']
            scan_type = cb['data']
            tg_answer_cb(VULN_API, cb['id'])
            vuln_user_states[chat_id] = scan_type
            vuln_edit(chat_id, msg_id,
                      f"🎯 Seleccionado: *{scan_type.replace('scan_', '').upper()}*\n\n"
                      "Envía la URL o dominio a analizar:")
        elif 'message' in data:
            msg = data['message']
            chat_id = msg['chat']['id']
            text = msg.get('text', '')
            first_name = msg.get('from', {}).get('first_name', 'Usuario')

            if text == '/start':
                vuln_send(chat_id, f"🛡️ *Bienvenido al Bot de 0event*\n\nHola {first_name}, soy el asistente de ciberdefensa de *0event*.\nUsa /scan para comenzar un análisis.")
                vuln_send(chat_id, "🔍 *Panel de Control 0event*\nSelecciona el tipo de análisis:", reply_markup=get_vuln_main_menu())
            elif text == '/help':
                vuln_send(chat_id, "📖 *Guía de Uso*\n\n1. /scan - Ver opciones\n2. Selecciona el tipo de escaneo\n3. Envía la URL o dominio\n\n*Comandos:*\n/start - Iniciar\n/help - Ayuda\n/scan - Menú de escaneo")
            elif text == '/scan':
                vuln_send(chat_id, "🔍 *Panel de Control 0event*\nSelecciona el tipo de análisis:", reply_markup=get_vuln_main_menu())
            elif text.startswith('/'):
                vuln_send(chat_id, "❌ Comando no reconocido. Usa /help")
            else:
                scan_type = vuln_user_states.get(chat_id)
                if not scan_type:
                    vuln_send(chat_id, "❌ Selecciona primero un tipo de escaneo con /scan")
                    return '', 200

                target = text.strip()
                if target.startswith("http"):
                    parsed = urlparse(target)
                    hostname = parsed.hostname
                    url = f"{parsed.scheme}://{parsed.netloc}"
                else:
                    hostname = target
                    url = f"https://{target}" # Asumir HTTPS por defecto para escaneo

                vuln_send(chat_id, f"⏳ Analizando {url}...")

                if scan_type == 'scan_headers':
                    result = check_headers(url)
                elif scan_type == 'scan_ssl':
                    result = check_ssl(hostname)
                elif scan_type == 'scan_ports':
                    result = scan_ports(hostname)
                elif scan_type == 'scan_tech':
                    result = detect_tech(url)
                elif scan_type == 'scan_dns':
                    result = check_dns(hostname)
                elif scan_type == 'scan_files':
                    result = check_sensitive_files(url)
                elif scan_type == 'scan_full':
                    full_results = []
                    full_results.append(check_headers(url))
                    full_results.append(check_ssl(hostname))
                    full_results.append(scan_ports(hostname))
                    full_results.append(detect_tech(url))
                    full_results.append(check_dns(hostname))
                    full_results.append(check_sensitive_files(url))
                    result = "\n\n".join(full_results)
                else:
                    result = "❌ Tipo de escaneo desconocido."

                vuln_send(chat_id, result)
                vuln_user_states[chat_id] = None # Reset state after scan

    except Exception as e:
        logger.error(f"Error in vuln_webhook: {e}")
    # Retornar webhook response si hay una disponible
    wr = get_and_clear_webhook_response()
    if wr:
        return jsonify(wr), 200
    return '', 200
# =============================================
# BOT 2: MONITOR (@0eventMon)
# =============================================

MON_CLIENTS_FILE = os.path.join(BASE_DIR, 'mon_clients.json')
MON_SERVERS_FILE = os.path.join(BASE_DIR, 'mon_servers.json')
MON_SITES_FILE = os.path.join(BASE_DIR, 'mon_sites.json')
MON_ALERTS_FILE = os.path.join(BASE_DIR, 'mon_alerts.json')

mon_clients = load_json(MON_CLIENTS_FILE)
mon_servers = load_json(MON_SERVERS_FILE)
mon_sites = load_json(MON_SITES_FILE)
mon_alerts = load_json(MON_ALERTS_FILE)
mon_user_states = {}

def get_client_id(chat_id):
    for cid, data in mon_clients.items():
        if data['chat_id'] == chat_id:
            return cid
    return None

def get_client_servers(client_id):
    return {sid: data for sid, data in mon_servers.items() if data['client_id'] == client_id}

def get_client_sites(client_id):
    return {site_id: data for site_id, data in mon_sites.items() if data['client_id'] == client_id}

def get_client_alerts(client_id):
    return {alert_id: data for alert_id, data in mon_alerts.items() if data['client_id'] == client_id}

def get_mon_main_menu():
    return {'inline_keyboard': [
        [{'text': '➕ Registrar API Key', 'callback_data': 'mon_register'}],
        [{'text': '🖥️ Servidores', 'callback_data': 'mon_servers'}, {'text': '🌐 Sitios Web', 'callback_data': 'mon_sites'}],
        [{'text': '🚨 Alertas', 'callback_data': 'mon_alerts'}],
        [{'text': '❓ Ayuda', 'callback_data': 'mon_help'}]
    ]}

def get_mon_servers_menu():
    return {'inline_keyboard': [
        [{'text': '➕ Añadir Servidor', 'callback_data': 'mon_add_server'}],
        [{'text': '📋 Ver Servidores', 'callback_data': 'mon_list_servers'}],
        [{'text': '⬅️ Volver', 'callback_data': 'mon_main_menu'}]
    ]}

def get_mon_sites_menu():
    return {'inline_keyboard': [
        [{'text': '➕ Añadir Sitio Web', 'callback_data': 'mon_add_site'}],
        [{'text': '📋 Ver Sitios Web', 'callback_data': 'mon_list_sites'}],
        [{'text': '⬅️ Volver', 'callback_data': 'mon_main_menu'}]
    ]}

def get_mon_alerts_menu():
    return {'inline_keyboard': [
        [{'text': '➕ Añadir Alerta', 'callback_data': 'mon_add_alert'}],
        [{'text': '📋 Ver Alertas', 'callback_data': 'mon_list_alerts'}],
        [{'text': '⬅️ Volver', 'callback_data': 'mon_main_menu'}]
    ]}

def mon_send(chat_id, text, **kwargs):
    return tg_send(MON_API, chat_id, text, **kwargs)

def mon_edit(chat_id, msg_id, text, **kwargs):
    return tg_edit(MON_API, chat_id, msg_id, text, **kwargs)

def mon_delete(chat_id, msg_id):
    return tg_delete(MON_API, chat_id, msg_id)

@app.route('/' + MON_TOKEN, methods=['POST'])
def mon_webhook():
    clear_webhook_response()
    data = flask_request.get_json()
    if not data:
        return '', 200
    try:
        if 'callback_query' not in data and 'message' not in data:
            return '', 200
        if 'callback_query' in data:
            cb = data['callback_query']
            chat_id = cb['message']['chat']['id']
            msg_id = cb['message']['message_id']
            cb_data = cb['data']
            tg_answer_cb(MON_API, cb['id'])

            cid = get_client_id(chat_id)
            if not cid and cb_data != 'mon_register':
                mon_send(chat_id, MON_BRANDING + "❌ No estás registrado. Por favor, usa /register o el botón 'Registrar API Key'.")
                return '', 200

            if cb_data == 'mon_main_menu':
                mon_edit(chat_id, msg_id, MON_BRANDING + "Hola, soy el asistente de monitoreo de *0eventMon*.\n¿Qué deseas hacer?", reply_markup=get_mon_main_menu())
            elif cb_data == 'mon_register':
                mon_user_states[chat_id] = {'action': 'waiting_for_api_key'}
                mon_edit(chat_id, msg_id, MON_BRANDING + "Por favor, envía tu API Key de 0eventMon para registrarte.")
            elif cb_data == 'mon_servers':
                mon_edit(chat_id, msg_id, MON_BRANDING + "Gestión de Servidores:", reply_markup=get_mon_servers_menu())
            elif cb_data == 'mon_sites':
                mon_edit(chat_id, msg_id, MON_BRANDING + "Gestión de Sitios Web:", reply_markup=get_mon_sites_menu())
            elif cb_data == 'mon_alerts':
                mon_edit(chat_id, msg_id, MON_BRANDING + "Gestión de Alertas:", reply_markup=get_mon_alerts_menu())
            elif cb_data == 'mon_add_server':
                mon_user_states[chat_id] = {'action': 'waiting_for_server_name'}
                mon_edit(chat_id, msg_id, MON_BRANDING + "Paso 1/2: Envía el *nombre* del servidor (ej. 'Mi Servidor Web'):")
            elif cb_data == 'mon_list_servers':
                servers = get_client_servers(cid)
                if not servers:
                    mon_edit(chat_id, msg_id, MON_BRANDING + "No tienes servidores registrados.", reply_markup=get_mon_servers_menu())
                else:
                    text = MON_BRANDING + "*Tus Servidores Registrados:*\n\n"
                    keyboard = []
                    for sid, server_data in servers.items():
                        status = "✅ Online" if server_data['last_report'].get('status') == 'online' else "❌ Offline"
                        text += f"*ID:* `{sid}`\n*Nombre:* {server_data['name']}\n*IP:* `{server_data['ip']}`\n*Estado:* {status}\n\n"
                        keyboard.append([{'text': f"🗑️ Eliminar {server_data['name']}", 'callback_data': f'mon_del_server_{sid}'}])
                    keyboard.append([{'text': '⬅️ Volver', 'callback_data': 'mon_servers'}])
                    mon_edit(chat_id, msg_id, text, reply_markup={'inline_keyboard': keyboard})
            elif cb_data.startswith('mon_del_server_'):
                server_id = cb_data[15:]
                if server_id in mon_servers and mon_servers[server_id]['client_id'] == cid:
                    name = mon_servers[server_id]['name']
                    del mon_servers[server_id]
                    save_json(MON_SERVERS_FILE, mon_servers)
                    mon_send(chat_id, MON_BRANDING + f"✅ Servidor *{name}* eliminado.")
            elif cb_data == 'mon_add_site':
                mon_user_states[chat_id] = {'action': 'waiting_for_site_name'}
                mon_edit(chat_id, msg_id, MON_BRANDING + "Paso 1/2: Envía el *nombre* del sitio web (ej. 'Mi Tienda Online'):")
            elif cb_data == 'mon_list_sites':
                sites = get_client_sites(cid)
                if not sites:
                    mon_edit(chat_id, msg_id, MON_BRANDING + "No tienes sitios web registrados.", reply_markup=get_mon_sites_menu())
                else:
                    text = MON_BRANDING + "*Tus Sitios Web Registrados:*\n\n"
                    keyboard = []
                    for site_id, site_data in sites.items():
                        status = "✅ Online" if site_data['last_report'].get('http_status') == 200 else "❌ Offline"
                        text += f"*ID:* `{site_id}`\n*Nombre:* {site_data['name']}\n*URL:* {site_data['url']}\n*Estado:* {status}\n\n"
                        keyboard.append([{'text': f"🗑️ Eliminar {site_data['name']}", 'callback_data': f'mon_del_site_{site_id}'}])
                    keyboard.append([{'text': '⬅️ Volver', 'callback_data': 'mon_sites'}])
                    mon_edit(chat_id, msg_id, text, reply_markup={'inline_keyboard': keyboard})
            elif cb_data.startswith('mon_del_site_'):
                site_id = cb_data[13:]
                if site_id in mon_sites and mon_sites[site_id]['client_id'] == cid:
                    name = mon_sites[site_id]['name']
                    del mon_sites[site_id]
                    save_json(MON_SITES_FILE, mon_sites)
                    mon_send(chat_id, MON_BRANDING + f"✅ Sitio web *{name}* eliminado.")
            elif cb_data == 'mon_add_alert':
                mon_edit(chat_id, msg_id, MON_BRANDING + "Selecciona el tipo de elemento para la alerta:",
                         reply_markup={'inline_keyboard': [
                             [{'text': '🖥️ Servidor', 'callback_data': 'mon_alert_server'}],
                             [{'text': '🌐 Sitio Web', 'callback_data': 'mon_alert_site'}],
                             [{'text': '⬅️ Volver', 'callback_data': 'mon_alerts'}]
                         ]})
            elif cb_data == 'mon_alert_server':
                servers = get_client_servers(cid)
                if not servers:
                    mon_edit(chat_id, msg_id, MON_BRANDING + "No tienes servidores para configurar alertas.", reply_markup=get_mon_alerts_menu())
                else:
                    keyboard = [[{'text': s['name'], 'callback_data': f'mon_sel_alert_server_{sid}'}] for sid, s in servers.items()]
                    keyboard.append([{'text': '⬅️ Volver', 'callback_data': 'mon_add_alert'}])
                    mon_edit(chat_id, msg_id, MON_BRANDING + "Selecciona el servidor para la alerta:", reply_markup={'inline_keyboard': keyboard})
            elif cb_data.startswith('mon_sel_alert_server_'):
                server_id = cb_data[21:]
                mon_user_states[chat_id] = {'action': 'select_alert_type', 'item_type': 'server', 'item_id': server_id}
                mon_edit(chat_id, msg_id, MON_BRANDING + "Selecciona el tipo de alerta para el servidor:",
                         reply_markup={'inline_keyboard': [
                             [{'text': '🔴 CPU > X%', 'callback_data': 'mon_alert_type_cpu'}],
                             [{'text': '💾 RAM > X%', 'callback_data': 'mon_alert_type_ram'}],
                             [{'text': '💽 Disco > X%', 'callback_data': 'mon_alert_type_disk'}],
                             [{'text': '⬅️ Volver', 'callback_data': 'mon_alert_server'}]
                         ]})
            elif cb_data == 'mon_alert_site':
                sites = get_client_sites(cid)
                if not sites:
                    mon_edit(chat_id, msg_id, MON_BRANDING + "No tienes sitios web para configurar alertas.", reply_markup=get_mon_alerts_menu())
                else:
                    keyboard = [[{'text': s['name'], 'callback_data': f'mon_sel_alert_site_{sid}'}] for sid, s in sites.items()]
                    keyboard.append([{'text': '⬅️ Volver', 'callback_data': 'mon_add_alert'}])
                    mon_edit(chat_id, msg_id, MON_BRANDING + "Selecciona el sitio web para la alerta:", reply_markup={'inline_keyboard': keyboard})
            elif cb_data.startswith('mon_sel_alert_site_'):
                site_id = cb_data[19:]
                mon_user_states[chat_id] = {'action': 'select_alert_type', 'item_type': 'site', 'item_id': site_id}
                mon_edit(chat_id, msg_id, MON_BRANDING + "Selecciona el tipo de alerta para el sitio web:",
                         reply_markup={'inline_keyboard': [
                             [{'text': 'HTTP Status != 200', 'callback_data': 'mon_alert_type_http_status'}],
                             [{'text': 'SSL Expira', 'callback_data': 'mon_alert_type_ssl'}],
                             [{'text': 'Tiempo de Carga > Xs', 'callback_data': 'mon_alert_type_load'}],
                             [{'text': '⬅️ Volver', 'callback_data': 'mon_alert_site'}]
                         ]})
            elif cb_data.startswith('mon_alert_type_'):
                alert_type = cb_data[15:]
                state = mon_user_states.get(chat_id)
                if state and state['action'] == 'select_alert_type':
                    item_type = state['item_type']
                    item_id = state['item_id']
                    mon_user_states[chat_id] = {'action': 'set_alert_threshold', 'item_type': item_type, 'item_id': item_id, 'alert_type': alert_type}
                    mon_edit(chat_id, msg_id, MON_BRANDING + f"Ingresa el umbral para la alerta de {alert_type} (ej. 80 para 80% o 200 para HTTP Status):")
            elif cb_data == 'mon_list_alerts':
                alerts = get_client_alerts(cid)
                if not alerts:
                    mon_edit(chat_id, msg_id, MON_BRANDING + "No tienes alertas configuradas.", reply_markup=get_mon_alerts_menu())
                else:
                    text = MON_BRANDING + "*Tus Alertas Configuradas:*\n\n"
                    keyboard = []
                    for alert_id, alert_data in alerts.items():
                        text += f"*ID:* `{alert_id}`\n*Nombre:* {alert_data['name']}\n*Tipo:* {alert_data['type']}\n*Umbral:* {alert_data['threshold']}\n*Elemento:* {alert_data['item_name']} ({alert_data['item_type']})\n\n"
                        keyboard.append([{'text': f"🗑️ Eliminar {alert_data['name']}", 'callback_data': f'mon_del_alert_{alert_id}'}])
                    keyboard.append([{'text': '⬅️ Volver', 'callback_data': 'mon_alerts'}])
                    mon_edit(chat_id, msg_id, text, reply_markup={'inline_keyboard': keyboard})
            elif cb_data.startswith('mon_del_alert_'):
                alert_id = cb_data[12:]
                if alert_id in mon_alerts and mon_alerts[alert_id]['client_id'] == cid:
                    name = mon_alerts[alert_id]['name']
                    del mon_alerts[alert_id]
                    save_json(MON_ALERTS_FILE, mon_alerts)
                    mon_send(chat_id, MON_BRANDING + f"✅ Alerta *{name}* eliminada.")

        elif 'message' in data:
            msg = data['message']
            chat_id = msg['chat']['id']
            text = msg.get('text', '')
            first_name = msg.get('from', {}).get('first_name', 'Usuario')

            cid = get_client_id(chat_id)

            if text == '/start':
                mon_send(chat_id, MON_BRANDING + f"Hola {first_name}, soy el asistente de monitoreo de *0eventMon*.\n¿Qué deseas hacer?", reply_markup=get_mon_main_menu())
            elif text == '/help':
                mon_send(chat_id, MON_BRANDING + "📖 *Guía de Uso*\n\nEste bot te permite monitorear servidores y sitios web.\n\n*Comandos:*\n/start - Iniciar y ver menú principal\n/help - Mostrar esta ayuda\n/register - Registrar tu API Key de 0eventMon\n/servers - Ver y gestionar servidores\n/sites - Ver y gestionar sitios web\n/alerts - Ver y gestionar alertas")
            elif text == '/register':
                mon_user_states[chat_id] = {'action': 'waiting_for_api_key'}
                mon_send(chat_id, MON_BRANDING + "Por favor, envía tu API Key de 0eventMon para registrarte.")
            elif text == '/servers':
                mon_send(chat_id, MON_BRANDING + "Gestión de Servidores:", reply_markup=get_mon_servers_menu())
            elif text == '/sites':
                mon_send(chat_id, MON_BRANDING + "Gestión de Sitios Web:", reply_markup=get_mon_sites_menu())
            elif text == '/alerts':
                mon_send(chat_id, MON_BRANDING + "Gestión de Alertas:", reply_markup=get_mon_alerts_menu())
            elif text.startswith('/'):
                mon_send(chat_id, MON_BRANDING + "❌ Comando no reconocido. Usa /help")
            else:
                state = mon_user_states.get(chat_id)
                if state and state['action'] == 'waiting_for_api_key':
                    api_key = text.strip()
                    # Validar API Key (simplificado, en un caso real se validaría contra un sistema)
                    if len(api_key) == 8: # Suponemos que la API Key es un UUID corto
                        if not cid:
                            cid = str(uuid.uuid4())[:8]
                            mon_clients[cid] = {'chat_id': chat_id, 'api_key': api_key, 'first_name': first_name}
                            save_json(MON_CLIENTS_FILE, mon_clients)
                            mon_send(chat_id, MON_BRANDING + f"✅ ¡Registro exitoso! Tu API Key `{api_key}` ha sido guardada.\nAhora puedes empezar a monitorear.", reply_markup=get_mon_main_menu())
                        else:
                            mon_clients[cid]['api_key'] = api_key
                            save_json(MON_CLIENTS_FILE, mon_clients)
                            mon_send(chat_id, MON_BRANDING + f"✅ Tu API Key ha sido actualizada a `{api_key}`.", reply_markup=get_mon_main_menu())
                        mon_user_states[chat_id] = None
                    else:
                        mon_send(chat_id, MON_BRANDING + "❌ API Key inválida. Por favor, envía una API Key válida (ej. un código de 8 caracteres).")
                elif state and state['action'] == 'waiting_for_server_name':
                    mon_user_states[chat_id] = {'action': 'waiting_for_server_ip', 'name': text.strip()}
                    mon_send(chat_id, MON_BRANDING + f"Paso 2/2: Envía la *dirección IP* o *dominio* del servidor '{text.strip()}':")
                elif state and state['action'] == 'waiting_for_server_ip':
                    server_name = state['name']
                    server_ip = text.strip()
                    server_id = str(uuid.uuid4())[:8]
                    mon_servers[server_id] = {'client_id': cid, 'name': server_name, 'ip': server_ip, 'last_report': {}}
                    save_json(MON_SERVERS_FILE, mon_servers)
                    mon_user_states[chat_id] = None
                    mon_send(chat_id, MON_BRANDING + f"✅ Servidor *{server_name}* ({server_ip}) agregado exitosamente.", reply_markup=get_mon_servers_menu())
                elif state and state['action'] == 'waiting_for_site_name':
                    mon_user_states[chat_id] = {'action': 'waiting_for_site_url', 'name': text.strip()}
                    mon_send(chat_id, MON_BRANDING + f"Paso 2/2: Envía la *URL completa* del sitio web '{text.strip()}' (ej. https://ejemplo.com):")
                elif state and state['action'] == 'waiting_for_site_url':
                    site_name = state['name']
                    site_url = text.strip()
                    if not (site_url.startswith('http://') or site_url.startswith('https://')):
                        mon_send(chat_id, MON_BRANDING + "❌ URL inválida. Por favor, asegúrate de incluir 'http://' o 'https://'.")
                        return '', 200
                    site_id = str(uuid.uuid4())[:8]
                    mon_sites[site_id] = {'client_id': cid, 'name': site_name, 'url': site_url, 'last_report': {}}
                    save_json(MON_SITES_FILE, mon_sites)
                    mon_user_states[chat_id] = None
                    mon_send(chat_id, MON_BRANDING + f"✅ Sitio web *{site_name}* ({site_url}) agregado exitosamente.", reply_markup=get_mon_sites_menu())
                elif state and state['action'] == 'set_alert_threshold':
                    item_type = state['item_type']
                    item_id = state['item_id']
                    alert_type = state['alert_type']
                    threshold = text.strip()

                    try:
                        threshold_val = float(threshold)
                        alert_id = str(uuid.uuid4())[:8]
                        item_name = ""
                        if item_type == 'server':
                            item_name = mon_servers.get(item_id, {}).get('name', 'desconocido')
                        elif item_type == 'site':
                            item_name = mon_sites.get(item_id, {}).get('name', 'desconocido')

                        mon_alerts[alert_id] = {
                            'client_id': cid, 'name': f"{item_name}_{alert_type}",
                            'item_type': item_type, 'item_name': item_name,
                            'item_id': item_id, 'type': alert_type, 'threshold': threshold_val
                        }
                        save_json(MON_ALERTS_FILE, mon_alerts)
                        mon_user_states[chat_id] = None
                        mon_send(chat_id, MON_BRANDING + f"✅ Alerta configurada: te notificaré si {item_name} ({alert_type}) supera {threshold_val}.")
                    except ValueError:
                        mon_send(chat_id, MON_BRANDING + "❌ Umbral inválido. Por favor, ingresa un número.")
                else:
                    mon_send(chat_id, MON_BRANDING + "❌ No entiendo ese mensaje. Usa /help para ver los comandos.")

    except Exception as e:
        logger.error(f"Error in mon_webhook: {e}")
    # Retornar webhook response si hay una disponible
    wr = get_and_clear_webhook_response()
    if wr:
        return jsonify(wr), 200
    return '', 200
# =============================================
# API ENDPOINTS PARA 0eventMon
# =============================================

@app.route('/api/site_report', methods=['POST'])
def site_report():
    data = flask_request.get_json()
    api_key = data.get('api_key')
    site_id = data.get('site_id')
    report = data.get('report')

    if not api_key or not site_id or not report:
        return jsonify({'error': 'Missing api_key, site_id or report'}), 400

    client_id = None
    for cid, client_data in mon_clients.items():
        if client_data['api_key'] == api_key:
            client_id = cid
            break

    if not client_id:
        return jsonify({'error': 'Invalid API Key'}), 401

    if site_id in mon_sites and mon_sites[site_id]['client_id'] == client_id:
        mon_sites[site_id]['last_report'] = report
        save_json(MON_SITES_FILE, mon_sites)

        # Enviar alertas si se cumplen las condiciones
        site_name = mon_sites[site_id]['name']
        chat_id = mon_clients[client_id]['chat_id']

        for alert_id, alert_data in get_client_alerts(client_id).items():
            if alert_data['item_type'] == 'site' and alert_data['item_id'] == site_id:
                alert_type = alert_data['type']
                threshold = alert_data['threshold']

                if alert_type == 'http_status' and report.get('http_status') != int(threshold):
                    mon_send(chat_id, f"🚨 *ALERTA HTTP - {site_name}*\n\nEl sitio ha devuelto un estado HTTP {report.get('http_status')} (esperado: {threshold}).")
                elif alert_type == 'ssl' and report.get('ssl_status') == 'expired':
                    mon_send(chat_id, f"🚨 *ALERTA SSL - {site_name}*\n\nEl certificado SSL del sitio ha expirado o es inválido.")
                elif alert_type == 'load' and report.get('load_time') and float(report['load_time']) > float(threshold):
                    mon_send(chat_id, f"🚨 *ALERTA DE CARGA - {site_name}*\n\nEl tiempo de carga del sitio es de {report.get('load_time')}s (umbral: {threshold}s).")

        return jsonify({'status': 'success'}), 200

    return jsonify({'error': 'Site not found or unauthorized'}), 404

@app.route('/api/server_report', methods=['POST'])
def server_report():
    data = flask_request.get_json()
    api_key = data.get('api_key')
    server_id = data.get('server_id')
    report = data.get('report')

    if not api_key or not server_id or not report:
        return jsonify({'error': 'Missing api_key, server_id or report'}), 400

    client_id = None
    for cid, client_data in mon_clients.items():
        if client_data['api_key'] == api_key:
            client_id = cid
            break

    if not client_id:
        return jsonify({'error': 'Invalid API Key'}), 401

    if server_id in mon_servers and mon_servers[server_id]['client_id'] == client_id:
        mon_servers[server_id]['last_report'] = report
        save_json(MON_SERVERS_FILE, mon_servers)

        # Enviar alertas si se cumplen las condiciones
        server_name = mon_servers[server_id]['name']
        chat_id = mon_clients[client_id]['chat_id']

        for alert_id, alert_data in get_client_alerts(client_id).items():
            if alert_data['item_type'] == 'server' and alert_data['item_id'] == server_id:
                alert_type = alert_data['type']
                threshold = alert_data['threshold']

                if alert_type == 'cpu' and report.get('cpu_usage') and float(report['cpu_usage']) > float(threshold):
                    mon_send(chat_id, f"🚨 *ALERTA CPU - {server_name}*\n\nUso de CPU: {report.get('cpu_usage')}% (umbral: {threshold}%).")
                elif alert_type == 'ram' and report.get('ram_usage') and float(report['ram_usage']) > float(threshold):
                    mon_send(chat_id, f"🚨 *ALERTA RAM - {server_name}*\n\nUso de RAM: {report.get('ram_usage')}% (umbral: {threshold}%).")
                elif alert_type == 'disk' and report.get('disk_usage') and float(report['disk_usage']) > float(threshold):
                    mon_send(chat_id, f"🚨 *ALERTA DISCO - {server_name}*\n\nUso de Disco: {report.get('disk_usage')}% (umbral: {threshold}%).")

        return jsonify({'status': 'success'}), 200

    return jsonify({'error': 'Server not found or unauthorized'}), 404

# =============================================
# BOT 3: LaroAI (@LaroAIbot)
# =============================================

laro_sites = load_json(LARO_SITES_FILE)
laro_config = load_json(LARO_CONFIG_FILE)
laro_visits = load_json(LARO_VISITS_FILE) # Cargar visitas
laro_user_states = {}

# --- Funciones de LaroAI ---
# Dorks predefinidos para WordPress vulnerables
WP_DORKS = {
    'exposed_config': {
        'name': '⚙️ wp-config.php expuesto',
        'dork': 'inurl:wp-config.php intext:DB_PASSWORD filetype:php',
        'severity': 'CRÍTICO',
        'description': 'Archivos wp-config.php expuestos con credenciales de base de datos'
    },
    'directory_listing': {
        'name': '📂 Directory Listing',
        'dork': 'inurl:/wp-content/uploads/ intitle:"index of"',
        'severity': 'ALTO',
        'description': 'Directorios de uploads expuestos sin protección'
    },
    'debug_log': {
        'name': '📝 Debug Log expuesto',
        'dork': 'inurl:wp-content/debug.log filetype:log',
        'severity': 'CRÍTICO',
        'description': 'Archivos debug.log con información sensible del servidor'
    },
    'sql_dump': {
        'name': '💾 SQL Dumps expuestos',
        'dork': 'inurl:wp-content/ filetype:sql intext:INSERT INTO',
        'severity': 'CRÍTICO',
        'description': 'Backups de base de datos SQL accesibles públicamente'
    },
    'xmlrpc': {
        'name': '🔓 XML-RPC habilitado',
        'dork': 'inurl:xmlrpc.php intext:"XML-RPC server accepts POST requests only"',
        'severity': 'ALTO',
        'description': 'XML-RPC habilitado, vulnerable a ataques de fuerza bruta y DDoS'
    },
    'user_enum': {
        'name': '👤 Enumeración de usuarios',
        'dork': 'inurl:?author=1 inurl:wp-',
        'severity': 'MEDIO',
        'description': 'Sitios que permiten enumerar usuarios de WordPress'
    },
    'backup_files': {
        'name': '📦 Archivos de backup',
        'dork': 'inurl:wp-content/ filetype:zip OR filetype:tar OR filetype:gz',
        'severity': 'CRÍTICO',
        'description': 'Archivos de backup accesibles con posible código fuente y credenciales'
    },
    'login_exposed': {
        'name': '🔑 Login sin protección',
        'dork': 'inurl:wp-login.php intitle:"Log In" -inurl:codex -inurl:developer',
        'severity': 'MEDIO',
        'description': 'Páginas de login de WordPress sin protección adicional'
    },
    'plugin_vuln_revslider': {
        'name': '🎨 RevSlider vulnerable',
        'dork': 'inurl:/wp-content/plugins/revslider/ filetype:php',
        'severity': 'CRÍTICO',
        'description': 'Plugin RevSlider con vulnerabilidades conocidas de LFI/RCE'
    },
    'plugin_vuln_timthumb': {
        'name': '🖼️ TimThumb vulnerable',
        'dork': 'inurl:timthumb.php inurl:wp-content',
        'severity': 'CRÍTICO',
        'description': 'Script TimThumb con vulnerabilidad de ejecución remota de código'
    },
    'env_file': {
        'name': '🔐 Archivo .env expuesto',
        'dork': 'inurl:wp-content inurl:.env filetype:env',
        'severity': 'CRÍTICO',
        'description': 'Archivos .env con variables de entorno y credenciales'
    },
    'readme_version': {
        'name': '📄 Readme con versión',
        'dork': 'inurl:readme.html intext:"WordPress" intext:"Version"',
        'severity': 'BAJO',
        'description': 'Archivos readme.html que revelan la versión de WordPress'
    }
}

def get_laro_main_menu():
    return {'inline_keyboard': [
        [{'text': '➕ Añadir Sitio', 'callback_data': 'laro_add_site'}],
        [{'text': '📋 Ver Sitios', 'callback_data': 'laro_list_sites'}],
        [{'text': '📊 Estado', 'callback_data': 'laro_status'}],
        [{'text': '🔍 WP Dorks', 'callback_data': 'laro_dorks'}],
        [{'text': '🔇 Silenciar Notificaciones', 'callback_data': 'laro_mute'}],
        [{'text': '🚨 Amenazas', 'callback_data': 'laro_threats'}],
        [{'text': '❓ Ayuda', 'callback_data': 'laro_help'}]
    ]}

def get_dorks_menu():
    keyboard = []
    for dork_id, dork_data in WP_DORKS.items():
        keyboard.append([{'text': dork_data['name'], 'callback_data': f'laro_dork_{dork_id}'}])
    keyboard.append([{'text': '🔍 Dork personalizado', 'callback_data': 'laro_dork_custom'}])
    keyboard.append([{'text': '🔎 Escanear sitio específico', 'callback_data': 'laro_dork_target'}])
    keyboard.append([{'text': '⬅️ Volver', 'callback_data': 'laro_main_menu'}])
    return {'inline_keyboard': keyboard}

def execute_dork_search(dork_query, max_results=10):
    """Ejecuta una búsqueda de dork usando scraping de resultados de búsqueda"""
    results = []
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        }
        # Usar DuckDuckGo HTML como alternativa gratuita
        search_url = f"https://html.duckduckgo.com/html/?q={requests.utils.quote(dork_query)}"
        response = requests.get(search_url, headers=headers, timeout=15)
        
        if response.status_code == 200:
            import re
            # Extraer URLs de los resultados
            url_pattern = re.compile(r'<a rel="nofollow" class="result__a" href="([^"]+)"')
            title_pattern = re.compile(r'<a rel="nofollow" class="result__a" href="[^"]+">(.+?)</a>')
            snippet_pattern = re.compile(r'<a class="result__snippet"[^>]*>(.+?)</a>')
            
            urls = url_pattern.findall(response.text)
            titles = title_pattern.findall(response.text)
            snippets = snippet_pattern.findall(response.text)
            
            for i in range(min(len(urls), max_results)):
                url = urls[i] if i < len(urls) else 'N/A'
                title = titles[i] if i < len(titles) else 'Sin título'
                snippet = snippets[i] if i < len(snippets) else ''
                # Limpiar HTML tags del título y snippet
                title = re.sub(r'<[^>]+>', '', title).strip()
                snippet = re.sub(r'<[^>]+>', '', snippet).strip()
                if url and url.startswith('http'):
                    results.append({
                        'url': url,
                        'title': title[:80],
                        'snippet': snippet[:120]
                    })
    except Exception as e:
        logger.error(f"Error en dork search: {e}")
    
    return results

def format_dork_results(dork_data, results):
    """Formatea los resultados de un dork para enviar por Telegram"""
    severity_icons = {'CRÍTICO': '🔴', 'ALTO': '🟠', 'MEDIO': '🟡', 'BAJO': '🟢'}
    icon = severity_icons.get(dork_data.get('severity', ''), '⚪')
    
    text = f"{icon} *{dork_data['name']}*\n"
    text += f"Severidad: *{dork_data.get('severity', 'N/A')}*\n"
    text += f"Descripción: {dork_data.get('description', '')}\n"
    text += f"Dork: `{dork_data.get('dork', '')}`\n\n"
    
    if not results:
        text += "_No se encontraron resultados._\n"
    else:
        text += f"*{len(results)} resultados encontrados:*\n\n"
        for i, r in enumerate(results, 1):
            text += f"{i}. 🌐 {r['url']}\n"
            if r.get('title'):
                text += f"   📄 {r['title']}\n"
            if r.get('snippet'):
                text += f"   💬 _{r['snippet']}_\n"
            text += "\n"
    
    text += "\n⚠️ _Uso exclusivo para auditorías autorizadas. 0event no se responsabiliza del uso indebido._"
    return text

def scan_target_with_dorks(target_url):
    """Escanea un sitio específico con todos los dorks relevantes"""
    from urllib.parse import urlparse
    domain = urlparse(target_url).netloc or target_url
    results_summary = []
    
    # Dorks adaptados para un sitio específico
    target_checks = [
        {'name': 'wp-config.php', 'path': '/wp-config.php', 'severity': 'CRÍTICO'},
        {'name': 'debug.log', 'path': '/wp-content/debug.log', 'severity': 'CRÍTICO'},
        {'name': 'xmlrpc.php', 'path': '/xmlrpc.php', 'severity': 'ALTO'},
        {'name': 'wp-login.php', 'path': '/wp-login.php', 'severity': 'MEDIO'},
        {'name': 'readme.html', 'path': '/readme.html', 'severity': 'BAJO'},
        {'name': 'wp-cron.php', 'path': '/wp-cron.php', 'severity': 'MEDIO'},
        {'name': '.env', 'path': '/.env', 'severity': 'CRÍTICO'},
        {'name': 'wp-json/wp/v2/users', 'path': '/wp-json/wp/v2/users', 'severity': 'ALTO'},
        {'name': 'wp-content/uploads/', 'path': '/wp-content/uploads/', 'severity': 'ALTO'},
        {'name': 'wp-includes/', 'path': '/wp-includes/', 'severity': 'MEDIO'},
        {'name': '.git/config', 'path': '/.git/config', 'severity': 'CRÍTICO'},
        {'name': 'wp-content/backup-db/', 'path': '/wp-content/backup-db/', 'severity': 'CRÍTICO'},
        {'name': 'license.txt', 'path': '/license.txt', 'severity': 'BAJO'},
    ]
    
    base_url = target_url.rstrip('/')
    if not base_url.startswith('http'):
        base_url = f'https://{base_url}'
    
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
    }
    
    for check in target_checks:
        try:
            url = f"{base_url}{check['path']}"
            resp = requests.get(url, headers=headers, timeout=5, allow_redirects=False)
            status = resp.status_code
            
            vulnerable = False
            details = ''
            
            if check['name'] == 'wp-config.php' and status == 200 and 'DB_PASSWORD' in resp.text:
                vulnerable = True
                details = 'Credenciales de BD expuestas'
            elif check['name'] == 'debug.log' and status == 200 and len(resp.text) > 100:
                vulnerable = True
                details = f'Log de {len(resp.text)} bytes expuesto'
            elif check['name'] == 'xmlrpc.php' and status == 200 and 'XML-RPC' in resp.text:
                vulnerable = True
                details = 'XML-RPC activo (fuerza bruta/DDoS)'
            elif check['name'] == '.env' and status == 200 and ('DB_' in resp.text or 'APP_KEY' in resp.text):
                vulnerable = True
                details = 'Variables de entorno expuestas'
            elif check['name'] == 'wp-json/wp/v2/users' and status == 200:
                try:
                    users = resp.json()
                    if isinstance(users, list) and len(users) > 0:
                        vulnerable = True
                        usernames = [u.get('slug', '') for u in users[:5]]
                        details = f'Usuarios: {" | ".join(usernames)}'
                except:
                    pass
            elif check['name'] == 'readme.html' and status == 200 and 'WordPress' in resp.text:
                vulnerable = True
                import re
                ver_match = re.search(r'Version\s+([\d.]+)', resp.text)
                details = f'Versión: {ver_match.group(1)}' if ver_match else 'Versión expuesta'
            elif check['name'] == '.git/config' and status == 200 and '[core]' in resp.text:
                vulnerable = True
                details = 'Repositorio Git expuesto'
            elif check['name'] in ('wp-content/uploads/', 'wp-content/backup-db/') and status == 200 and 'Index of' in resp.text:
                vulnerable = True
                details = 'Directory listing habilitado'
            
            results_summary.append({
                'name': check['name'],
                'path': check['path'],
                'severity': check['severity'],
                'status_code': status,
                'vulnerable': vulnerable,
                'details': details
            })
        except requests.exceptions.RequestException:
            results_summary.append({
                'name': check['name'],
                'path': check['path'],
                'severity': check['severity'],
                'status_code': 'Timeout',
                'vulnerable': False,
                'details': 'No se pudo conectar'
            })
    
    return results_summary

def format_target_scan_results(target_url, results):
    """Formatea los resultados del escaneo de un sitio específico"""
    severity_icons = {'CRÍTICO': '🔴', 'ALTO': '🟠', 'MEDIO': '🟡', 'BAJO': '🟢'}
    
    vulns = [r for r in results if r['vulnerable']]
    safe = [r for r in results if not r['vulnerable']]
    
    text = f"🔍 *Escaneo WordPress - 0event*\n"
    text += f"🎯 Target: `{target_url}`\n"
    text += f"📊 Checks: {len(results)} | Vulnerables: {len(vulns)}\n\n"
    
    if vulns:
        text += "*⚠️ VULNERABILIDADES ENCONTRADAS:*\n\n"
        for v in vulns:
            icon = severity_icons.get(v['severity'], '⚪')
            text += f"{icon} *{v['name']}* [{v['severity']}]\n"
            text += f"   📄 Path: `{v['path']}`\n"
            text += f"   💬 {v['details']}\n\n"
    else:
        text += "✅ *No se encontraron vulnerabilidades críticas expuestas.*\n\n"
    
    if safe:
        text += "*✅ Checks seguros:*\n"
        for s in safe:
            text += f"  ✓ {s['name']} (HTTP {s['status_code']})\n"
    
    text += "\n⚠️ _Uso exclusivo para auditorías autorizadas._"
    return text

def laro_send(chat_id, text, **kwargs):
    return tg_send(LARO_API, chat_id, text, **kwargs)

def laro_edit(chat_id, msg_id, text, **kwargs):
    return tg_edit(LARO_API, chat_id, msg_id, text, **kwargs)

def laro_delete(chat_id, msg_id):
    return tg_delete(LARO_API, chat_id, msg_id)

def get_laro_client_id(chat_id):
    for cid, data in laro_config.items():
        if isinstance(data, dict) and data.get('chat_id') == chat_id:
            return cid
    return None

@app.route('/' + LARO_TOKEN, methods=['POST'])
def laro_webhook():
    clear_webhook_response()
    data = flask_request.get_json()
    if not data:
        return '', 200
    try:
        # Ignorar tipos de update que no manejamos
        if 'callback_query' not in data and 'message' not in data:
            return '', 200

        if 'callback_query' in data:
            cb = data['callback_query']
            chat_id = cb['message']['chat']['id']
            msg_id = cb['message']['message_id']
            cb_data = cb['data']
            tg_answer_cb(LARO_API, cb['id'])
            cid = get_laro_client_id(chat_id)
            
            # Validar que el cliente existe
            if not cid or cid not in laro_config:
                logger.error(f"Client not found for chat_id {chat_id}")
                laro_send(chat_id, LARO_BRANDING + "❌ Error: Usuario no registrado. Usa /start para iniciar.")
                return '', 200

            if cb_data == 'laro_main_menu':
                laro_edit(chat_id, msg_id, LARO_BRANDING + "Hola, soy LaroAI. ¿En qué puedo ayudarte?", reply_markup=get_laro_main_menu())
            elif cb_data == 'laro_add_site':
                laro_user_states[chat_id] = {'action': 'waiting_for_site_url'}
                laro_edit(chat_id, msg_id, LARO_BRANDING + "Paso 1/2: Envía la *URL completa* del sitio web a monitorear (ej. https://ejemplo.com):")
            elif cb_data == 'laro_list_sites':
                sites = {sid: data for sid, data in laro_sites.items() if data['client_id'] == cid}
                if not sites:
                    laro_edit(chat_id, msg_id, LARO_BRANDING + "No tienes sitios web registrados para monitoreo.", reply_markup=get_laro_main_menu())
                else:
                    text = LARO_BRANDING + "*Tus Sitios Web Registrados:*\n\n"
                    keyboard = []
                    for sid, site_data in sites.items():
                        text += f"*ID:* `{sid}`\n*URL:* {site_data['url']}\n*API Key:* `{site_data['api_key']}`\n*Notificaciones:* {'🔇 Silenciadas' if site_data.get('muted', False) else '🔊 Activas'}\n\n"
                        keyboard.append([{'text': f"🗑️ Eliminar {site_data['url']}", 'callback_data': f'laro_del_site_{sid}'}])
                    keyboard.append([{'text': '⬅️ Volver', 'callback_data': 'laro_main_menu'}])
                    laro_edit(chat_id, msg_id, text, reply_markup={'inline_keyboard': keyboard})
            elif cb_data.startswith('laro_del_site_'):
                site_id = cb_data[14:]
                if site_id in laro_sites and laro_sites[site_id]['client_id'] == cid:
                    url = laro_sites[site_id]['url']
                    del laro_sites[site_id]
                    save_json(LARO_SITES_FILE, laro_sites)
                    laro_send(chat_id, LARO_BRANDING + f"✅ Sitio *{url}* eliminado del monitoreo.")
            elif cb_data == 'laro_mute':
                # Implementar lógica para silenciar notificaciones
                laro_send(chat_id, LARO_BRANDING + "Selecciona el sitio para silenciar/activar notificaciones:", reply_markup=get_mute_unmute_menu(cid))
            elif cb_data == 'laro_unmute':
                laro_send(chat_id, LARO_BRANDING + "Selecciona el sitio para silenciar/activar notificaciones:", reply_markup=get_mute_unmute_menu(cid))
            elif cb_data.startswith('laro_toggle_mute_'):
                site_id = cb_data[17:]
                if site_id in laro_sites and laro_sites[site_id]['client_id'] == cid:
                    laro_sites[site_id]['muted'] = not laro_sites[site_id].get('muted', False)
                    save_json(LARO_SITES_FILE, laro_sites)
                    status = 'Silenciadas' if laro_sites[site_id]['muted'] else 'Activas'
                    laro_send(chat_id, LARO_BRANDING + f"✅ Notificaciones para {laro_sites[site_id]['url']} ahora están: *{status}*.")
                    laro_edit(chat_id, msg_id, LARO_BRANDING + "Selecciona el sitio para silenciar/activar notificaciones:", reply_markup=get_mute_unmute_menu(cid))
            elif cb_data == 'laro_status':
                # Implementar lógica para mostrar estadísticas de visitas recientes
                laro_send(chat_id, LARO_BRANDING + "📊 *Estadísticas de Visitas Recientes*\n\n" + get_visit_statistics(cid))
            elif cb_data == 'laro_threats':
                # Implementar lógica para mostrar solo visitas con score alto
                laro_send(chat_id, LARO_BRANDING + "🚨 *Amenazas Detectadas (Score Alto)*\n\n" + get_threat_visits(cid))
            elif cb_data == 'laro_dorks':
                laro_edit(chat_id, msg_id, LARO_BRANDING + "🔍 *WordPress Dorks - Búsqueda de Vulnerabilidades*\n\nSelecciona un dork predefinido o usa uno personalizado:", reply_markup=get_dorks_menu())
            elif cb_data.startswith('laro_dork_') and cb_data != 'laro_dork_custom' and cb_data != 'laro_dork_target':
                dork_id = cb_data[10:]
                if dork_id in WP_DORKS:
                    dork_data = WP_DORKS[dork_id]
                    laro_send(chat_id, LARO_BRANDING + f"🔍 Buscando: *{dork_data['name']}*\n⏳ Esto puede tardar unos segundos...")
                    results = execute_dork_search(dork_data['dork'])
                    response_text = format_dork_results(dork_data, results)
                    laro_send(chat_id, LARO_BRANDING + response_text, reply_markup=get_dorks_menu())
            elif cb_data == 'laro_dork_custom':
                laro_user_states[chat_id] = {'action': 'waiting_for_custom_dork'}
                laro_send(chat_id, LARO_BRANDING + "🔍 *Dork Personalizado*\n\nEnvía tu dork de Google/DuckDuckGo.\n\nEjemplos:\n• `inurl:wp-config.php filetype:php`\n• `inurl:wp-content/plugins/ site:ejemplo.com`\n• `intitle:\"index of\" wp-content/uploads`")
            elif cb_data == 'laro_dork_target':
                laro_user_states[chat_id] = {'action': 'waiting_for_dork_target'}
                laro_send(chat_id, LARO_BRANDING + "🎯 *Escanear Sitio WordPress*\n\nEnvía la URL del sitio WordPress que quieres analizar.\n\nEjemplo: `https://ejemplo.com`\n\nSe verificarán archivos expuestos, configuraciones inseguras y vulnerabilidades conocidas.")

        elif 'message' in data:
            msg = data['message']
            chat_id = msg['chat']['id']
            text = msg.get('text', '')
            first_name = msg.get('from', {}).get('first_name', 'Usuario')

            cid = get_laro_client_id(chat_id)
            
            # Validar que el cliente existe en laro_config
            if cid and cid not in laro_config:
                logger.error(f"Client ID {cid} found but not in laro_config")
                cid = None

            if text == '/start':
                if not cid:
                    cid = str(uuid.uuid4())
                    laro_config[cid] = {'chat_id': chat_id, 'first_name': first_name, 'muted': False}
                    save_json(LARO_CONFIG_FILE, laro_config)
                    laro_send(chat_id, LARO_BRANDING + f"Hola {first_name}, soy LaroAI, tu monitor enterprise en tiempo real.\n\nPara empezar, registra un sitio web con /addsite.", reply_markup=get_laro_main_menu())
                else:
                    laro_send(chat_id, LARO_BRANDING + f"Hola de nuevo {first_name}. ¿En qué puedo ayudarte?", reply_markup=get_laro_main_menu())
            elif text == '/help':
                laro_send(chat_id, LARO_BRANDING + "📖 *Guía de Uso*\n\nEste bot te permite monitorear visitas a tus sitios web en tiempo real y buscar WordPress vulnerables.\n\n*Comandos:*\n/start - Iniciar y ver menú principal\n/addsite - Añadir un sitio web para monitorear\n/sites - Ver y gestionar tus sitios web\n/status - Ver estadísticas de visitas recientes\n/mute - Silenciar notificaciones de un sitio\n/unmute - Activar notificaciones de un sitio\n/threats - Ver solo visitas con score alto\n/dorks - Buscar WordPress vulnerables con dorks\n/dorkscan <url> - Escanear un sitio WordPress específico\n/removesite - Eliminar un sitio web del monitoreo")
            elif text == '/addsite':
                laro_user_states[chat_id] = {'action': 'waiting_for_site_url'}
                laro_send(chat_id, LARO_BRANDING + "Paso 1/2: Envía la *URL completa* del sitio web a monitorear (ej. https://ejemplo.com):")
            elif text == '/sites':
                sites = {sid: data for sid, data in laro_sites.items() if data['client_id'] == cid}
                if not sites:
                    laro_send(chat_id, LARO_BRANDING + "No tienes sitios web registrados para monitoreo.")
                else:
                    text = LARO_BRANDING + "*Tus Sitios Web Registrados:*\n\n"
                    for sid, site_data in sites.items():
                        text += f"*ID:* `{sid}`\n*URL:* {site_data['url']}\n*API Key:* `{site_data['api_key']}`\n*Notificaciones:* {'🔇 Silenciadas' if site_data.get('muted', False) else '🔊 Activas'}\n\n"
                    laro_send(chat_id, text, reply_markup=get_laro_main_menu())
            elif text == '/status':
                laro_send(chat_id, LARO_BRANDING + "📊 *Estadísticas de Visitas Recientes*\n\n" + get_visit_statistics(cid))
            elif text == '/mute':
                laro_send(chat_id, LARO_BRANDING + "Selecciona el sitio para silenciar/activar notificaciones:", reply_markup=get_mute_unmute_menu(cid))
            elif text == '/unmute':
                laro_send(chat_id, LARO_BRANDING + "Selecciona el sitio para silenciar/activar notificaciones:", reply_markup=get_mute_unmute_menu(cid))
            elif text == '/threats':
                laro_send(chat_id, LARO_BRANDING + "🚨 *Amenazas Detectadas (Score Alto)*\n\n" + get_threat_visits(cid))
            elif text == '/dorks':
                laro_send(chat_id, LARO_BRANDING + "🔍 *WordPress Dorks - Búsqueda de Vulnerabilidades*\n\nSelecciona un dork predefinido o usa uno personalizado:", reply_markup=get_dorks_menu())
            elif text.startswith('/dorkscan '):
                target = text[10:].strip()
                if not target.startswith('http'):
                    target = f'https://{target}'
                laro_send(chat_id, LARO_BRANDING + f"🎯 Escaneando *{target}*...\n⏳ Verificando {len(WP_DORKS)} vectores de vulnerabilidad...")
                results = scan_target_with_dorks(target)
                response_text = format_target_scan_results(target, results)
                laro_send(chat_id, LARO_BRANDING + response_text, reply_markup=get_laro_main_menu())
            elif text.startswith('/removesite'):
                parts = text.split(' ', 1)
                if len(parts) > 1:
                    site_id_to_remove = parts[1].strip()
                    if site_id_to_remove in laro_sites and laro_sites[site_id_to_remove]['client_id'] == cid:
                        url = laro_sites[site_id_to_remove]['url']
                        del laro_sites[site_id_to_remove]
                        save_json(LARO_SITES_FILE, laro_sites)
                        laro_send(chat_id, LARO_BRANDING + f"✅ Sitio *{url}* eliminado del monitoreo.")
                    else:
                        laro_send(chat_id, LARO_BRANDING + "❌ Sitio no encontrado o no autorizado.")
                else:
                    laro_send(chat_id, LARO_BRANDING + "Uso: /removesite <ID_DEL_SITIO>")
            elif text.startswith('/'):
                laro_send(chat_id, LARO_BRANDING + "❌ Comando no reconocido. Usa /help")
            else:
                state = laro_user_states.get(chat_id)
                if state and state['action'] == 'waiting_for_site_url':
                    site_url = text.strip()
                    if not (site_url.startswith('http://') or site_url.startswith('https://')):
                        laro_send(chat_id, LARO_BRANDING + "❌ URL inválida. Por favor, asegúrate de incluir 'http://' o 'https://'.")
                        return '', 200
                    
                    # Generar API Key única para el sitio
                    site_api_key = f"0ev.org: {str(uuid.uuid4())}"
                    site_id = str(uuid.uuid4())[:8] # ID corto para referencia interna

                    laro_sites[site_id] = {'client_id': cid, 'url': site_url, 'api_key': site_api_key, 'muted': False}
                    save_json(LARO_SITES_FILE, laro_sites)
                    laro_user_states[chat_id] = None
                    laro_send(chat_id, LARO_BRANDING + f"✅ Sitio web *{site_url}* agregado exitosamente.\n\n*Tu API Key para este sitio es:* `{site_api_key}`\n\nUsa esta API Key en tu plugin de WordPress o snippet JS.", reply_markup=get_laro_main_menu())
                elif state and state['action'] == 'waiting_for_custom_dork':
                    custom_dork = text.strip()
                    laro_user_states[chat_id] = None
                    laro_send(chat_id, LARO_BRANDING + f"🔍 Buscando: `{custom_dork}`\n⏳ Esto puede tardar unos segundos...")
                    results = execute_dork_search(custom_dork)
                    dork_data = {'name': 'Dork Personalizado', 'dork': custom_dork, 'severity': 'N/A', 'description': 'Búsqueda personalizada'}
                    response_text = format_dork_results(dork_data, results)
                    laro_send(chat_id, LARO_BRANDING + response_text, reply_markup=get_dorks_menu())
                elif state and state['action'] == 'waiting_for_dork_target':
                    target = text.strip()
                    laro_user_states[chat_id] = None
                    if not target.startswith('http'):
                        target = f'https://{target}'
                    laro_send(chat_id, LARO_BRANDING + f"🎯 Escaneando *{target}*...\n⏳ Verificando 13 vectores de vulnerabilidad...")
                    results = scan_target_with_dorks(target)
                    response_text = format_target_scan_results(target, results)
                    laro_send(chat_id, LARO_BRANDING + response_text, reply_markup=get_laro_main_menu())
                else:
                    laro_send(chat_id, LARO_BRANDING + "❌ No entiendo ese mensaje. Usa /help para ver los comandos.")

    except Exception as e:
        logger.error(f"Error in laro_webhook: {e}")
    # Retornar webhook response si hay una disponible
    wr = get_and_clear_webhook_response()
    if wr:
        return jsonify(wr), 200
    return '', 200
# ==============================================
# API ENDPOINTS PARA LaroAI
# =============================================

# Helper para obtener el menú de mute/unmute
def get_mute_unmute_menu(client_id):
    sites = {sid: data for sid, data in laro_sites.items() if data['client_id'] == client_id}
    keyboard = []
    for sid, site_data in sites.items():
        status_text = '🔊 Activas' if site_data.get('muted', False) else '🔇 Silenciadas'
        keyboard.append([{'text': f"{status_text} {site_data['url']}", 'callback_data': f'laro_toggle_mute_{sid}'}])
    keyboard.append([{'text': '⬅️ Volver', 'callback_data': 'laro_main_menu'}])
    return {'inline_keyboard': keyboard}

# Helper para obtener estadísticas de visitas
def get_visit_statistics(client_id):
    client_visits = [visit for visit in laro_visits.values() if visit.get('client_id') == client_id]
    if not client_visits:
        return "No hay visitas registradas aún."

    total_visits = len(client_visits)
    threat_visits = [visit for visit in client_visits if visit.get('score', 0) > 50] # Amenazas si score > 50
    total_threats = len(threat_visits)

    # Contar visitas por sitio
    visits_by_site = {}
    for visit in client_visits:
        site_url = visit.get('site_url', 'Desconocido')
        visits_by_site[site_url] = visits_by_site.get(site_url, 0) + 1
    
    # Contar visitas por país
    visits_by_country = {}
    for visit in client_visits:
        country = visit.get('loc_country', 'Desconocido')
        visits_by_country[country] = visits_by_country.get(country, 0) + 1

    stats_text = f"*Total de Visitas:* {total_visits}\n"
    stats_text += f"*Amenazas Detectadas:* {total_threats}\n\n"
    stats_text += "*Visitas por Sitio:*\n"
    for site, count in visits_by_site.items():
        stats_text += f"  - {site}: {count}\n"
    stats_text += "\n*Visitas por País:*\n"
    for country, count in visits_by_country.items():
        stats_text += f"  - {country}: {count}\n"

    return stats_text

# Helper para obtener visitas con score alto
def get_threat_visits(client_id):
    client_visits = [visit for visit in laro_visits.values() if visit.get('client_id') == client_id and visit.get('score', 0) > 50]
    if not client_visits:
        return "No se han detectado amenazas recientes."

    threat_text = ""
    for visit in sorted(client_visits, key=lambda x: x.get('timestamp', ''), reverse=True)[:10]: # Mostrar las últimas 10 amenazas
        icon = "🔴" if visit.get('score', 0) > 75 else "🟡"
        threat_text += (
            f"{icon} *Amenaza Detectada*\n"
            f"🌐 IP: {visit.get('ip', 'N/A')}\n"
            f"📊 Score: {visit.get('score', 'N/A')}/100\n"
            f"📄 Path: {visit.get('path', 'N/A')}\n"
            f"🌍 Loc: {visit.get('loc_city', 'N/A')}, {visit.get('loc_country', 'N/A')}\n"
            f"🏢 ISP: {visit.get('isp', 'N/A')}\n"
            f"⏰ Time: {datetime.fromisoformat(visit['timestamp']).strftime('%H:%M:%S')}\n"
            f"🔗 {visit.get('site_url', 'N/A')}\n\n"
        )
    return threat_text

@app.route('/api/laro_visit', methods=['POST'])
def laro_visit():
    data = flask_request.get_json()
    api_key = data.get('api_key')
    ip = data.get('ip')
    path = data.get('path')
    user_agent = data.get('user_agent')
    timestamp = data.get('timestamp')
    site_url = data.get('site_url') # Añadir site_url para referencia

    if not all([api_key, ip, path, user_agent, timestamp, site_url]):
        return jsonify({'error': 'Missing data'}), 400

    # 1. Validar la api_key contra los sitios registrados en laro_sites
    client_id = None
    registered_site = None
    for sid, site_data in laro_sites.items():
        if site_data['api_key'] == api_key:
            client_id = site_data['client_id']
            registered_site = site_data
            break

    if not client_id or not registered_site:
        return jsonify({'error': 'Invalid API Key or unregistered site'}), 401

    # Verificar si las notificaciones están silenciadas para este sitio
    if registered_site.get('muted', False):
        return jsonify({'status': 'notifications muted for this site'}), 200

    # 2. Usar la API gratuita de ip-api.com para obtener geolocalización, ISP, ciudad, país
    geo_data = {}
    try:
        geo_response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        geo_response.raise_for_status() # Levantar HTTPError para códigos de estado 4xx/5xx
        geo_data = geo_response.json()
    except requests.exceptions.RequestException as e:
        logger.error(f"Error fetching geo data for IP {ip}: {e}")

    loc_city = geo_data.get('city', 'N/A')
    loc_country = geo_data.get('country', 'N/A')
    isp = geo_data.get('isp', 'N/A')

    # 3. Calcular un score de amenaza/vulnerabilidad
    score = 0

    # Criterio 1: IP en listas negras (simplificado, en un caso real se usaría una API de reputación de IP)
    # Para este ejemplo, usaremos una lista negra dummy
    blacklist_ips = ['1.1.1.1', '2.2.2.2'] # Ejemplo de IPs en lista negra
    if ip in blacklist_ips:
        score += 40

    # Criterio 2: User Agent sospechoso (bot/crawler)
    suspicious_user_agents = ['bot', 'crawler', 'spider', 'headless', 'python-requests']
    if any(ua in user_agent.lower() for ua in suspicious_user_agents):
        score += 30

    # Criterio 3: Path sospechoso (wp-admin, wp-login, xmlrpc.php, .env, etc.)
    suspicious_paths = ['wp-admin', 'wp-login.php', 'xmlrpc.php', '.env', 'wp-config.php', 'admin', 'login']
    if any(sp in path.lower() for sp in suspicious_paths):
        score += 30

    # Asegurar que el score no exceda 100
    score = min(score, 100)

    # Guardar la visita en laro_visits
    visit_id = str(uuid.uuid4())
    laro_visits[visit_id] = {
        'client_id': client_id,
        'site_id': registered_site['api_key'], # Usar la api_key como identificador de sitio para visitas
        'site_url': site_url,
        'ip': ip,
        'path': path,
        'user_agent': user_agent,
        'timestamp': timestamp,
        'loc_city': loc_city,
        'loc_country': loc_country,
        'isp': isp,
        'score': score
    }
    save_json(LARO_VISITS_FILE, laro_visits)

    # 4. Enviar el mensaje formateado al chat_id del usuario que registró ese sitio
    if client_id not in laro_config:
        logger.error(f"Client ID {client_id} not found in laro_config")
        return jsonify({'error': 'Client not found'}), 404
    
    chat_id = laro_config[client_id].get('chat_id')
    if not chat_id:
        logger.error(f"Client ID {client_id} has no chat_id in config")
        return jsonify({'error': 'Client chat_id not found'}), 500
    
    icon = "🟢"
    if score > 75:
        icon = "🔴"
    elif score >= 50:
        icon = "🟡"

    message_text = (
        f"{icon} 0event Enterprise Monitor\n\n"
        f"🌐 IP: {ip}\n"
        f"📊 Score: {score}/100\n"
        f"📄 Path: {path}\n"
        f"🌍 Loc: {loc_city}, {loc_country}\n"
        f"🏢 ISP: {isp}\n"
        f"⏰ Time: {datetime.fromisoformat(timestamp).strftime('%H:%M:%S')}\n"
        f"🔗 {site_url}"
    )

    laro_send(chat_id, message_text)

    return jsonify({'status': 'success', 'score': score}), 200


# Ruta principal para verificar que la app está funcionando
@app.route('/')
def home():
    return "🛡️ 0event - Plataforma de Ciberdefensa Activa"

# =============================================
# SETUP DE WEBHOOKS AUTOMÁTICO
# =============================================
webhooks_configured = False

@app.before_request
def setup_webhooks_once():
    global webhooks_configured
    if webhooks_configured:
        return
    webhooks_configured = True
    try:
        # Webhook Bot Vulnerabilidades
        r1 = requests.post(f"{VULN_API}/setWebhook", json={'url': f"{WEBHOOK_BASE_URL}/{VULN_TOKEN}"}, timeout=10)
        logger.info(f"Vuln webhook: {r1.json()}")
    except Exception as e:
        logger.error(f"Error setting vuln webhook: {e}")
    try:
        # Webhook Bot Monitor
        r2 = requests.post(f"{MON_API}/setWebhook", json={'url': f"{WEBHOOK_BASE_URL}/{MON_TOKEN}"}, timeout=10)
        logger.info(f"Mon webhook: {r2.json()}")
    except Exception as e:
        logger.error(f"Error setting mon webhook: {e}")
    try:
        # Webhook Bot LaroAI
        r3 = requests.post(f"{LARO_API}/setWebhook", json={'url': f"{WEBHOOK_BASE_URL}/{LARO_TOKEN}"}, timeout=10)
        logger.info(f"LaroAI webhook: {r3.json()}")
    except Exception as e:
        logger.error(f"Error setting laro webhook: {e}")


if __name__ == '__main__':
    app.run(debug=True)
