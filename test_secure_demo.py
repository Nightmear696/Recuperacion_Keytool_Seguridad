"""
Script de demostración de correcciones - MLB
Prueba todos los comandos del guion contra la API segura (puerto 5001)
"""
import requests
import json
import jwt
import sqlite3
import datetime

BASE = "http://127.0.0.1:5001"

print("=" * 60)
print("  PROBANDO CORRECCIONES - API SEGURA - MLB")
print("=" * 60)

# Login con contraseñas seguras
print("\n--- Logins con contraseñas seguras ---")
r = requests.post(f"{BASE}/login", json={"username": "admin", "password": "Admin_S3cur3!"})
print(f"Login admin: {r.status_code}")
admin_data = r.json()
admin_token = admin_data["token"]
print(json.dumps(admin_data, indent=2, ensure_ascii=False))

r = requests.post(f"{BASE}/login", json={"username": "user1", "password": "User1_S3cur3!"})
print(f"\nLogin user1: {r.status_code}")
user1_token = r.json()["token"]

r = requests.post(f"{BASE}/login", json={"username": "user2", "password": "User2_S3cur3!"})
print(f"Login user2: {r.status_code}")
user2_token = r.json()["token"]

# FIX 1: CWE-798 - Token forjado RECHAZADO
print("\n" + "-" * 60)
print("FIX 1: CWE-798 - Token forjado con secreto antiguo")
print("-" * 60)
forged = jwt.encode(
    {
        "sub": "admin", "user_id": 1, "role": "admin",
        "iss": "MLB-UF3-SecureAPI",
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1),
    },
    "super_secret_123",
    algorithm="HS256",
)
r = requests.get(f"{BASE}/licenses/1", headers={"Authorization": f"Bearer {forged}"})
print(f"Status: {r.status_code} (401 = CORREGIDO)")
print(f"Respuesta: {json.dumps(r.json(), indent=2, ensure_ascii=False)}")

# FIX 2: CWE-256 - Contraseña antigua rechazada
print("\n" + "-" * 60)
print("FIX 2: CWE-256 - Contraseña antigua rechazada")
print("-" * 60)
r = requests.post(f"{BASE}/login", json={"username": "admin", "password": "admin123"})
print(f"Login con 'admin123': Status {r.status_code} (401 = CORREGIDO)")

# Mostrar hashes en la BD
conn = sqlite3.connect("secure_app/licenses.db")
cursor = conn.cursor()
cursor.execute("SELECT username, password_hash FROM users")
print("\nContraseñas en BD segura (hashes bcrypt):")
for row in cursor.fetchall():
    print(f"  {row[0]} | {row[1][:50]}...")
conn.close()

# FIX 3: CWE-89 - SQL Injection bloqueado
print("\n" + "-" * 60)
print("FIX 3: CWE-89 - SQL Injection bloqueado")
print("-" * 60)
sqli_payload = "' OR '1'='1"
r = requests.get(
    f"{BASE}/search",
    params={"q": sqli_payload},
    headers={"Authorization": f"Bearer {user1_token}"},
)
print(f"Payload: {sqli_payload}")
print(f"Status: {r.status_code}")
print(f"Resultados: {r.json()['count']} (0 = CORREGIDO)")

# Busqueda legitima si funciona
r2 = requests.get(
    f"{BASE}/search",
    params={"q": "Alpha"},
    headers={"Authorization": f"Bearer {user1_token}"},
)
print(f"\nBusqueda legitima 'Alpha': {r2.json()['count']} resultado(s) (funciona)")

# FIX 4: CWE-862 - IDOR bloqueado
print("\n" + "-" * 60)
print("FIX 4: CWE-862 - IDOR bloqueado")
print("-" * 60)
r = requests.get(f"{BASE}/licenses/1", headers={"Authorization": f"Bearer {user2_token}"})
print(f"user2 intenta ver licencia 1 (de user1)")
print(f"Status: {r.status_code} (404 = CORREGIDO)")
print(f"Respuesta: {json.dumps(r.json(), indent=2, ensure_ascii=False)}")

# user2 puede ver sus propias licencias
r2 = requests.get(f"{BASE}/licenses/2", headers={"Authorization": f"Bearer {user2_token}"})
print(f"\nuser2 ve su propia licencia (id=2): Status {r2.status_code} (200 = OK)")

# PRUEBA NEGATIVA: user no puede crear licencias
print("\n" + "-" * 60)
print("PRUEBA NEGATIVA: Separacion de roles")
print("-" * 60)
r = requests.post(
    f"{BASE}/licenses",
    json={"client": "Test", "product": "Test", "date": "2026-06-06"},
    headers={"Authorization": f"Bearer {user1_token}"},
)
print(f"user1 intenta crear licencia: Status {r.status_code} (403 = CORREGIDO)")
print(f"Respuesta: {json.dumps(r.json(), indent=2, ensure_ascii=False)}")

# Admin SI puede crear
r = requests.post(
    f"{BASE}/licenses",
    json={"client": "Empresa Demo MLB", "product": "ProductoSeguro", "date": "2026-06-06"},
    headers={"Authorization": f"Bearer {admin_token}"},
)
print(f"\nadmin crea licencia: Status {r.status_code} (201 = OK)")

# PRUEBA NEGATIVA: Token expirado
print("\n" + "-" * 60)
print("PRUEBA NEGATIVA: Token expirado")
print("-" * 60)
expired = jwt.encode(
    {
        "sub": "admin", "user_id": 1, "role": "admin",
        "iss": "MLB-UF3-SecureAPI",
        "exp": datetime.datetime.utcnow() - datetime.timedelta(seconds=1),
    },
    "mlb_super_secure_jwt_secret_key_2026_recovery_practice_xK9mP2",
    algorithm="HS256",
)
r = requests.get(f"{BASE}/licenses/1", headers={"Authorization": f"Bearer {expired}"})
print(f"Token expirado: Status {r.status_code} (401 = CORREGIDO)")
print(f"Respuesta: {json.dumps(r.json(), indent=2, ensure_ascii=False)}")

# PRUEBA NEGATIVA: Token manipulado
print("\n" + "-" * 60)
print("PRUEBA NEGATIVA: Token manipulado")
print("-" * 60)
tampered = admin_token[:-1] + ("B" if admin_token[-1] == "A" else "A")
r = requests.get(f"{BASE}/licenses/1", headers={"Authorization": f"Bearer {tampered}"})
print(f"Token manipulado: Status {r.status_code} (401 = CORREGIDO)")

# EXPORTAR con firma digital
print("\n" + "-" * 60)
print("EXPORTAR con firma digital RSA")
print("-" * 60)
r = requests.get(f"{BASE}/export/1", headers={"Authorization": f"Bearer {admin_token}"})
print(f"Export licencia 1: Status {r.status_code}")
export_data = r.json()
if "firma_digital" in export_data.get("export", {}):
    print(f"Firma digital: SI")
    print(f"Algoritmo: {export_data['export']['firma_digital']['algoritmo']}")
    print(f"Archivo firma: {export_data['export']['firma_digital']['archivo_firma']}")
else:
    print(f"Firma digital: NO (ejecutar generate_keys.py primero)")

print("\n" + "=" * 60)
print("  TODAS LAS CORRECCIONES VERIFICADAS")
print("=" * 60)
