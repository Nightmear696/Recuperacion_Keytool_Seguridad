from flask import Flask, request, jsonify
import jwt
import datetime
import secrets
import os
import json

from models import get_db, init_db, verify_password
from auth import (
    require_auth,
    require_role,
    JWT_SECRET_KEY,
    JWT_ALGORITHM,
    JWT_ISSUER,
)

# Importaciones para firma digital RSA
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env"))

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False


# Rutas a claves RSA desde .env
RSA_PRIVATE_KEY_PATH = os.environ.get("RSA_PRIVATE_KEY_PATH", "crypto/keys/private_key.pem")
RSA_PUBLIC_KEY_PATH = os.environ.get("RSA_PUBLIC_KEY_PATH", "crypto/keys/public_key.pem")
RSA_KEY_PASSPHRASE = os.environ.get("RSA_KEY_PASSPHRASE", "").encode("utf-8") or None

# Resolver rutas relativas al directorio padre del proyecto
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RSA_PRIVATE_KEY_PATH = os.path.join(BASE_DIR, RSA_PRIVATE_KEY_PATH)
RSA_PUBLIC_KEY_PATH = os.path.join(BASE_DIR, RSA_PUBLIC_KEY_PATH)

# Directorio para exports
EXPORTS_DIR = os.path.join(BASE_DIR, "crypto", "exports")
os.makedirs(EXPORTS_DIR, exist_ok=True)


def load_private_key():
    """Carga la clave privada RSA para firmar justificantes."""
    if not os.path.exists(RSA_PRIVATE_KEY_PATH):
        return None
    with open(RSA_PRIVATE_KEY_PATH, "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=RSA_KEY_PASSPHRASE,
        )
    return private_key


def sign_data(data: bytes) -> bytes:
    """Firma datos con la clave privada RSA usando PSS + SHA-256."""
    private_key = load_private_key()
    if not private_key:
        raise RuntimeError("Clave privada RSA no encontrada. Ejecute generate_keys.py primero.")
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return signature


# ============================================================
# ENDPOINT: POST /login
# SEGURO: bcrypt + JWT con claims completos
# ============================================================
@app.route("/login", methods=["POST"])
def login():
    """
    Autentica un usuario y devuelve un token JWT seguro.
    Recibe JSON: {"username": "...", "password": "..."}
    """
    data = request.get_json()
    if not data or "username" not in data or "password" not in data:
        return jsonify({"error": "Se requiere username y password"}), 400

    username = data["username"]
    password = data["password"]

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username,),
    )
    user = cursor.fetchone()
    conn.close()

    if not user:
        return jsonify({"error": "Credenciales inválidas"}), 401

    # Verificación con bcrypt (SEGURO - CWE-256 corregido)
    if not verify_password(password, user["password_hash"]):
        return jsonify({"error": "Credenciales inválidas"}), 401

    # JWT con claims completos (SEGURO - CWE-798 corregido)
    now = datetime.datetime.utcnow()
    token = jwt.encode(
        {
            "sub": user["username"],                    # Subject
            "user_id": user["id"],
            "role": user["role"],                       # Role
            "iss": JWT_ISSUER,                          # Issuer
            "iat": now,                                 # Issued At
            "exp": now + datetime.timedelta(minutes=30),  # Expiración: 30 min
        },
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM,
    )

    return jsonify(
        {
            "message": f"Login exitoso - MLB API Segura",
            "token": token,
            "user": {
                "id": user["id"],
                "username": user["username"],
                "role": user["role"],
            },
            "expires_in": "30 minutos",
        }
    )


# ============================================================
# ENDPOINT: POST /licenses
# SEGURO: Solo admin puede crear licencias (CWE-862 corregido)
# ============================================================
@app.route("/licenses", methods=["POST"])
@require_auth
@require_role("admin")
def create_license(current_user=None):
    """
    Crea una nueva licencia. Solo accesible por admin.
    """
    data = request.get_json()
    required_fields = ["client", "product", "date"]
    if not data or not all(f in data for f in required_fields):
        return jsonify({"error": f"Campos requeridos: {required_fields}"}), 400

    # Validación de entrada (CWE-20 corregido)
    client = data["client"].strip()
    product = data["product"].strip()
    date_str = data["date"].strip()

    if not client or len(client) > 200:
        return jsonify({"error": "Cliente inválido (1-200 caracteres)"}), 400
    if not product or len(product) > 200:
        return jsonify({"error": "Producto inválido (1-200 caracteres)"}), 400

    # Validar formato de fecha
    try:
        datetime.datetime.strptime(date_str, "%Y-%m-%d")
    except ValueError:
        return jsonify({"error": "Formato de fecha inválido. Usar YYYY-MM-DD"}), 400

    # Generar número de licencia con secrets (criptográficamente seguro)
    license_number = "LIC-" + secrets.token_hex(4).upper() + "-MLB"

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO licenses (license_number, client, product, date, owner_id) VALUES (?, ?, ?, ?, ?)",
        (license_number, client, product, date_str, current_user["user_id"]),
    )
    conn.commit()
    license_id = cursor.lastrowid
    conn.close()

    return (
        jsonify(
            {
                "message": "Licencia creada correctamente",
                "license": {
                    "id": license_id,
                    "license_number": license_number,
                    "client": client,
                    "product": product,
                    "date": date_str,
                    "owner_id": current_user["user_id"],
                },
            }
        ),
        201,
    )


# ============================================================
# ENDPOINT: GET /licenses/<id>
# SEGURO: admin ve todo, user solo sus licencias (IDOR corregido)
# ============================================================
@app.route("/licenses/<int:license_id>", methods=["GET"])
@require_auth
def get_license(license_id, current_user=None):
    """
    Consulta una licencia por ID.
    Admin puede ver todas. User solo las suyas (CWE-862 corregido).
    """
    conn = get_db()
    cursor = conn.cursor()

    if current_user["role"] == "admin":
        cursor.execute("SELECT * FROM licenses WHERE id = ?", (license_id,))
    else:
        # User solo puede ver sus propias licencias (IDOR corregido)
        cursor.execute(
            "SELECT * FROM licenses WHERE id = ? AND owner_id = ?",
            (license_id, current_user["user_id"]),
        )

    license_row = cursor.fetchone()
    conn.close()

    if not license_row:
        return jsonify({"error": "Licencia no encontrada o acceso denegado"}), 404

    return jsonify(
        {
            "license": {
                "id": license_row["id"],
                "license_number": license_row["license_number"],
                "client": license_row["client"],
                "product": license_row["product"],
                "date": license_row["date"],
                "owner_id": license_row["owner_id"],
            }
        }
    )


# ============================================================
# ENDPOINT: GET /search?q=texto
# SEGURO: Consultas parametrizadas (CWE-89 corregido)
# ============================================================
@app.route("/search", methods=["GET"])
@require_auth
def search_licenses(current_user=None):
    """
    Busca licencias por cliente o producto.
    USA CONSULTAS PARAMETRIZADAS (SEGURO - CWE-89 corregido).
    """
    query = request.args.get("q", "").strip()
    if not query:
        return jsonify({"error": "Parámetro 'q' requerido"}), 400

    if len(query) > 100:
        return jsonify({"error": "Búsqueda demasiado larga (máx 100 caracteres)"}), 400

    conn = get_db()
    cursor = conn.cursor()

    # Consulta parametrizada (SEGURO)
    search_param = f"%{query}%"

    if current_user["role"] == "admin":
        cursor.execute(
            "SELECT * FROM licenses WHERE client LIKE ? OR product LIKE ?",
            (search_param, search_param),
        )
    else:
        # User solo busca en sus propias licencias
        cursor.execute(
            "SELECT * FROM licenses WHERE (client LIKE ? OR product LIKE ?) AND owner_id = ?",
            (search_param, search_param, current_user["user_id"]),
        )

    results = cursor.fetchall()
    conn.close()

    licenses = []
    for row in results:
        licenses.append(
            {
                "id": row["id"],
                "license_number": row["license_number"],
                "client": row["client"],
                "product": row["product"],
                "date": row["date"],
                "owner_id": row["owner_id"],
            }
        )

    return jsonify({"results": licenses, "count": len(licenses)})


# ============================================================
# ENDPOINT: GET /export/<id>
# SEGURO: Genera justificante con firma digital RSA
# ============================================================
@app.route("/export/<int:license_id>", methods=["GET"])
@require_auth
def export_license(license_id, current_user=None):
    """
    Exporta un justificante de licencia en JSON con firma digital RSA.
    Genera license_<id>.json y license_<id>.sig en crypto/exports/.
    """
    conn = get_db()
    cursor = conn.cursor()

    if current_user["role"] == "admin":
        cursor.execute("SELECT * FROM licenses WHERE id = ?", (license_id,))
    else:
        cursor.execute(
            "SELECT * FROM licenses WHERE id = ? AND owner_id = ?",
            (license_id, current_user["user_id"]),
        )

    license_row = cursor.fetchone()
    conn.close()

    if not license_row:
        return jsonify({"error": "Licencia no encontrada o acceso denegado"}), 404

    # Datos del justificante
    export_data = {
        "justificante": {
            "id": license_row["id"],
            "license_number": license_row["license_number"],
            "client": license_row["client"],
            "product": license_row["product"],
            "date": license_row["date"],
            "owner_id": license_row["owner_id"],
            "exported_at": datetime.datetime.utcnow().isoformat(),
            "exported_by": current_user["sub"],
            "project": "MLB - UF3 Recuperación - API Segura",
        }
    }

    # Serializar a JSON con formato consistente para firma
    json_bytes = json.dumps(export_data, indent=2, ensure_ascii=False).encode("utf-8")

    # Guardar JSON
    json_path = os.path.join(EXPORTS_DIR, f"license_{license_id}.json")
    with open(json_path, "wb") as f:
        f.write(json_bytes)

    # Firmar digitalmente con RSA
    try:
        signature = sign_data(json_bytes)
        sig_path = os.path.join(EXPORTS_DIR, f"license_{license_id}.sig")
        with open(sig_path, "wb") as f:
            f.write(signature)

        import base64
        export_data["firma_digital"] = {
            "algoritmo": "RSA-PSS + SHA-256",
            "archivo_firma": f"license_{license_id}.sig",
            "archivo_datos": f"license_{license_id}.json",
            "firma_base64": base64.b64encode(signature).decode("utf-8"),
        }

        return jsonify(
            {
                "message": "Justificante exportado y firmado correctamente",
                "export": export_data,
                "files": {
                    "json": json_path,
                    "signature": sig_path,
                },
            }
        )

    except RuntimeError as e:
        return jsonify(
            {
                "warning": str(e),
                "message": "Justificante exportado SIN firma digital",
                "export": export_data,
            }
        ), 200


# ============================================================
# ENDPOINT: GET /health
# ============================================================
@app.route("/health", methods=["GET"])
def health():
    """Health check del servicio."""
    keys_exist = os.path.exists(RSA_PRIVATE_KEY_PATH) and os.path.exists(RSA_PUBLIC_KEY_PATH)
    return jsonify(
        {
            "status": "running",
            "version": "2.0.0-SECURE",
            "project": "MLB - UF3 Recuperación - API Segura",
            "rsa_keys_configured": keys_exist,
        }
    )


# ============================================================
# Main
# ============================================================
if __name__ == "__main__":
    init_db()
    print("[MLB] Base de datos inicializada con contraseñas hasheadas (bcrypt).")
    print("[MLB] Usuarios de prueba:")
    print("       admin / Admin_S3cur3! (rol: admin)")
    print("       user1 / User1_S3cur3! (rol: user)")
    print("       user2 / User2_S3cur3! (rol: user)")
    print()
    print(f"[MLB] JWT_SECRET_KEY: {'[OK] configurada' if JWT_SECRET_KEY else '[ERROR] NO configurada'}")
    print(f"[MLB] RSA keys: {'[OK] encontradas' if os.path.exists(RSA_PRIVATE_KEY_PATH) else '[!] No encontradas (ejecute generate_keys.py)'}")
    print("[MLB] Servidor seguro arrancando en http://127.0.0.1:5001")
    print()
    app.run(debug=True, port=5001)
