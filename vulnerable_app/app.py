from flask import Flask, request, jsonify
import jwt
import sqlite3
import datetime
import random
import string
import os
import json

# ============================================================ 1
JWT_SECRET = "super_secret_123"

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "licenses.db")



def get_db():
    """Obtiene conexión a la base de datos SQLite."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Inicializa la base de datos con tablas y usuarios de prueba."""
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS licenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            license_number TEXT NOT NULL,
            client TEXT NOT NULL,
            product TEXT NOT NULL,
            date TEXT NOT NULL,
            owner_id INTEGER NOT NULL,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        )
    """)

    # ============================================================ 2
    cursor.execute("SELECT COUNT(*) FROM users") 
    if cursor.fetchone()[0] == 0:
        cursor.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            ("admin", "admin123", "admin"),
        )
        cursor.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            ("user1", "password1", "user"),
        )
        cursor.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            ("user2", "password2", "user"),
        )

        # Licencias de ejemplo
        cursor.execute(
            "INSERT INTO licenses (license_number, client, product, date, owner_id) VALUES (?, ?, ?, ?, ?)",
            ("LIC-001-MLB", "Empresa Alpha", "ProductoX Pro", "2026-01-15", 2),
        )
        cursor.execute(
            "INSERT INTO licenses (license_number, client, product, date, owner_id) VALUES (?, ?, ?, ?, ?)",
            ("LIC-002-MLB", "Empresa Beta", "ProductoY Enterprise", "2026-03-20", 3),
        )
        cursor.execute(
            "INSERT INTO licenses (license_number, client, product, date, owner_id) VALUES (?, ?, ?, ?, ?)",
            ("LIC-003-MLB", "Empresa Alpha", "ProductoZ Basic", "2026-05-10", 2),
        )

    conn.commit()
    conn.close()


def decode_token(token):
    """Decodifica un token JWT sin validación robusta."""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def get_token_from_request():
    """Extrae el token del header Authorization."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:]
    return None


# ============================================================
# ENDPOINT: POST /login
# ============================================================
@app.route("/login", methods=["POST"])
def login():
    """
    Autentica un usuario y devuelve un token JWT.
    Recibe JSON: {"username": "...", "password": "..."}
    """
    data = request.get_json()
    if not data or "username" not in data or "password" not in data:
        return jsonify({"error": "Se requiere username y password"}), 400

    username = data["username"]
    password = data["password"]

    conn = get_db()
    cursor = conn.cursor()

    # 2
    cursor.execute(
        "SELECT id, username, role FROM users WHERE username = ? AND password = ?",
        (username, password),
    )
    user = cursor.fetchone()
    conn.close()

    if not user:
        return jsonify({"error": "Credenciales inválidas"}), 401

    # 2
    token = jwt.encode(
        {
            "user_id": user["id"],
            "username": user["username"],
            "role": user["role"],
            # Sin expiración definida correctamente
            "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=24),
        },
        JWT_SECRET,
        algorithm="HS256",
    )

    return jsonify(
        {
            "message": f"Login exitoso - MLB API Vulnerable",
            "token": token,
            "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
        }
    )



#ENDPOINT: POST /licenses
@app.route("/licenses", methods=["POST"])
def create_license():
    """
    Crea una nueva licencia.
    Requiere token JWT. No verifica roles (VULNERABLE).
    """
    token = get_token_from_request()
    if not token:
        return jsonify({"error": "Token requerido"}), 401

    payload = decode_token(token)
    if not payload:
        return jsonify({"error": "Token inválido"}), 401

    data = request.get_json()
    required_fields = ["client", "product", "date"]
    if not data or not all(f in data for f in required_fields):
        return jsonify({"error": f"Campos requeridos: {required_fields}"}), 400

    # Generar número de licencia con random inseguro
    license_number = "LIC-" + "".join(random.choices(string.digits, k=6)) + "-MLB"

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO licenses (license_number, client, product, date, owner_id) VALUES (?, ?, ?, ?, ?)",
        (license_number, data["client"], data["product"], data["date"], payload["user_id"]),
    )
    conn.commit()
    license_id = cursor.lastrowid
    conn.close()

    return (
        jsonify(
            {
                "message": "Licencia creada",
                "license": {
                    "id": license_id,
                    "license_number": license_number,
                    "client": data["client"],
                    "product": data["product"],
                    "date": data["date"],
                    "owner_id": payload["user_id"],
                },
            }
        ),
        201,
    )


# ============================================================ 4

@app.route("/licenses/<int:license_id>", methods=["GET"])
def get_license(license_id):
    """
    Consulta una licencia por ID.
    No verifica que la licencia pertenezca al usuario (VULNERABLE - IDOR).
    """
    token = get_token_from_request()
    if not token:
        return jsonify({"error": "Token requerido"}), 401

    payload = decode_token(token)
    if not payload:
        return jsonify({"error": "Token inválido"}), 401

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM licenses WHERE id = ?", (license_id,))
    license_row = cursor.fetchone()
    conn.close()

    if not license_row:
        return jsonify({"error": "Licencia no encontrada"}), 404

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
@app.route("/search", methods=["GET"])
def search_licenses():
    """
    Busca licencias por cliente o producto.
    USA CONCATENACIÓN DIRECTA → SQL Injection (VULNERABLE).
    """
    token = get_token_from_request()
    if not token:
        return jsonify({"error": "Token requerido"}), 401

    payload = decode_token(token)
    if not payload:
        return jsonify({"error": "Token inválido"}), 401

    query = request.args.get("q", "")
    if not query:
        return jsonify({"error": "Parámetro 'q' requerido"}), 400

    conn = get_db()
    cursor = conn.cursor()

    # ⚠️ SQL INJECTION: concatenación directa del input del usuario
    sql = f"SELECT * FROM licenses WHERE client LIKE '%{query}%' OR product LIKE '%{query}%'"
    try:
        cursor.execute(sql)
        results = cursor.fetchall()
    except sqlite3.OperationalError as e:
        conn.close()
        return jsonify({"error": f"Error en la consulta: {str(e)}"}), 500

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
# Genera justificante sin firma digital (INSEGURO).
# ============================================================
@app.route("/export/<int:license_id>", methods=["GET"])
def export_license(license_id):
    """
    Exporta un justificante de licencia en JSON.
    Sin firma digital (VULNERABLE).
    """
    token = get_token_from_request()
    if not token:
        return jsonify({"error": "Token requerido"}), 401

    payload = decode_token(token)
    if not payload:
        return jsonify({"error": "Token inválido"}), 401

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM licenses WHERE id = ?", (license_id,))
    license_row = cursor.fetchone()
    conn.close()

    if not license_row:
        return jsonify({"error": "Licencia no encontrada"}), 404

    export_data = {
        "justificante": {
            "id": license_row["id"],
            "license_number": license_row["license_number"],
            "client": license_row["client"],
            "product": license_row["product"],
            "date": license_row["date"],
            "owner_id": license_row["owner_id"],
            "exported_at": datetime.datetime.utcnow().isoformat(),
            "exported_by": payload["username"],
            "project": "MLB - UF3 Recuperación",
        },
        "signature": None,  # Sin firma digital
    }

    return jsonify(export_data)


# ============================================================
# ENDPOINT: GET / (Página principal)
# ============================================================
@app.route("/", methods=["GET"])
def index():
    """Página principal con información de la API."""
    return jsonify(
        {
            "project": "MLB - UF3 Recuperación - API Vulnerable",
            "version": "1.0.0-VULNERABLE",
            "message": "API de Gestión de Licencias - VERSIÓN VULNERABLE",
            "endpoints": {
                "POST /login": "Autenticación (username + password → JWT)",
                "POST /licenses": "Crear licencia (requiere token)",
                "GET /licenses/<id>": "Consultar licencia (requiere token)",
                "GET /search?q=texto": "Buscar licencias (requiere token)",
                "GET /export/<id>": "Exportar justificante (requiere token)",
                "GET /health": "Estado del servicio",
            },
            "users": {
                "admin": "admin123 (rol: admin)",
                "user1": "password1 (rol: user)",
                "user2": "password2 (rol: user)",
            },
        }
    )


# ============================================================
# ENDPOINT: GET /health
# ============================================================
@app.route("/health", methods=["GET"])
def health():
    """Health check del servicio."""
    return jsonify(
        {
            "status": "running",
            "version": "1.0.0-VULNERABLE",
            "project": "MLB - UF3 Recuperación - API Vulnerable",
        }
    )


# ============================================================
# Main
# ============================================================
if __name__ == "__main__":
    init_db()
    print("[MLB] Base de datos inicializada.")
    print("[MLB] Usuarios de prueba:")
    print("       admin / admin123 (rol: admin)")
    print("       user1 / password1 (rol: user)")
    print("       user2 / password2 (rol: user)")
    print("[MLB] Servidor vulnerable arrancando en http://127.0.0.1:5000")
    print()
    app.run(debug=True, port=5000)
