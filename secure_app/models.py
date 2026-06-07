import bcrypt
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "licenses.db")


def hash_password(plain_password: str) -> str:
    """
    Hashea una contraseña usando bcrypt con sal generada automáticamente.
    
    bcrypt incluye sal aleatoria en cada hash, lo que previene ataques
    con rainbow tables y hace que dos usuarios con la misma contraseña
    tengan hashes diferentes.
    """
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verifica una contraseña contra su hash bcrypt.
    Retorna True si coincide, False en caso contrario.
    """
    return bcrypt.checkpw(
        plain_password.encode("utf-8"), hashed_password.encode("utf-8")
    )


def get_db():
    """Obtiene conexión a la base de datos SQLite."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """
    Inicializa la base de datos con tablas y usuarios de prueba.
    Las contraseñas se almacenan hasheadas con bcrypt (SEGURO).
    """
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS licenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            license_number TEXT UNIQUE NOT NULL,
            client TEXT NOT NULL,
            product TEXT NOT NULL,
            date TEXT NOT NULL,
            owner_id INTEGER NOT NULL,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        )
    """)

    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        # Contraseñas hasheadas con bcrypt (SEGURO)
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            ("admin", hash_password("Admin_S3cur3!"), "admin"),
        )
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            ("user1", hash_password("User1_S3cur3!"), "user"),
        )
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            ("user2", hash_password("User2_S3cur3!"), "user"),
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
