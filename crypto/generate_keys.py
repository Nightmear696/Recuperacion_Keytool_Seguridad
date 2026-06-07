import os
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from dotenv import load_dotenv

# Cargar .env desde la raíz del proyecto
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(PROJECT_ROOT, ".env"))

KEYS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys")
PASSPHRASE = os.environ.get("RSA_KEY_PASSPHRASE", "").encode("utf-8") or None


def generate_keys():
    """
    Genera un par de claves RSA-2048.
    La clave privada se protege con passphrase del .env.
    """
    print("=" * 60)
    print("  Generador de Claves RSA - MLB")
    print("  UF3 Recuperación - Seguridad de Código")
    print("=" * 60)
    print()

    # Crear directorio de claves
    os.makedirs(KEYS_DIR, exist_ok=True)

    # Generar clave privada RSA-2048
    print("[MLB] Generando clave privada RSA-2048...")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    # Serializar clave privada con cifrado
    if PASSPHRASE:
        encryption = serialization.BestAvailableEncryption(PASSPHRASE)
        print(f"[MLB] Clave privada protegida con passphrase (desde .env)")
    else:
        encryption = serialization.NoEncryption()
        print("[MLB] ⚠️  AVISO: Clave privada SIN passphrase (configure RSA_KEY_PASSPHRASE en .env)")

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )

    private_key_path = os.path.join(KEYS_DIR, "private_key.pem")
    with open(private_key_path, "wb") as f:
        f.write(private_pem)
    print(f"[MLB] ✅ Clave privada guardada en: {private_key_path}")

    # Extraer y serializar clave pública
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    public_key_path = os.path.join(KEYS_DIR, "public_key.pem")
    with open(public_key_path, "wb") as f:
        f.write(public_pem)
    print(f"[MLB] ✅ Clave pública guardada en:  {public_key_path}")

    print()
    print("[MLB] Par de claves RSA generado correctamente.")
    print("[MLB] La clave privada se usa para FIRMAR justificantes.")
    print("[MLB] La clave pública se usa para VERIFICAR firmas.")
    print()

    return private_key_path, public_key_path


if __name__ == "__main__":
    generate_keys()
