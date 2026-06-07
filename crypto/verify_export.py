import os
import sys
import json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from dotenv import load_dotenv

# Cargar .env desde la raíz del proyecto
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(PROJECT_ROOT, ".env"))

KEYS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys")
EXPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "exports")
PUBLIC_KEY_PATH = os.path.join(KEYS_DIR, "public_key.pem")


def load_public_key():
    """Carga la clave pública RSA para verificar firmas."""
    if not os.path.exists(PUBLIC_KEY_PATH):
        print(f"[MLB] ❌ ERROR: No se encontró la clave pública en {PUBLIC_KEY_PATH}")
        print("[MLB] Ejecute primero: python crypto/generate_keys.py")
        sys.exit(1)

    with open(PUBLIC_KEY_PATH, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    return public_key


def verify_signature(data: bytes, signature: bytes) -> bool:
    """
    Verifica una firma RSA-PSS + SHA-256.
    Retorna True si la firma es válida, False si no.
    """
    public_key = load_public_key()
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def verify_export(license_id: int):
    """
    Verifica la firma de un justificante exportado.
    Realiza dos verificaciones:
    1. Con el archivo original (debe pasar ✅)
    2. Con el archivo modificado (debe fallar ❌)
    """
    print("=" * 60)
    print("  Verificador de Firma Digital - MLB")
    print("  UF3 Recuperación - Seguridad de Código")
    print("=" * 60)
    print()

    json_path = os.path.join(EXPORTS_DIR, f"license_{license_id}.json")
    sig_path = os.path.join(EXPORTS_DIR, f"license_{license_id}.sig")

    # Verificar que existen los archivos
    if not os.path.exists(json_path):
        print(f"[MLB] ❌ No se encontró: {json_path}")
        print("[MLB] Primero exporte una licencia desde la API segura.")
        return False

    if not os.path.exists(sig_path):
        print(f"[MLB] ❌ No se encontró: {sig_path}")
        return False

    # Leer archivos
    with open(json_path, "rb") as f:
        original_data = f.read()

    with open(sig_path, "rb") as f:
        signature = f.read()

    print(f"[MLB] Archivo de datos: {json_path}")
    print(f"[MLB] Archivo de firma: {sig_path}")
    print(f"[MLB] Tamaño datos: {len(original_data)} bytes")
    print(f"[MLB] Tamaño firma: {len(signature)} bytes")
    print()

    # ============================================================
    # PRUEBA 1: Verificar firma con datos originales (debe pasar)
    # ============================================================
    print("-" * 60)
    print("PRUEBA 1: Verificación con datos ORIGINALES")
    print("-" * 60)

    result = verify_signature(original_data, signature)
    if result:
        print("[MLB] ✅ FIRMA VÁLIDA - El justificante NO ha sido modificado.")
    else:
        print("[MLB] ❌ FIRMA INVÁLIDA - El justificante ha sido alterado.")
    print()


    print("-" * 60)
    print("PRUEBA 2: Verificación con datos MODIFICADOS")
    print("-" * 60)

    modified_data_dict = json.loads(original_data)
    original_client = modified_data_dict["justificante"]["client"]
    modified_data_dict["justificante"]["client"] = "EMPRESA FALSIFICADA"
    modified_data = json.dumps(modified_data_dict, indent=2, ensure_ascii=False).encode("utf-8")

    print(f"[MLB] Cliente original: '{original_client}'")
    print(f"[MLB] Cliente modificado: 'EMPRESA FALSIFICADA'")

    result_modified = verify_signature(modified_data, signature)
    if result_modified:
        print("[MLB] ⚠️  FIRMA VÁLIDA (esto no debería pasar)")
    else:
        print("[MLB] ✅ FIRMA INVÁLIDA - La modificación ha sido detectada correctamente.")
    print()

    # ============================================================
    # Resumen
    # ============================================================
    print("=" * 60)
    print("RESUMEN DE VERIFICACIÓN")
    print("=" * 60)
    print(f"  Datos originales:   {'✅ Firma válida' if result else '❌ Firma inválida'}")
    print(f"  Datos modificados:  {'✅ Firma inválida (correcto)' if not result_modified else '❌ Firma válida (error)'}")
    print()

    if result and not result_modified:
        print("[MLB] ✅ La firma digital funciona correctamente.")
        print("[MLB] Se demuestra que cualquier modificación del justificante")
        print("      es detectada al verificar la firma.")
    else:
        print("[MLB] ❌ Hay un problema con la verificación de firma.")

    return result and not result_modified


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python verify_export.py <license_id>")
        print("Ejemplo: python verify_export.py 1")
        sys.exit(1)

    try:
        license_id = int(sys.argv[1])
    except ValueError:
        print("Error: El ID de licencia debe ser un número entero.")
        sys.exit(1)

    verify_export(license_id)
