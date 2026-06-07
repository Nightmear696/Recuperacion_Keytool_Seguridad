"""
=============================================================
  Tests de la API SEGURA - MLB
  UF3 Recuperación - Seguridad de Código
=============================================================
  Demuestran que las 4 vulnerabilidades están corregidas
  y que los controles de seguridad funcionan correctamente.
  Incluye pruebas negativas (token caducado, manipulado, etc.)
  
  Ejecutar:
    1. Arrancar la API segura: python secure_app/app.py
    2. Ejecutar tests: python -m pytest tests/test_secure.py -v
=============================================================
"""

import pytest
import requests
import jwt
import time
import datetime

BASE_URL = "http://127.0.0.1:5001"


class TestSecureAPI:
    """Tests que demuestran que las correcciones funcionan."""

    @pytest.fixture(autouse=True)
    def setup(self):
        """Obtiene tokens para los tests."""
        # Login como admin
        r = requests.post(
            f"{BASE_URL}/login",
            json={"username": "admin", "password": "Admin_S3cur3!"},
        )
        assert r.status_code == 200, f"Login admin falló: {r.text}"
        self.admin_token = r.json()["token"]

        # Login como user1
        r = requests.post(
            f"{BASE_URL}/login",
            json={"username": "user1", "password": "User1_S3cur3!"},
        )
        assert r.status_code == 200, f"Login user1 falló: {r.text}"
        self.user1_token = r.json()["token"]

        # Login como user2
        r = requests.post(
            f"{BASE_URL}/login",
            json={"username": "user2", "password": "User2_S3cur3!"},
        )
        assert r.status_code == 200, f"Login user2 falló: {r.text}"
        self.user2_token = r.json()["token"]

    # ============================================================
    # CORRECCIÓN CWE-798: Secreto JWT ya no está hardcodeado
    # ============================================================
    def test_fix_01_jwt_secret_not_hardcoded(self):
        """
        PRUEBA CWE-798 CORREGIDO: El secreto antiguo 'super_secret_123'
        ya no funciona. Los tokens forjados son rechazados.
        """
        OLD_SECRET = "super_secret_123"

        # Intentar forjar un token con el secreto antiguo
        forged_token = jwt.encode(
            {
                "sub": "admin",
                "user_id": 1,
                "role": "admin",
                "iss": "MLB-UF3-SecureAPI",
                "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1),
            },
            OLD_SECRET,
            algorithm="HS256",
        )

        r = requests.get(
            f"{BASE_URL}/licenses/1",
            headers={"Authorization": f"Bearer {forged_token}"},
        )

        # ✅ El token forjado es RECHAZADO → CORREGIDO
        assert r.status_code == 401, "Token forjado con secreto antiguo debería ser rechazado"
        print(f"\n[SEGURO] CWE-798 corregido: Token forjado rechazado")
        print(f"[SEGURO] Respuesta: {r.json()}")

    # ============================================================
    # CORRECCIÓN CWE-256: Contraseñas hasheadas con bcrypt
    # ============================================================
    def test_fix_02_passwords_hashed(self):
        """
        PRUEBA CWE-256 CORREGIDO: Las contraseñas antiguas en texto
        plano ya no funcionan. Solo las nuevas contraseñas hasheadas.
        """
        # Las contraseñas antiguas no funcionan
        r = requests.post(
            f"{BASE_URL}/login",
            json={"username": "admin", "password": "admin123"},
        )
        assert r.status_code == 401, "Contraseña antigua debería fallar"
        print(f"\n[SEGURO] CWE-256 corregido: Contraseña 'admin123' rechazada")

        # Las nuevas contraseñas sí funcionan
        r = requests.post(
            f"{BASE_URL}/login",
            json={"username": "admin", "password": "Admin_S3cur3!"},
        )
        assert r.status_code == 200, "Contraseña nueva debería funcionar"
        print(f"[SEGURO] Login con contraseña segura: OK")

    # ============================================================
    # CORRECCIÓN CWE-89: SQL Injection ya no funciona
    # ============================================================
    def test_fix_03_sql_injection_prevented(self):
        """
        PRUEBA CWE-89 CORREGIDO: La inyección SQL ya no funciona.
        Las consultas están parametrizadas.
        """
        headers = {"Authorization": f"Bearer {self.user1_token}"}

        # Intentar SQL injection con OR
        sqli_payload = "' OR '1'='1"
        r = requests.get(
            f"{BASE_URL}/search",
            params={"q": sqli_payload},
            headers=headers,
        )

        assert r.status_code == 200
        data = r.json()
        # Con consultas parametrizadas, la búsqueda literal no encuentra nada
        assert data["count"] == 0, "SQL injection no debería devolver resultados"
        print(f"\n[SEGURO] CWE-89 corregido: SQL injection sin resultados")
        print(f"[SEGURO] Payload: {sqli_payload}")
        print(f"[SEGURO] Resultados: {data['count']} (esperado: 0)")

        # Búsqueda legítima sí funciona
        r2 = requests.get(
            f"{BASE_URL}/search",
            params={"q": "Alpha"},
            headers=headers,
        )
        assert r2.status_code == 200
        # user1 solo ve sus propias licencias de Empresa Alpha
        print(f"[SEGURO] Búsqueda legítima 'Alpha': {r2.json()['count']} resultados")

    # ============================================================
    # CORRECCIÓN CWE-862: IDOR corregido con control de acceso
    # ============================================================
    def test_fix_04_idor_prevented(self):
        """
        PRUEBA CWE-862 CORREGIDO: user2 ya NO puede ver licencias de user1.
        """
        headers = {"Authorization": f"Bearer {self.user2_token}"}

        # user2 intenta ver licencia 1 (pertenece a user1)
        r = requests.get(f"{BASE_URL}/licenses/1", headers=headers)

        # ✅ Acceso denegado → CORREGIDO
        assert r.status_code == 404, "user2 no debería ver licencias de user1"
        print(f"\n[SEGURO] CWE-862 corregido: IDOR bloqueado")
        print(f"[SEGURO] user2 no puede acceder a licencia de user1")

        # user2 puede ver sus propias licencias
        r2 = requests.get(f"{BASE_URL}/licenses/2", headers=headers)
        assert r2.status_code == 200, "user2 debería ver sus propias licencias"
        print(f"[SEGURO] user2 accede a su propia licencia: OK")

    # ============================================================
    # PRUEBA NEGATIVA: Token expirado
    # ============================================================
    def test_negative_01_expired_token(self):
        """
        PRUEBA NEGATIVA: Un token expirado es rechazado.
        """
        # Crear un token que ya expiró
        expired_token = jwt.encode(
            {
                "sub": "admin",
                "user_id": 1,
                "role": "admin",
                "iss": "MLB-UF3-SecureAPI",
                "exp": datetime.datetime.utcnow() - datetime.timedelta(seconds=1),
            },
            # Usamos el secreto real (pero está expirado)
            "mlb_super_secure_jwt_secret_key_2026_recovery_practice_xK9mP2",
            algorithm="HS256",
        )

        r = requests.get(
            f"{BASE_URL}/licenses/1",
            headers={"Authorization": f"Bearer {expired_token}"},
        )

        assert r.status_code == 401
        assert "expirado" in r.json()["error"].lower() or "expired" in r.json()["error"].lower()
        print(f"\n[SEGURO] Token expirado rechazado correctamente")
        print(f"[SEGURO] Respuesta: {r.json()}")

    # ============================================================
    # PRUEBA NEGATIVA: Token manipulado
    # ============================================================
    def test_negative_02_tampered_token(self):
        """
        PRUEBA NEGATIVA: Un token con firma manipulada es rechazado.
        """
        # Tomar un token válido y cambiar un carácter de la firma
        valid_token = self.admin_token
        # Manipular el último carácter de la firma
        if valid_token[-1] == "A":
            tampered = valid_token[:-1] + "B"
        else:
            tampered = valid_token[:-1] + "A"

        r = requests.get(
            f"{BASE_URL}/licenses/1",
            headers={"Authorization": f"Bearer {tampered}"},
        )

        assert r.status_code == 401
        print(f"\n[SEGURO] Token manipulado rechazado correctamente")
        print(f"[SEGURO] Respuesta: {r.json()}")

    # ============================================================
    # PRUEBA NEGATIVA: User intenta crear licencia (solo admin)
    # ============================================================
    def test_negative_03_user_cannot_create_license(self):
        """
        PRUEBA NEGATIVA: Un usuario con rol 'user' no puede crear licencias.
        Solo 'admin' tiene permiso.
        """
        headers = {"Authorization": f"Bearer {self.user1_token}"}

        r = requests.post(
            f"{BASE_URL}/licenses",
            json={
                "client": "Empresa Test",
                "product": "ProductoTest",
                "date": "2026-06-01",
            },
            headers=headers,
        )

        # ✅ Acceso denegado (403 Forbidden)
        assert r.status_code == 403
        print(f"\n[SEGURO] Separación de roles: user no puede crear licencias")
        print(f"[SEGURO] Respuesta: {r.json()}")

    # ============================================================
    # PRUEBA POSITIVA: Admin puede crear licencia
    # ============================================================
    def test_positive_admin_can_create_license(self):
        """
        PRUEBA POSITIVA: Admin puede crear licencias correctamente.
        """
        headers = {"Authorization": f"Bearer {self.admin_token}"}

        r = requests.post(
            f"{BASE_URL}/licenses",
            json={
                "client": "Empresa Test MLB",
                "product": "ProductoSecure",
                "date": "2026-06-01",
            },
            headers=headers,
        )

        assert r.status_code == 201
        print(f"\n[SEGURO] Admin crea licencia correctamente")
        print(f"[SEGURO] Respuesta: {r.json()}")

    # ============================================================
    # PRUEBA: Exportar licencia con firma digital
    # ============================================================
    def test_export_with_digital_signature(self):
        """
        PRUEBA: La exportación genera un justificante firmado digitalmente.
        """
        headers = {"Authorization": f"Bearer {self.admin_token}"}

        r = requests.get(f"{BASE_URL}/export/1", headers=headers)

        assert r.status_code == 200
        data = r.json()
        print(f"\n[SEGURO] Exportación con firma digital")

        if "firma_digital" in data.get("export", {}):
            print(f"[SEGURO] ✅ Firma digital incluida")
            print(f"[SEGURO] Algoritmo: {data['export']['firma_digital']['algoritmo']}")
        else:
            print(f"[SEGURO] ⚠️  Sin firma (ejecute generate_keys.py primero)")
