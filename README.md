# 🔐 UF3 Recuperación — Seguridad de Código — MLB

Práctica de recuperación sobre seguridad de código: API de gestión de licencias con vulnerabilidades intencionadas, correcciones de seguridad, firma digital RSA y análisis de binarios con checksec.

**Iniciales del alumno: MLB**

---

## 📋 Requisitos previos

- Python 3.10 o superior
- GCC (para el Bloque E - checksec)
- checksec (opcional, para análisis de binarios)

## 🚀 Instalación

```bash
# 1. Clonar/descargar el proyecto
cd Recuperacion_Keytool_Seguridad

# 2. Instalar dependencias
pip install -r requirements.txt

# 3. Configurar variables de entorno
# Copiar .env.example a .env y personalizar los valores
cp .env.example .env
# Editar .env con un secreto JWT seguro y passphrase para RSA

# 4. Generar claves RSA para firma digital
python crypto/generate_keys.py
```

## 🔴 Versión Vulnerable (Bloque A)

API con 4 vulnerabilidades intencionadas:

| # | Vulnerabilidad | CWE |
|---|---------------|-----|
| 1 | Secreto JWT hardcodeado | CWE-798 |
| 2 | Contraseñas en texto plano | CWE-256 |
| 3 | SQL Injection en búsqueda | CWE-89 |
| 4 | IDOR - Control de acceso roto | CWE-862 |

### Ejecutar la API vulnerable

```bash
python vulnerable_app/app.py
# Servidor en http://127.0.0.1:5000
```

### Usuarios de prueba (versión vulnerable)

| Usuario | Contraseña | Rol |
|---------|-----------|-----|
| admin | admin123 | admin |
| user1 | password1 | user |
| user2 | password2 | user |

### Tests de vulnerabilidades

```bash
# Con la API vulnerable corriendo en puerto 5000:
python -m pytest tests/test_vulnerable.py -v
```

---

## 🟢 Versión Segura (Bloques B y C)

API con todas las correcciones aplicadas:

- ✅ JWT con secreto en `.env` y claims completos (exp, iss, sub, role)
- ✅ Contraseñas hasheadas con bcrypt
- ✅ Consultas SQL parametrizadas
- ✅ Control de acceso basado en roles y owner_id
- ✅ Firma digital RSA de justificantes

### Ejecutar la API segura

```bash
python secure_app/app.py
# Servidor en http://127.0.0.1:5001
```

### Usuarios de prueba (versión segura)

| Usuario | Contraseña | Rol |
|---------|-----------|-----|
| admin | Admin_S3cur3! | admin |
| user1 | User1_S3cur3! | user |
| user2 | User2_S3cur3! | user |

### Tests de seguridad

```bash
# Con la API segura corriendo en puerto 5001:
python -m pytest tests/test_secure.py -v
```

---

## 🔑 Firma Digital RSA (Bloque C)

### Generar claves

```bash
python crypto/generate_keys.py
```

### Exportar licencia firmada

```bash
# Desde la API segura (puerto 5001):
# 1. Login como admin
curl -X POST http://127.0.0.1:5001/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"Admin_S3cur3!"}'

# 2. Exportar licencia con firma
curl -H "Authorization: Bearer <token>" http://127.0.0.1:5001/export/1
```

### Verificar firma

```bash
python crypto/verify_export.py 1
```

---

## 📊 Análisis CWE (Bloque D)

Documentación completa de 4 vulnerabilidades en `informe/CWE_analysis.md`:

- CWE-798: Hard-coded Credentials
- CWE-89: SQL Injection
- CWE-862: Missing Authorization
- CWE-256: Plaintext Storage of Password

---

## 🛡️ Checksec y Binario C (Bloque E)

### Compilar binarios

```bash
cd checksec

# Compilación insegura
gcc license_helper.c -o license_helper_insecure -fno-stack-protector -z execstack -no-pie

# Compilación segura
gcc license_helper.c -o license_helper_secure -fstack-protector-strong -D_FORTIFY_SOURCE=2 -O2 -fPIE -pie -Wl,-z,relro,-z,now

# Comparar con checksec
checksec --file=license_helper_insecure
checksec --file=license_helper_secure
```

---

## 📁 Estructura del proyecto

```
Recuperacion_Keytool_Seguridad/
├── README.md                       # Este archivo
├── .env.example                    # Plantilla de variables de entorno
├── .gitignore
├── requirements.txt
├── vulnerable_app/                 # Bloque A - API vulnerable
│   └── app.py
├── secure_app/                     # Bloques B y C - API segura
│   ├── app.py
│   ├── models.py
│   └── auth.py
├── crypto/                         # Bloque C - Criptografía
│   ├── generate_keys.py
│   ├── verify_export.py
│   ├── keys/                       # Claves RSA (NO en repo)
│   └── exports/                    # Justificantes firmados
├── checksec/                       # Bloque E - Binario C
│   ├── license_helper.c
│   ├── compile_insecure.sh
│   ├── compile_secure.sh
│   └── checksec_compare.sh
├── tests/                          # Tests automatizados
│   ├── test_vulnerable.py
│   └── test_secure.py
└── informe/                        # Bloques D y F
    ├── CWE_analysis.md
    └── plantilla_informe.md
```

---

## 🧪 Comandos de test rápidos

```bash
# Arrancar API vulnerable y ejecutar tests
python vulnerable_app/app.py &
python -m pytest tests/test_vulnerable.py -v

# Arrancar API segura y ejecutar tests
python secure_app/app.py &
python -m pytest tests/test_secure.py -v

# Generar claves y verificar firma
python crypto/generate_keys.py
# (exportar una licencia desde la API)
python crypto/verify_export.py 1
```

---

*Proyecto MLB — UF3 Recuperación — Seguridad de Código — 2026*
