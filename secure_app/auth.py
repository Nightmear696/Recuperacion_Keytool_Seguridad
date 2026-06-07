import jwt
import os
import functools
from flask import request, jsonify
from dotenv import load_dotenv

# Cargar variables de entorno desde .env
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env"))

# El secreto se lee desde variable de entorno (SEGURO)
JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY")
if not JWT_SECRET_KEY:
    raise RuntimeError(
        "ERROR: JWT_SECRET_KEY no está configurada. "
        "Copie .env.example a .env y configure un secreto seguro."
    )

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "MLB-UF3-SecureAPI"


def decode_and_validate_token(token: str) -> dict:
    """
    Decodifica y valida completamente un token JWT.
    
    Validaciones:
    - Firma válida con el secreto correcto
    - Token no expirado (exp)
    - Issuer correcto (iss)
    - Subject presente (sub)
    - Role presente
    
    Retorna el payload si es válido, o lanza excepción.
    """
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            options={
                "require": ["exp", "iss", "sub", "role"],
            },
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise ValueError("Token expirado")
    except jwt.InvalidIssuerError:
        raise ValueError("Issuer del token inválido")
    except jwt.MissingRequiredClaimError as e:
        raise ValueError(f"Claim requerido ausente: {e}")
    except jwt.InvalidTokenError as e:
        raise ValueError(f"Token inválido: {e}")


def require_auth(f):
    """
    Decorador que requiere un token JWT válido.
    Inyecta 'current_user' en kwargs con el payload del token.
    """
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Token de autorización requerido. Formato: Bearer <token>"}), 401

        token = auth_header[7:]

        try:
            payload = decode_and_validate_token(token)
        except ValueError as e:
            return jsonify({"error": str(e)}), 401

        kwargs["current_user"] = payload
        return f(*args, **kwargs)

    return decorated


def require_role(required_role: str):
    """
    Decorador que requiere un rol específico.
    Debe usarse DESPUÉS de @require_auth.
    
    Ejemplo:
        @app.route("/admin")
        @require_auth
        @require_role("admin")
        def admin_endpoint(current_user=None):
            ...
    """
    def decorator(f):
        @functools.wraps(f)
        def decorated(*args, **kwargs):
            current_user = kwargs.get("current_user")
            if not current_user:
                return jsonify({"error": "Autenticación requerida"}), 401

            if current_user.get("role") != required_role:
                return jsonify(
                    {
                        "error": f"Acceso denegado. Se requiere rol '{required_role}', "
                        f"pero tu rol es '{current_user.get('role')}'."
                    }
                ), 403

            return f(*args, **kwargs)

        return decorated

    return decorator
