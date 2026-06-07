#!/bin/bash
# =============================================================
#   Compilación SEGURA - MLB
#   UF3 Recuperación - Seguridad de Código
# =============================================================
#   Compila con todas las protecciones de seguridad habilitadas.
#   checksec mostrará mejora significativa respecto al inseguro.
# =============================================================

echo "============================================"
echo "  Compilación SEGURA - MLB"
echo "  UF3 Recuperación - Seguridad de Código"
echo "============================================"
echo ""

gcc license_helper.c -o license_helper_secure \
    -fstack-protector-strong \
    -D_FORTIFY_SOURCE=2 \
    -O2 \
    -fPIE -pie \
    -Wl,-z,relro,-z,now

if [ $? -eq 0 ]; then
    echo "[MLB] ✅ Compilación segura completada: license_helper_secure"
    echo "[MLB] Flags usados:"
    echo "       -fstack-protector-strong → Canary robusto en funciones con buffers"
    echo "       -D_FORTIFY_SOURCE=2      → Reemplaza funciones inseguras (strcpy→__strcpy_chk)"
    echo "       -O2                      → Optimización (necesaria para FORTIFY)"
    echo "       -fPIE -pie               → Position Independent Executable (ASLR completo)"
    echo "       -Wl,-z,relro,-z,now      → Full RELRO (GOT protegida de sobreescritura)"
    echo ""
    echo "[MLB] Ejecutar checksec:"
    echo "       checksec --file=license_helper_secure"
else
    echo "[MLB] ❌ Error en la compilación"
fi
