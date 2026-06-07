#!/bin/bash
# =============================================================
#   Compilación INSEGURA - MLB
#   UF3 Recuperación - Seguridad de Código
# =============================================================
#   Compila sin protecciones para demostrar con checksec
#   que el binario carece de mitigaciones de seguridad.
# =============================================================

echo "============================================"
echo "  Compilación INSEGURA - MLB"
echo "  UF3 Recuperación - Seguridad de Código"
echo "============================================"
echo ""

gcc license_helper.c -o license_helper_insecure \
    -fno-stack-protector \
    -z execstack \
    -no-pie \
    -D_FORTIFY_SOURCE=0

if [ $? -eq 0 ]; then
    echo "[MLB] ✅ Compilación insegura completada: license_helper_insecure"
    echo "[MLB] Flags usados:"
    echo "       -fno-stack-protector  → Sin canary (stack protector deshabilitado)"
    echo "       -z execstack          → Pila ejecutable (NX deshabilitado)"
    echo "       -no-pie               → Sin PIE (ASLR parcial)"
    echo "       -D_FORTIFY_SOURCE=0   → Sin Fortify"
    echo ""
    echo "[MLB] Ejecutar checksec:"
    echo "       checksec --file=license_helper_insecure"
else
    echo "[MLB] ❌ Error en la compilación"
fi
