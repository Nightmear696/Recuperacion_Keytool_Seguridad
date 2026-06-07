#!/bin/bash
# =============================================================
#   Comparativa checksec - MLB
#   UF3 Recuperación - Seguridad de Código
# =============================================================

echo "============================================"
echo "  Comparativa checksec - MLB"
echo "  UF3 Recuperación - Seguridad de Código"
echo "============================================"
echo ""

echo "--- Binario INSEGURO ---"
checksec --file=license_helper_insecure
echo ""

echo "--- Binario SEGURO ---"
checksec --file=license_helper_secure
echo ""

echo "============================================"
echo "  Explicación de mitigaciones"
echo "============================================"
echo ""
echo "NX (No Execute):"
echo "  Previene la ejecución de código en regiones de memoria"
echo "  como la pila (stack). Si un atacante inyecta shellcode"
echo "  en la pila, NX impide su ejecución."
echo ""
echo "Canary (Stack Protector):"
echo "  Valor centinela colocado entre las variables locales y la"
echo "  dirección de retorno. Si un buffer overflow sobreescribe"
echo "  el canary, el programa detecta la corrupción y aborta."
echo ""
echo "PIE (Position Independent Executable):"
echo "  Permite ASLR completo: el código del programa se carga en"
echo "  direcciones aleatorias. Dificulta ataques ROP y return-to-libc."
echo ""
echo "RELRO (Relocation Read-Only):"
echo "  Protege la GOT (Global Offset Table) haciéndola de solo"
echo "  lectura. Full RELRO resuelve todas las relocaciones al"
echo "  inicio e impide ataques GOT overwrite."
echo ""
echo "Fortify:"
echo "  Reemplaza funciones inseguras (strcpy, sprintf, etc.) por"
echo "  versiones que verifican tamaños en tiempo de compilación y"
echo "  ejecución. Detecta desbordamientos que strcpy no detectaría."
