/*
 * =============================================================
 *   License Helper - Programa Auxiliar en C - MLB
 *   UF3 Recuperación - Seguridad de Código
 * =============================================================
 *   Este programa recibe un texto de licencia como argumento
 *   y muestra un resumen. Contiene una vulnerabilidad de
 *   buffer overflow intencionada (strcpy sin verificar tamaño).
 *
 *   Compilación insegura:
 *     gcc license_helper.c -o license_helper_insecure -fno-stack-protector -z execstack -no-pie
 *
 *   Compilación segura:
 *     gcc license_helper.c -o license_helper_secure -fstack-protector-strong -D_FORTIFY_SOURCE=2 -O2 -fPIE -pie -Wl,-z,relro,-z,now
 * =============================================================
 */

#include <stdio.h>
#include <string.h>

int main(int argc, char *argv[]) {
    /* Buffer de tamaño fijo: vulnerable a desbordamiento */
    char buffer[32];

    printf("============================================\n");
    printf("  License Helper - MLB\n");
    printf("  UF3 Recuperacion - Seguridad de Codigo\n");
    printf("============================================\n\n");

    if (argc < 2) {
        printf("Usage: %s <license_text>\n", argv[0]);
        printf("Example: %s \"LIC-001-MLB ProductoX\"\n", argv[0]);
        return 1;
    }

    /*
     * VULNERABILIDAD: strcpy no verifica el tamaño del input.
     * Si argv[1] tiene más de 31 caracteres, desborda 'buffer'
     * y sobreescribe la pila (stack buffer overflow).
     *
     * Versión segura usaría: strncpy(buffer, argv[1], sizeof(buffer) - 1);
     */
    strcpy(buffer, argv[1]);

    printf("License summary: %s\n", buffer);
    printf("Length: %lu characters\n", (unsigned long)strlen(buffer));
    printf("\n[MLB] Processing complete.\n");

    return 0;
}
