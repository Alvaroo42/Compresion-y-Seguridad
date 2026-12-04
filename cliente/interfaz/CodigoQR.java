package cliente.interfaz;

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;

/*
 Generador de códigos QR (ISO/IEC 18004) para mostrar en pantalla la dirección otpauth:// de Google
 Authenticator sin usar librerías externas. Solo lo necesario: modo byte, nivel de corrección M (15 %),
 versiones 1 a 10 (hasta 213 bytes) y elección de la máscara con menor penalización.
 Pasos: codificar los datos → añadir corrección Reed-Solomon por bloques → intercalar → colocar los
 patrones fijos (buscadores, temporización, alineación) → colocar los bits en zigzag → aplicar la máscara
 → escribir la información de formato y de versión.
 */
public final class CodigoQR {

    // Corrección M, versiones 1..10: bytes de corrección por bloque y número de bloques
    private static final int[] ECC_POR_BLOQUE = {0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26};
    private static final int[] BLOQUES = {0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5};
    private static final int FORMATO_M = 0;   // bits del nivel M en la información de formato

    private final int version;
    private final int tam;
    private final boolean[][] modulos;    // [fila][columna], true = negro
    private final boolean[][] esFijo;     // módulos de patrones fijos (no llevan datos ni máscara)

    private CodigoQR(int version) {
        this.version = version;
        this.tam = version * 4 + 17;
        this.modulos = new boolean[tam][tam];
        this.esFijo = new boolean[tam][tam];
    }

    // Matriz del QR para un texto; mascara = -1 elige la mejor
    public static boolean[][] generar(String texto, int mascara) {
        byte[] datos = texto.getBytes(StandardCharsets.UTF_8);
        int version = 1;
        while (version <= 10 && capacidadDatos(version) < datos.length + (version < 10 ? 2 : 3)) {
            version++;
        }
        if (version > 10) {
            throw new IllegalArgumentException("Texto demasiado largo para el código QR");
        }
        CodigoQR qr = new CodigoQR(version);
        qr.dibujarPatronesFijos();
        qr.colocarDatos(qr.anadirCorreccion(qr.codificar(datos)));
        if (mascara < 0) {
            int mejorPenalizacion = Integer.MAX_VALUE;
            for (int m = 0; m < 8; m++) {
                qr.aplicarMascara(m);
                qr.dibujarFormato(m);
                int p = qr.penalizacion();
                if (p < mejorPenalizacion) {
                    mejorPenalizacion = p;
                    mascara = m;
                }
                qr.aplicarMascara(m);   // XOR: aplicarla otra vez la deshace
            }
        }
        qr.aplicarMascara(mascara);
        qr.dibujarFormato(mascara);
        return qr.modulos;
    }

    // Imagen lista para un JLabel: 'escala' píxeles por módulo y el margen blanco de 4 módulos que pide la norma
    public static BufferedImage imagen(String texto, int escala) {
        boolean[][] m = generar(texto, -1);
        int lado = (m.length + 8) * escala;
        BufferedImage img = new BufferedImage(lado, lado, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setColor(Color.WHITE);
        g.fillRect(0, 0, lado, lado);
        g.setColor(Color.BLACK);
        for (int y = 0; y < m.length; y++) {
            for (int x = 0; x < m.length; x++) {
                if (m[y][x]) {
                    g.fillRect((x + 4) * escala, (y + 4) * escala, escala, escala);
                }
            }
        }
        g.dispose();
        return img;
    }

    // ------------------------------------------------------------------ tamaños

    private static int modulosDeDatos(int ver) {
        int r = (16 * ver + 128) * ver + 64;
        if (ver >= 2) {
            int nAlin = ver / 7 + 2;
            r -= (25 * nAlin - 10) * nAlin - 55;
            if (ver >= 7) {
                r -= 36;
            }
        }
        return r;
    }

    private static int capacidadDatos(int ver) {
        return modulosDeDatos(ver) / 8 - ECC_POR_BLOQUE[ver] * BLOQUES[ver];
    }

    // ------------------------------------------------------------------ datos

    private byte[] codificar(byte[] datos) {
        int capacidad = capacidadDatos(version);
        Bits b = new Bits(capacidad * 8);
        b.anadir(0b0100, 4);                              // modo byte
        b.anadir(datos.length, version < 10 ? 8 : 16);    // longitud
        for (byte d : datos) {
            b.anadir(d & 0xFF, 8);
        }
        b.anadir(0, Math.min(4, capacidad * 8 - b.n));    // terminador
        b.anadir(0, (8 - b.n % 8) % 8);                   // hasta completar el byte
        for (int relleno = 0xEC; b.n < capacidad * 8; relleno ^= 0xEC ^ 0x11) {
            b.anadir(relleno, 8);
        }
        return b.bytes();
    }

    // Reparte en bloques, calcula la corrección de cada uno e intercala (primero datos, luego corrección)
    private byte[] anadirCorreccion(byte[] datos) {
        int nBloques = BLOQUES[version], ecc = ECC_POR_BLOQUE[version];
        int total = modulosDeDatos(version) / 8;
        int nCortos = nBloques - total % nBloques;
        int largoCorto = total / nBloques;
        byte[] divisor = divisorRS(ecc);
        byte[][] bloques = new byte[nBloques][];
        for (int i = 0, k = 0; i < nBloques; i++) {
            int nDatos = largoCorto - ecc + (i < nCortos ? 0 : 1);
            byte[] bloque = new byte[largoCorto + 1];
            System.arraycopy(datos, k, bloque, 0, nDatos);
            byte[] dat = java.util.Arrays.copyOfRange(datos, k, k + nDatos);
            k += nDatos;
            System.arraycopy(restoRS(dat, divisor), 0, bloque, largoCorto + 1 - ecc, ecc);
            bloques[i] = bloque;
        }
        byte[] resultado = new byte[total];
        int r = 0;
        for (int i = 0; i < largoCorto + 1; i++) {
            for (int j = 0; j < nBloques; j++) {
                if (i != largoCorto - ecc || j >= nCortos) {   // los bloques cortos no tienen ese byte
                    resultado[r++] = bloques[j][i];
                }
            }
        }
        return resultado;
    }

    private static byte[] divisorRS(int grado) {
        byte[] r = new byte[grado];
        r[grado - 1] = 1;
        int raiz = 1;
        for (int i = 0; i < grado; i++) {
            for (int j = 0; j < grado; j++) {
                r[j] = (byte) multGF(r[j] & 0xFF, raiz);
                if (j + 1 < grado) {
                    r[j] ^= r[j + 1];
                }
            }
            raiz = multGF(raiz, 0x02);
        }
        return r;
    }

    private static byte[] restoRS(byte[] datos, byte[] divisor) {
        byte[] r = new byte[divisor.length];
        for (byte b : datos) {
            int factor = (b ^ r[0]) & 0xFF;
            System.arraycopy(r, 1, r, 0, r.length - 1);
            r[r.length - 1] = 0;
            for (int i = 0; i < r.length; i++) {
                r[i] ^= (byte) multGF(divisor[i] & 0xFF, factor);
            }
        }
        return r;
    }

    // Producto en GF(2^8) con el polinomio x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
    private static int multGF(int x, int y) {
        int z = 0;
        for (int i = 7; i >= 0; i--) {
            z = (z << 1) ^ ((z >>> 7) * 0x11D);
            z ^= ((y >>> i) & 1) * x;
        }
        return z;
    }

    // ------------------------------------------------------------------ dibujo

    private void fijo(int x, int y, boolean negro) {
        modulos[y][x] = negro;
        esFijo[y][x] = true;
    }

    private void dibujarPatronesFijos() {
        for (int i = 0; i < tam; i++) {                      // temporización
            fijo(6, i, i % 2 == 0);
            fijo(i, 6, i % 2 == 0);
        }
        int[][] buscadores = {{3, 3}, {tam - 4, 3}, {3, tam - 4}};
        for (int[] c : buscadores) {
            for (int dy = -4; dy <= 4; dy++) {
                for (int dx = -4; dx <= 4; dx++) {
                    int x = c[0] + dx, y = c[1] + dy;
                    if (x >= 0 && x < tam && y >= 0 && y < tam) {
                        int d = Math.max(Math.abs(dx), Math.abs(dy));
                        fijo(x, y, d != 2 && d != 4);
                    }
                }
            }
        }
        int[] alin = posicionesAlineacion();
        for (int i = 0; i < alin.length; i++) {
            for (int j = 0; j < alin.length; j++) {
                boolean esquina = (i == 0 && j == 0) || (i == 0 && j == alin.length - 1) || (i == alin.length - 1 && j == 0);
                if (!esquina) {
                    for (int dy = -2; dy <= 2; dy++) {
                        for (int dx = -2; dx <= 2; dx++) {
                            fijo(alin[i] + dx, alin[j] + dy, Math.max(Math.abs(dx), Math.abs(dy)) != 1);
                        }
                    }
                }
            }
        }
        dibujarFormato(0);                                   // reserva las zonas de formato
        if (version >= 7) {                                  // información de versión
            int resto = version;
            for (int i = 0; i < 12; i++) {
                resto = (resto << 1) ^ ((resto >>> 11) * 0x1F25);
            }
            int bits = version << 12 | resto;
            for (int i = 0; i < 18; i++) {
                boolean bit = ((bits >>> i) & 1) != 0;
                int a = tam - 11 + i % 3, b = i / 3;
                fijo(a, b, bit);
                fijo(b, a, bit);
            }
        }
    }

    private int[] posicionesAlineacion() {
        if (version == 1) {
            return new int[0];
        }
        int n = version / 7 + 2;
        int paso = (version * 8 + n * 3 + 5) / (n * 4 - 4) * 2;
        int[] r = new int[n];
        r[0] = 6;
        for (int i = n - 1, pos = tam - 7; i >= 1; i--, pos -= paso) {
            r[i] = pos;
        }
        return r;
    }

    private void dibujarFormato(int mascara) {
        int datos = FORMATO_M << 3 | mascara;
        int resto = datos;
        for (int i = 0; i < 10; i++) {
            resto = (resto << 1) ^ ((resto >>> 9) * 0x537);
        }
        int bits = (datos << 10 | resto) ^ 0x5412;
        for (int i = 0; i <= 5; i++) {
            fijo(8, i, bit(bits, i));
        }
        fijo(8, 7, bit(bits, 6));
        fijo(8, 8, bit(bits, 7));
        fijo(7, 8, bit(bits, 8));
        for (int i = 9; i < 15; i++) {
            fijo(14 - i, 8, bit(bits, i));
        }
        for (int i = 0; i < 8; i++) {
            fijo(tam - 1 - i, 8, bit(bits, i));
        }
        for (int i = 8; i < 15; i++) {
            fijo(8, tam - 15 + i, bit(bits, i));
        }
        fijo(8, tam - 8, true);                              // módulo oscuro fijo
    }

    // Los bits van en columnas de dos, de derecha a izquierda, subiendo y bajando alternativamente
    private void colocarDatos(byte[] datos) {
        int i = 0;
        for (int derecha = tam - 1; derecha >= 1; derecha -= 2) {
            if (derecha == 6) {
                derecha = 5;                                  // se salta la columna de temporización
            }
            for (int v = 0; v < tam; v++) {
                for (int j = 0; j < 2; j++) {
                    int x = derecha - j;
                    boolean sube = ((derecha + 1) & 2) == 0;
                    int y = sube ? tam - 1 - v : v;
                    if (!esFijo[y][x] && i < datos.length * 8) {
                        modulos[y][x] = bit(datos[i >>> 3], 7 - (i & 7));
                        i++;
                    }
                }
            }
        }
    }

    private void aplicarMascara(int m) {
        for (int y = 0; y < tam; y++) {
            for (int x = 0; x < tam; x++) {
                boolean invertir = switch (m) {
                    case 0 -> (x + y) % 2 == 0;
                    case 1 -> y % 2 == 0;
                    case 2 -> x % 3 == 0;
                    case 3 -> (x + y) % 3 == 0;
                    case 4 -> (x / 3 + y / 2) % 2 == 0;
                    case 5 -> x * y % 2 + x * y % 3 == 0;
                    case 6 -> (x * y % 2 + x * y % 3) % 2 == 0;
                    default -> ((x + y) % 2 + x * y % 3) % 2 == 0;
                };
                if (invertir && !esFijo[y][x]) {
                    modulos[y][x] ^= true;
                }
            }
        }
    }

    // Penalización de la norma (reglas 1, 2 y 4; la 3 se omite): rachas largas, bloques 2x2 y desequilibrio
    private int penalizacion() {
        int p = 0, negros = 0;
        for (int a = 0; a < tam; a++) {
            int rachaF = 1, rachaC = 1;
            for (int b = 0; b < tam; b++) {
                if (modulos[a][b]) {
                    negros++;
                }
                if (b > 0) {
                    rachaF = modulos[a][b] == modulos[a][b - 1] ? rachaF + 1 : 1;
                    rachaC = modulos[b][a] == modulos[b - 1][a] ? rachaC + 1 : 1;
                    p += (rachaF == 5 ? 3 : rachaF > 5 ? 1 : 0) + (rachaC == 5 ? 3 : rachaC > 5 ? 1 : 0);
                }
                if (a > 0 && b > 0 && modulos[a][b] == modulos[a - 1][b] && modulos[a][b] == modulos[a][b - 1]
                        && modulos[a][b] == modulos[a - 1][b - 1]) {
                    p += 3;
                }
            }
        }
        int total = tam * tam;
        p += (Math.abs(negros * 20 - total * 10) + total - 1) / total * 10;
        return p;
    }

    private static boolean bit(int valor, int i) {
        return ((valor >>> i) & 1) != 0;
    }

    private static final class Bits {
        private final byte[] datos;
        private int n;

        Bits(int capacidadBits) {
            datos = new byte[(capacidadBits + 7) / 8];
        }

        void anadir(int valor, int longitud) {
            for (int i = longitud - 1; i >= 0; i--, n++) {
                if (((valor >>> i) & 1) != 0) {
                    datos[n >>> 3] |= (byte) (0x80 >>> (n & 7));
                }
            }
        }

        byte[] bytes() {
            return datos;
        }
    }
}
