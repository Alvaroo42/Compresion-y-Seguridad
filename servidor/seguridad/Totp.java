package servidor.seguridad;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

/*
 TOTP (RFC 6238), el algoritmo de Google Authenticator. Servidor y móvil comparten un secreto S de 160 bits.
 Cada 30 segundos los dos calculan el mismo código sin comunicarse:
   T = floor(segundos desde 1970 / 30)                      (paso de tiempo)
   H = HMAC-SHA1(S, T en 8 bytes)                          (RFC 4226, HOTP)
   o = 4 últimos bits de H;  x = H[o..o+3] sin el bit de signo (truncado dinámico)
   código = x mod 10^6, con ceros a la izquierda           (6 dígitos)
 Todo viene en Java (HmacSHA1): no hace falta ninguna librería.
 */
public final class Totp {

    public static final int DIGITOS = 6;
    public static final int PERIODO = 30;      
    public static final int TAM_SECRETO = 20; 
    public static final int VENTANA = 1;       // se acepta el código anterior y el siguiente (desfase del reloj del móvil)
    private static final String ALFABETO_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom RANDOM = new SecureRandom();

    private Totp() {
    }

    public static byte[] nuevoSecreto() {
        byte[] secreto = new byte[TAM_SECRETO];
        RANDOM.nextBytes(secreto);
        return secreto;
    }

    public static long pasoActual() {
        return Math.floorDiv(System.currentTimeMillis() / 1000, PERIODO);
    }

    // Código de 6 dígitos para un paso de tiempo
    public static String codigo(byte[] secreto, long paso) {
        try {
            Mac hmac = Mac.getInstance("HmacSHA1");
            hmac.init(new SecretKeySpec(secreto, "HmacSHA1"));
            byte[] h = hmac.doFinal(ByteBuffer.allocate(8).putLong(paso).array());
            int o = h[h.length - 1] & 0x0F;
            int x = ((h[o] & 0x7F) << 24) | ((h[o + 1] & 0xFF) << 16) | ((h[o + 2] & 0xFF) << 8) | (h[o + 3] & 0xFF);
            return String.format("%0" + DIGITOS + "d", x % 1_000_000);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA1 no disponible", e);
        }
    }

    // Si el código coincide con el de algún paso de la ventana devuelve ese paso; si no, -1.
    // Se comparan TODOS los pasos sin salir antes, para que el tiempo de respuesta no dé pistas.
    public static long verificar(byte[] secreto, String codigo, long pasoReferencia) {
        if (codigo == null || !codigo.matches("[0-9]{" + DIGITOS + "}")) {
            return -1;
        }
        long aceptado = -1;
        for (long paso = pasoReferencia - VENTANA; paso <= pasoReferencia + VENTANA; paso++) {
            if (java.security.MessageDigest.isEqual(codigo(secreto, paso).getBytes(StandardCharsets.US_ASCII), codigo.getBytes(StandardCharsets.US_ASCII))) {
                aceptado = paso;
            }
        }
        return aceptado;
    }

    // Base32 (RFC 4648, sin '='): es como Google Authenticator espera el secreto
    public static String base32(byte[] datos) {
        StringBuilder sb = new StringBuilder();
        int buffer = 0, bits = 0;
        for (byte b : datos) {
            buffer = (buffer << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                sb.append(ALFABETO_BASE32.charAt((buffer >> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) {
            sb.append(ALFABETO_BASE32.charAt((buffer << (5 - bits)) & 31));
        }
        return sb.toString();
    }

    // Dirección otpauth:// que lleva el código QR (formato de Google Authenticator)
    public static String uri(String emisor, String usuario, byte[] secreto) {
        String etiqueta = URLEncoder.encode(emisor + ":" + usuario, StandardCharsets.UTF_8).replace("+", "%20");
        return "otpauth://totp/" + etiqueta + "?secret=" + base32(secreto) + "&issuer=" + URLEncoder.encode(emisor, StandardCharsets.UTF_8)
                + "&algorithm=SHA1&digits=" + DIGITOS + "&period=" + PERIODO;
    }
}
