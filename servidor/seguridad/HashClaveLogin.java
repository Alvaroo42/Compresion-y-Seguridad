package servidor.seguridad;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

// Guarda la clave de login con PBKDF2, que es lento a propósito para que probar claves robadas salga caro.
// Cada usuario tiene su propia sal, y se añade una pimienta común guardada fuera de servidor_datos.
// Todo viene incluido en Java, sin librerías externas.
public class HashClaveLogin {

    public static final String ALGORITMO = "pbkdf2-sha256";
    public static final int TAM_SALT = 16;
    public static final int TAM_HASH = 32;
    public static final int TAM_PIMIENTA = 32;

    // Coste de PBKDF2-HMAC-SHA256. Se puede subir más adelante sin romper los usuarios antiguos, porque se guarda en su perfil.
    public record Parametros(int iteraciones) {
    }

    public static final Parametros RECOMENDADOS = new Parametros(600_000);

    private static final SecureRandom RANDOM = new SecureRandom();
    private final byte[] pimienta;
    private final byte[] saltFalso = nuevoSalt();

    public HashClaveLogin(byte[] pimienta) {
        if (pimienta == null || pimienta.length != TAM_PIMIENTA) {
            throw new IllegalArgumentException("La pimienta debe tener " + TAM_PIMIENTA + " bytes");
        }
        this.pimienta = pimienta.clone();
    }

    public static byte[] nuevoSalt() {
        byte[] salt = new byte[TAM_SALT];
        RANDOM.nextBytes(salt);
        return salt;
    }

    public static byte[] nuevaPimienta() {
        byte[] pimienta = new byte[TAM_PIMIENTA];
        RANDOM.nextBytes(pimienta);
        return pimienta;
    }

    // hash = PBKDF2(HMAC(pimienta, claveLogin), salt); el HMAC va en Base64 porque PBKDF2 de Java pide char[]
    public byte[] calcular(byte[] claveLogin, byte[] salt, Parametros p) {
        byte[] conPimienta = null;
        char[] entrada = null;
        PBEKeySpec spec = null;
        try {
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(pimienta, "HmacSHA256"));
            conPimienta = hmac.doFinal(claveLogin);
            entrada = Base64.getEncoder().encodeToString(conPimienta).toCharArray();

            spec = new PBEKeySpec(entrada, salt, p.iteraciones(), TAM_HASH * 8);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("No se ha podido calcular el hash de la clave de login", e);
        } finally {
            if (conPimienta != null) {
                Arrays.fill(conPimienta, (byte) 0);
            }
            if (entrada != null) {
                Arrays.fill(entrada, '\0');
            }
            if (spec != null) {
                spec.clearPassword();
            }
        }
    }

    // Recalcula el hash y lo compara con isEqual, que tarda lo mismo acierte o falle
    public boolean verificar(byte[] claveLogin, byte[] salt, Parametros p, byte[] hashGuardado) {
        byte[] calculado = calcular(claveLogin, salt, p);
        try {
            return MessageDigest.isEqual(calculado, hashGuardado);
        } finally {
            Arrays.fill(calculado, (byte) 0);
        }
    }

    // Hace el mismo cálculo para usuarios inexistentes, así el tiempo de respuesta no revela quién está registrado
    public void verificarFalso(byte[] claveLogin) {
        Arrays.fill(calcular(claveLogin, saltFalso, RECOMENDADOS), (byte) 0);
    }
}
