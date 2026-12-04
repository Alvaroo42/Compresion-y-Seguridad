package servidor.seguridad;

import servidor.almacenamiento.AlmacenUsuarios;
import servidor.manejadores.ErrorHttp;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/*
 Doble factor con Google Authenticator (TOTP). A diferencia de la clave de login, el servidor necesita el
 secreto S en claro para calcular el código, así que no se puede guardar un hash. Se guarda CIFRADO:
   k_T = L128(HMAC-SHA256(P, "CyS-2FA|cifrado"))        (P = pimienta, fuera de servidor_datos)
   S*  = iv ‖ AES-GCM_{k_T}(S), con el usuario como dato asociado (no se puede copiar el S* de otro perfil)
 Quien robe solo servidor_datos no obtiene S.
 Protecciones: un mismo código no vale dos veces (se guarda el último paso usado) y tras 5 códigos
 erróneos seguidos la cuenta queda 5 minutos sin poder entrar (un código de 6 dígitos se adivinaría a ciegas).
 */
public class GestorDobleFactor {

    public static final String EMISOR = "Almacen seguro CyS";
    public static final int MAX_FALLOS = 5;
    public static final Duration BLOQUEO = Duration.ofMinutes(5);

    // Campos del perfil
    static final String SECRETO = "totp.secreto";
    static final String PENDIENTE = "totp.pendiente";
    static final String ULTIMO_PASO = "totp.ultimoPaso";

    private record Fallos(int numero, Instant bloqueadoHasta) {
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private final AlmacenUsuarios almacen;
    private final byte[] claveCifrado;
    private final Map<String, Fallos> fallos = new ConcurrentHashMap<>();

    public GestorDobleFactor(AlmacenUsuarios almacen, byte[] pimienta) {
        this.almacen = almacen;
        try {
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(pimienta, "HmacSHA256"));
            this.claveCifrado = Arrays.copyOf(hmac.doFinal("CyS-2FA|cifrado".getBytes(StandardCharsets.UTF_8)), 16);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static boolean activo(Properties perfil) {
        return perfil != null && perfil.getProperty(SECRETO) != null;
    }

    // Paso 1 de la activación: secreto nuevo, guardado como "pendiente" hasta que el usuario demuestre que lo tiene
    public synchronized byte[] iniciarActivacion(String usuario) throws IOException, ErrorHttp {
        if (activo(almacen.leerPerfil(usuario))) {
            throw new ErrorHttp(409, "La verificación en dos pasos ya está activada");
        }
        byte[] secreto = Totp.nuevoSecreto();
        almacen.actualizarPerfil(usuario, Map.of(PENDIENTE, cifrar(usuario, secreto)), Set.of());
        return secreto;
    }

    // Paso 2: el usuario escribe el primer código que le da la aplicación; si cuadra, el secreto pasa a activo
    public synchronized void confirmarActivacion(String usuario, String codigo) throws IOException, ErrorHttp {
        Properties perfil = almacen.leerPerfil(usuario);
        String pendiente = perfil.getProperty(PENDIENTE);
        if (pendiente == null) {
            throw new ErrorHttp(400, "Primero hay que iniciar la activación");
        }
        comprobarBloqueo(usuario);
        long paso = Totp.verificar(descifrar(usuario, pendiente), codigo, Totp.pasoActual());
        if (paso < 0) {
            fallo(usuario);
            throw new ErrorHttp(401, "Código de verificación incorrecto");
        }
        fallos.remove(usuario);
        almacen.actualizarPerfil(usuario, Map.of(SECRETO, pendiente, ULTIMO_PASO, String.valueOf(paso)), Set.of(PENDIENTE));
    }

    // Comprueba el código en el login. Lanza 401 (incorrecto o repetido) o 429 (demasiados intentos)
    public synchronized void comprobar(String usuario, Properties perfil, String codigo) throws IOException, ErrorHttp {
        comprobarBloqueo(usuario);
        long paso = Totp.verificar(descifrar(usuario, perfil.getProperty(SECRETO)), codigo, Totp.pasoActual());
        long ultimo = Long.parseLong(perfil.getProperty(ULTIMO_PASO, "-1"));
        if (paso < 0 || paso <= ultimo) {   // incorrecto, o ya usado (alguien lo ha visto y lo repite)
            fallo(usuario);
            throw new ErrorHttp(401, "Código de verificación incorrecto o ya usado");
        }
        fallos.remove(usuario);
        almacen.actualizarPerfil(usuario, Map.of(ULTIMO_PASO, String.valueOf(paso)), Set.of());
    }

    // Desactivar exige un código válido: con solo el token robado no se puede quitar la protección
    public synchronized void desactivar(String usuario, String codigo) throws IOException, ErrorHttp {
        Properties perfil = almacen.leerPerfil(usuario);
        if (!activo(perfil)) {
            throw new ErrorHttp(400, "La verificación en dos pasos no está activada");
        }
        comprobar(usuario, perfil, codigo);
        almacen.actualizarPerfil(usuario, Map.of(), Set.of(SECRETO, ULTIMO_PASO, PENDIENTE));
    }

    // ------------------------------------------------------------------ auxiliares

    private void comprobarBloqueo(String usuario) throws ErrorHttp {
        Fallos f = fallos.get(usuario);
        if (f != null && f.bloqueadoHasta() != null) {
            if (Instant.now().isBefore(f.bloqueadoHasta())) {
                throw new ErrorHttp(429, "Demasiados códigos incorrectos. Espera unos minutos");
            }
            fallos.remove(usuario);
        }
    }

    private void fallo(String usuario) {
        fallos.merge(usuario, new Fallos(1, null), (viejo, nuevo) -> {
            int n = viejo.numero() + 1;
            return new Fallos(n, n >= MAX_FALLOS ? Instant.now().plus(BLOQUEO) : null);
        });
    }

    private String cifrar(String usuario, byte[] secreto) {
        try {
            byte[] iv = new byte[12];
            RANDOM.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(claveCifrado, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(usuario.getBytes(StandardCharsets.UTF_8));
            byte[] cifrado = c.doFinal(secreto);
            return Base64.getEncoder().encodeToString(ByteBuffer.allocate(12 + cifrado.length).put(iv).put(cifrado).array());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private byte[] descifrar(String usuario, String guardado) throws ErrorHttp {
        try {
            byte[] datos = Base64.getDecoder().decode(guardado);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(claveCifrado, "AES"), new GCMParameterSpec(128, datos, 0, 12));
            c.updateAAD(usuario.getBytes(StandardCharsets.UTF_8));
            return c.doFinal(datos, 12, datos.length - 12);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            System.err.println("Secreto TOTP dañado o de otra pimienta para " + usuario);
            throw new ErrorHttp(500, "Error interno del servidor");
        }
    }
}
