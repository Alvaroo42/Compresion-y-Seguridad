package servidor.seguridad;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

// Tokens de sesión aleatorios (SecureRandom) que se dan al hacer login y caducan a los 30 minutos.
// Se guardan solo en memoria, y el servidor saca de ellos quién hace cada petición.
public class GestorTokens {

    public static final Duration VALIDEZ_POR_DEFECTO = Duration.ofMinutes(30);
    private static final int TAM_TOKEN = 32;

    private record Sesion(String usuario, Instant caducidad) {
    }

    private final Map<String, Sesion> sesiones = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final Duration validez;

    public GestorTokens(Duration validez) {
        this.validez = validez;
    }

    public Duration validez() {
        return validez;
    }

    public String crear(String usuario) {
        borrarCaducados();
        byte[] bytes = new byte[TAM_TOKEN];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        sesiones.put(token, new Sesion(usuario, Instant.now().plus(validez)));
        return token;
    }

    // Devuelve el usuario del token, o null si no existe o ha caducado (y entonces lo borra)
    public String usuarioDe(String token) {
        if (token == null) {
            return null;
        }
        Sesion sesion = sesiones.get(token);
        if (sesion == null) {
            return null;
        }
        if (Instant.now().isAfter(sesion.caducidad())) {
            sesiones.remove(token);
            return null;
        }
        return sesion.usuario();
    }

    private void borrarCaducados() {
        Instant ahora = Instant.now();
        sesiones.values().removeIf(sesion -> ahora.isAfter(sesion.caducidad()));
    }
}
