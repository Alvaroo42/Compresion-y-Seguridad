package servidor.manejadores;

import com.sun.net.httpserver.HttpExchange;
import comun.Protocolo;
import servidor.almacenamiento.AlmacenUsuarios;
import servidor.seguridad.GestorDobleFactor;
import servidor.seguridad.GestorTokens;
import servidor.seguridad.Totp;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

// POST /2FA (con token): accion=activar (devuelve secreto y URI del QR), confirmar o desactivar (con codigo2FA)
public class ManejadorDobleFactor extends ManejadorBase {

    private final GestorDobleFactor dobleFactor;

    public ManejadorDobleFactor(AlmacenUsuarios almacen, GestorTokens tokens, GestorDobleFactor dobleFactor) {
        super("POST", almacen, tokens);
        this.dobleFactor = dobleFactor;
    }

    @Override
    protected void procesar(HttpExchange ex) throws Exception {
        String usuario = usuarioDelToken(ex);   // el usuario sale del token, nunca de un parámetro
        Properties campos = leerCampos(ex);
        String codigo = campos.getProperty(Protocolo.CAMPO_CODIGO_2FA);
        switch (campos.getProperty(Protocolo.CAMPO_ACCION, "")) {
            case Protocolo.ACCION_ACTIVAR -> {
                byte[] secreto = dobleFactor.iniciarActivacion(usuario);
                Map<String, String> respuesta = new LinkedHashMap<>();
                respuesta.put(Protocolo.CAMPO_SECRETO_2FA, Totp.base32(secreto));
                respuesta.put(Protocolo.CAMPO_URI_2FA, Totp.uri(GestorDobleFactor.EMISOR, usuario, secreto));
                java.util.Arrays.fill(secreto, (byte) 0);
                responderCampos(ex, 200, respuesta);
            }
            case Protocolo.ACCION_CONFIRMAR -> {
                codigoIncorrectoEs400(() -> dobleFactor.confirmarActivacion(usuario, codigo));
                responderTexto(ex, 200, "Verificación en dos pasos activada");
            }
            case Protocolo.ACCION_DESACTIVAR -> {
                codigoIncorrectoEs400(() -> dobleFactor.desactivar(usuario, codigo));
                responderTexto(ex, 200, "Verificación en dos pasos desactivada");
            }
            default -> throw new ErrorHttp(400, "Acción no válida");
        }
    }

    private interface Accion {
        void ejecutar() throws Exception;
    }

    // Aquí ya hay sesión: un código mal escrito es un 400, para que el cliente no lo confunda con un token caducado (401)
    private static void codigoIncorrectoEs400(Accion accion) throws Exception {
        try {
            accion.ejecutar();
        } catch (ErrorHttp e) {
            throw e.estado() == 401 ? new ErrorHttp(400, e.getMessage()) : e;
        }
    }
}
