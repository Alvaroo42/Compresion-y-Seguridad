package servidor.manejadores;

import com.sun.net.httpserver.HttpExchange;
import comun.Protocolo;
import servidor.almacenamiento.AlmacenUsuarios;
import servidor.almacenamiento.AlmacenUsuarios.ArchivoGuardado;
import servidor.seguridad.GestorTokens;
import servidor.seguridad.HashClaveLogin;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

// POST /LOGIN (sin token): si el hash coincide devuelve token, claves y lista de archivos; si no, 401 genérico
public class ManejadorLogin extends ManejadorBase {

    public static final String MENSAJE_INCORRECTO = "Usuario o clave incorrectos";

    private final HashClaveLogin hash;

    public ManejadorLogin(AlmacenUsuarios almacen, GestorTokens tokens, HashClaveLogin hash) {
        super("POST", almacen, tokens);
        this.hash = hash;
    }

    @Override
    protected void procesar(HttpExchange ex) throws Exception {
        Properties campos = leerCampos(ex);
        String usuario = campos.getProperty(Protocolo.CAMPO_USUARIO);
        byte[] claveLogin = binario(campos.getProperty(Protocolo.CAMPO_CLAVE_LOGIN), Protocolo.TAM_CLAVE_LOGIN, Protocolo.TAM_CLAVE_LOGIN);

        Properties perfil = Protocolo.usuarioValido(usuario) ? almacen.leerPerfil(usuario) : null;
        if (perfil == null) {
            hash.verificarFalso(claveLogin);
            throw new ErrorHttp(401, MENSAJE_INCORRECTO);
        }
        Base64.Decoder b64 = Base64.getDecoder();
        HashClaveLogin.Parametros p = new HashClaveLogin.Parametros(
                Integer.parseInt(perfil.getProperty("pbkdf2.iteraciones")));
        if (!HashClaveLogin.ALGORITMO.equals(perfil.getProperty("algoritmo"))
                || !hash.verificar(claveLogin, b64.decode(perfil.getProperty("salt")), p, b64.decode(perfil.getProperty("hashLogin")))) {
            throw new ErrorHttp(401, MENSAJE_INCORRECTO);
        }


        Map<String, String> respuesta = new LinkedHashMap<>();
        respuesta.put(Protocolo.CAMPO_TOKEN, tokens.crear(usuario));
        respuesta.put(Protocolo.CAMPO_VALIDEZ_TOKEN, String.valueOf(tokens.validez().toSeconds()));
        respuesta.put(Protocolo.CAMPO_CLAVE_PUBLICA, perfil.getProperty("clavePublica"));
        respuesta.put(Protocolo.CAMPO_CLAVE_PRIVADA_CIFRADA, perfil.getProperty("clavePrivadaCifrada"));
        anadirLista(respuesta, almacen.listar(usuario));
        responderCampos(ex, 200, respuesta);
    }

    // Añade la lista de archivos numerada: archivos=N y archivo.i.id/.nombre/.claveAESCifrada/.emisor/.firma
    static void anadirLista(Map<String, String> respuesta, List<ArchivoGuardado> archivos) {
        respuesta.put(Protocolo.CAMPO_ARCHIVOS, String.valueOf(archivos.size()));
        for (int i = 0; i < archivos.size(); i++) {
            ArchivoGuardado a = archivos.get(i);
            String prefijo = Protocolo.PREFIJO_ARCHIVO + i;
            respuesta.put(prefijo + Protocolo.SUFIJO_ID, a.id());
            respuesta.put(prefijo + Protocolo.SUFIJO_NOMBRE, a.meta().getProperty("nombre", ""));
            respuesta.put(prefijo + Protocolo.SUFIJO_CLAVE_AES, a.meta().getProperty("claveAESCifrada", ""));
            respuesta.put(prefijo + Protocolo.SUFIJO_EMISOR, a.meta().getProperty("emisor", ""));
            if (a.meta().getProperty("firma") != null) {
                respuesta.put(prefijo + Protocolo.SUFIJO_FIRMA, a.meta().getProperty("firma"));
            }
        }
    }
}
