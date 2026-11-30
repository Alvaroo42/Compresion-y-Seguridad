package servidor.manejadores;

import com.sun.net.httpserver.HttpExchange;
import comun.Protocolo;
import servidor.almacenamiento.AlmacenUsuarios;
import servidor.seguridad.GestorTokens;
import servidor.seguridad.HashClaveLogin;

import java.nio.file.FileAlreadyExistsException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

// POST /REGISTRO (sin token): guarda el hash PBKDF2 de la clave de login y las claves (la privada llega ya cifrada); 201 o 409
public class ManejadorRegistro extends ManejadorBase {

    private final HashClaveLogin hash;

    public ManejadorRegistro(AlmacenUsuarios almacen, GestorTokens tokens, HashClaveLogin hash) {
        super("POST", almacen, tokens);
        this.hash = hash;
    }

    @Override
    protected void procesar(HttpExchange ex) throws Exception {
        Properties campos = leerCampos(ex);
        String usuario = campos.getProperty(Protocolo.CAMPO_USUARIO);
        if (!Protocolo.usuarioValido(usuario)) {
            throw new ErrorHttp(400, "Nombre de usuario no válido");
        }
        byte[] claveLogin = binario(campos.getProperty(Protocolo.CAMPO_CLAVE_LOGIN), Protocolo.TAM_CLAVE_LOGIN, Protocolo.TAM_CLAVE_LOGIN);
        byte[] clavePublica = binario(campos.getProperty(Protocolo.CAMPO_CLAVE_PUBLICA), 1, 4096);
        byte[] privadaCifrada = binario(campos.getProperty(Protocolo.CAMPO_CLAVE_PRIVADA_CIFRADA), 29, 8192);
        comprobarClavePublica(clavePublica);
        if (almacen.existe(usuario)) {
            throw new ErrorHttp(409, "El usuario ya existe");
        }

        byte[] salt = HashClaveLogin.nuevoSalt();
        HashClaveLogin.Parametros p = HashClaveLogin.RECOMENDADOS;
        Base64.Encoder b64 = Base64.getEncoder();
        Map<String, String> perfil = new LinkedHashMap<>();
        perfil.put("usuario", usuario);
        perfil.put("algoritmo", HashClaveLogin.ALGORITMO);
        perfil.put("pbkdf2.iteraciones", String.valueOf(p.iteraciones()));
        perfil.put("salt", b64.encodeToString(salt));
        perfil.put("hashLogin", b64.encodeToString(hash.calcular(claveLogin, salt, p)));
        perfil.put("clavePublica", b64.encodeToString(clavePublica));
        perfil.put("clavePrivadaCifrada", b64.encodeToString(privadaCifrada));

        try {
            almacen.crear(usuario, perfil);
        } catch (FileAlreadyExistsException e) {
            throw new ErrorHttp(409, "El usuario ya existe");
        }
        responderTexto(ex, 201, "Usuario creado");
    }

    // Exige una clave pública RSA (X.509) de 2048 bits o más
    private static void comprobarClavePublica(byte[] x509) throws ErrorHttp {
        try {
            RSAPublicKey clave = (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(x509));
            if (clave.getModulus().bitLength() < 2048) {
                throw new ErrorHttp(400, "La clave pública debe ser RSA de 2048 bits o más");
            }
        } catch (ErrorHttp e) {
            throw e;
        } catch (Exception e) {
            throw new ErrorHttp(400, "Clave pública no válida");
        }
    }
}
