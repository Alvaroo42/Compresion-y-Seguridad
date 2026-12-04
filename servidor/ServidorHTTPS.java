package servidor;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import comun.Protocolo;
import servidor.almacenamiento.AlmacenUsuarios;
import servidor.manejadores.ManejadorBajar;
import servidor.manejadores.ManejadorClavePublica;
import servidor.manejadores.ManejadorLogin;
import servidor.manejadores.ManejadorRegistro;
import servidor.manejadores.ManejadorSubir;
import servidor.seguridad.GestorTokens;
import servidor.seguridad.HashClaveLogin;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Base64;
import java.util.concurrent.Executors;

import servidor.manejadores.ManejadorDobleFactor;
import servidor.seguridad.GestorDobleFactor;

// Servidor HTTPS (solo TLS 1.3, certificado propio); la pimienta y el certificado van en servidor_secretos, aparte de los datos
public class ServidorHTTPS {

    public static final int PUERTO_POR_DEFECTO = 8443;

    private final HttpsServer servidor;

    // Constructor: crea el servidor HTTPS con los manejadores de cada contexto
    public ServidorHTTPS(int puerto, Path directorioDatos, SSLContext ssl, byte[] pimienta, Duration validezToken) throws IOException {
        AlmacenUsuarios almacen = new AlmacenUsuarios(directorioDatos);
        GestorTokens tokens = new GestorTokens(validezToken);
        HashClaveLogin hash = new HashClaveLogin(pimienta);
        GestorDobleFactor dobleFactor = new GestorDobleFactor(almacen, pimienta);

        servidor = HttpsServer.create(new InetSocketAddress(puerto), 0);
        servidor.setHttpsConfigurator(new HttpsConfigurator(ssl) {
            @Override
            public void configure(HttpsParameters parametros) {
                SSLParameters ssl = getSSLContext().getDefaultSSLParameters();
                ssl.setProtocols(new String[]{"TLSv1.3"});
                parametros.setSSLParameters(ssl);
            }
        });
        servidor.createContext(Protocolo.REGISTRO, new ManejadorRegistro(almacen, tokens, hash));
        servidor.createContext(Protocolo.LOGIN, new ManejadorLogin(almacen, tokens, hash, dobleFactor));
        servidor.createContext(Protocolo.DOBLE_FACTOR, new ManejadorDobleFactor(almacen, tokens, dobleFactor));
        servidor.createContext(Protocolo.SUBIR, new ManejadorSubir(almacen, tokens));
        servidor.createContext(Protocolo.BAJAR, new ManejadorBajar(almacen, tokens));
        servidor.createContext(Protocolo.CLAVE_PUBLICA, new ManejadorClavePublica(almacen, tokens));
        servidor.setExecutor(Executors.newFixedThreadPool(16));
    }

    public void iniciar() {
        servidor.start();
    }

    public int puerto() {
        return servidor.getAddress().getPort();
    }

    // Carga el certificado y la clave privada de servidor.p12 para TLS
    public static SSLContext contextoTLS(Path almacen, char[] claveAlmacen) throws IOException, GeneralSecurityException {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(almacen)) {
            ks.load(in, claveAlmacen);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(ks, claveAlmacen);
        SSLContext ssl = SSLContext.getInstance("TLSv1.3");
        ssl.init(kmf.getKeyManagers(), null, null);
        return ssl;
    }

    // Contraseña de servidor.p12: de CYS_CLAVE_ALMACEN o por consola, nunca guardada en el código
    private static char[] claveAlmacen() throws IOException {
        String entorno = System.getenv("CYS_CLAVE_ALMACEN");
        if (entorno != null && !entorno.isEmpty()) {
            return entorno.toCharArray();
        }
        Console consola = System.console();
        if (consola != null) {
            return consola.readPassword("Contraseña del almacén servidor.p12: ");
        }
        System.out.print("Contraseña del almacén servidor.p12: ");
        return new java.io.BufferedReader(new java.io.InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine().toCharArray();
    }

    // Pimienta: de CYS_PIMIENTA o de pimienta.key; si no existe, se crea
    public static byte[] cargarPimienta(Path directorioSecretos) throws IOException {
        String entorno = System.getenv("CYS_PIMIENTA");
        if (entorno != null && !entorno.isBlank()) {
            return Base64.getDecoder().decode(entorno.trim());
        }
        Path fichero = directorioSecretos.resolve("pimienta.key");
        if (Files.isRegularFile(fichero)) {
            return Base64.getDecoder().decode(Files.readString(fichero, StandardCharsets.US_ASCII).trim());
        }
        Files.createDirectories(directorioSecretos);
        byte[] nueva = HashClaveLogin.nuevaPimienta();
        Files.writeString(fichero, Base64.getEncoder().encodeToString(nueva), StandardCharsets.US_ASCII);
        System.out.println("Pimienta nueva creada en " + fichero.toAbsolutePath() + " (sin ella los usuarios actuales no podrían entrar)");
        return nueva;
    }

    // Arranca el servidor HTTPS con certificado propio y TLS 1.3, con los datos en servidor_datos y la pimienta en servidor_secretos
    public static void main(String[] args) throws Exception {
        int puerto = args.length > 0 ? Integer.parseInt(args[0]) : PUERTO_POR_DEFECTO;
        Path datos = Path.of("servidor_datos");
        Path secretos = Path.of("servidor_secretos");

        Path almacen = secretos.resolve("servidor.p12");
        if (!Files.isRegularFile(almacen)) {
            System.err.println("No existe " + almacen + ". Arranca el servidor con ejecutar\\EjecutarServidor.bat (crea el certificado si falta)");            
            System.exit(1);
        }
        char[] clave = claveAlmacen();
        SSLContext ssl = contextoTLS(almacen, clave);
        java.util.Arrays.fill(clave, '\0');

        ServidorHTTPS servidor = new ServidorHTTPS(puerto, datos, ssl, cargarPimienta(secretos), GestorTokens.VALIDEZ_POR_DEFECTO);
        servidor.iniciar();
        System.out.println("Servidor HTTPS (TLS 1.3) escuchando en el puerto " + servidor.puerto());
        System.out.println("Datos de usuarios en " + datos.toAbsolutePath());
        System.out.println("Pulsa Ctrl+C para pararlo.");
    }
}
