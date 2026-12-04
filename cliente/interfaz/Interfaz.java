package cliente.interfaz;

import cliente.criptografia.FirmaDigital.FirmaNoValidaException;
import cliente.criptografia.ProtectorClavePrivada.ContrasenaIncorrectaException;
import cliente.red.ClienteServidor;
import cliente.red.ClienteServidor.ErrorServidor;
import cliente.servicio.ServicioCifrado;
import cliente.servicio.ServicioCifrado.DetalleArchivo;
import cliente.servicio.SesionRemota;

import javax.net.ssl.SSLException;
import javax.swing.*;
import java.awt.BorderLayout;
import java.awt.Cursor;
import java.awt.Desktop;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.UnknownHostException;
import java.net.http.HttpTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;

import java.security.cert.X509Certificate;
import java.awt.Font;

/**
 * Interfaz Swing del cliente. Toda la criptografía se hace en este equipo (SesionRemota → ServicioCifrado);
 * al servidor solo le llega lo que ya va cifrado. Lo que usa la red se ejecuta en segundo plano para que la
 * ventana no se congele con archivos grandes.
 *
 * Opciones (java -D...): cys.servidor (localhost:8443 por defecto) y cys.confianza (cliente_confianza.p12).
 */
public class Interfaz {

    private static final String TITULO = "Almacén seguro";

    private SesionRemota sesion;
    private final String servidor = direccionServidor();
    private JFrame ventanaAcceso;   // ventana de inicio de sesión
    private JFrame ventana;         // ventana principal
    private final DefaultListModel<DetalleArchivo> modelo = new DefaultListModel<>();
    private final JList<DetalleArchivo> lista = new JList<>(modelo);
    private final JLabel estado = new JLabel(" ");
    private final List<JButton> botones = new ArrayList<>();

    // Una operación que se ejecuta fuera del hilo de la interfaz
    private interface Tarea<T> {
        T ejecutar() throws Exception;
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());   // aspecto de Windows en Windows
        } catch (Exception e) {
            // se queda el aspecto por defecto de Java
        }
        SwingUtilities.invokeLater(() -> new Interfaz().pedirAcceso(""));
    }

    public Interfaz() {
        lista.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        lista.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && lista.isEnabled()) {
                    descifrar();
                }
            }
        });
        estado.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
    }

    // ACCESO

    // Pide usuario, contraseña
    private void pedirAcceso(String usuarioPrevio) {
        java.awt.Point posicion = null;
        if (ventanaAcceso != null) {   // si se vuelve a pedir el acceso, la ventana nueva sale donde estaba la anterior
            posicion = ventanaAcceso.getLocation();
            ventanaAcceso.dispose();
        }

        JTextField campoUsuario = new JTextField(usuarioPrevio, 18);
        JPasswordField campoContrasena = new JPasswordField(18);
        JPanel campos = new JPanel(new GridLayout(0, 1, 0, 4));
        campos.add(new JLabel("Usuario:"));
        campos.add(campoUsuario);
        campos.add(new JLabel("Contraseña (mínimo 8 caracteres):"));
        campos.add(campoContrasena);

        JButton botonEntrar = new JButton("Entrar");
        JButton botonRegistrarse = new JButton("Registrarse");
        botonEntrar.addActionListener(e -> enviarAcceso(false, campoUsuario, campoContrasena));
        botonRegistrarse.addActionListener(e -> enviarAcceso(true, campoUsuario, campoContrasena));
        JPanel pie = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        pie.add(botonEntrar);
        pie.add(botonRegistrarse);

        JPanel contenido = new JPanel(new BorderLayout(0, 12));
        contenido.setBorder(BorderFactory.createEmptyBorder(14, 18, 14, 18));
        contenido.add(campos, BorderLayout.CENTER);
        contenido.add(pie, BorderLayout.SOUTH);

        ventanaAcceso = new JFrame(TITULO + " - Iniciar sesión");
        ventanaAcceso.setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);   // cerrar la ventana cierra el programa
        ventanaAcceso.setContentPane(contenido);
        ventanaAcceso.getRootPane().setDefaultButton(botonEntrar);              // Intro = Entrar
        ventanaAcceso.pack();
        ventanaAcceso.setMinimumSize(ventanaAcceso.getSize());
        if (posicion != null) {
            ventanaAcceso.setLocation(posicion);
        } else {
            ventanaAcceso.setLocationRelativeTo(null);
        }
        ventanaAcceso.setVisible(true);
        (usuarioPrevio.isEmpty() ? campoUsuario : campoContrasena).requestFocusInWindow();
    }

    // Botón Entrar o Registrarse de la ventana de acceso
    private void enviarAcceso(boolean registrar, JTextField campoUsuario, JPasswordField campoContrasena) {
        String usuario = campoUsuario.getText().trim();
        char[] contrasena = campoContrasena.getPassword();
        if (registrar && !confirmarRegistro(contrasena)) {
            Arrays.fill(contrasena, '\0');
            campoContrasena.setText("");
            campoContrasena.requestFocusInWindow();
            return;
        }
        acceder(registrar, usuario, contrasena);
    }

    // Al crear la cuenta se repite la contraseña y se avisa de que no se puede recuperar
    private boolean confirmarRegistro(char[] contrasena) {
        JPasswordField repetida = new JPasswordField(18);
        JPanel panel = new JPanel(new GridLayout(0, 1, 0, 4));
        panel.add(new JLabel("Repite la contraseña:"));
        panel.add(repetida);
        panel.add(new JLabel(" "));
        panel.add(new JLabel("<html><b>Importante:</b> si olvidas la contraseña, nadie puede recuperar tus archivos,<br>"
                + "ni siquiera el administrador del servidor.</html>"));
        if (JOptionPane.showConfirmDialog(ventanaAcceso, panel, "Crear cuenta", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) {
            return false;
        }
        char[] segunda = repetida.getPassword();
        boolean iguales = Arrays.equals(contrasena, segunda);
        Arrays.fill(segunda, '\0');
        if (!iguales) {
            JOptionPane.showMessageDialog(ventanaAcceso, "Las contraseñas no coinciden.", "Crear cuenta", JOptionPane.WARNING_MESSAGE);
        }
        return iguales;
    }

    // Conecta con el servidor (y crea la cuenta si se ha pedido) con una ventana de espera
    private void acceder(boolean registrar, String usuario, char[] contrasena) {
        Path confianza = Path.of(System.getProperty("cys.confianza", "cliente_confianza.p12"));
        if (!Files.isRegularFile(confianza)) {
            JOptionPane.showMessageDialog(ventanaAcceso, "No se encuentra el certificado del servidor (" + confianza.toAbsolutePath()
                    + ").\nCópialo junto al programa: se crea en el PC servidor al ejecutar EjecutarServidor.bat.", TITULO, JOptionPane.ERROR_MESSAGE);
            Arrays.fill(contrasena, '\0');
            pedirAcceso(usuario);
            return;
        }

        JLabel texto = new JLabel(registrar ? "Creando la cuenta (generando las claves RSA)..." : "Conectando con " + servidor + "...");
        JDialog espera = ventanaEspera(ventanaAcceso, texto);
        SesionRemota[] nueva = new SesionRemota[1];
        SwingWorker<List<DetalleArchivo>, Void> trabajo = new SwingWorker<>() {
            @Override
            protected List<DetalleArchivo> doInBackground() throws Exception {
                try {
                    nueva[0] = new SesionRemota(new ServicioCifrado(new ClienteServidor(servidor, confianza, claveConfianza())));
                    if (registrar) {
                        nueva[0].registrar(usuario, contrasena);
                        cambiarTexto(texto, "Cuenta creada. Entrando...");
                    }
                    // Mejora: si la cuenta tiene la verificación en dos pasos, el servidor pide el código del móvil
                    String codigo = null;
                    for (int intento = 0; ; intento++) {
                        try {
                            return nueva[0].iniciarSesion(usuario, contrasena, codigo);
                        } catch (ErrorServidor e) {
                            boolean codigoMalo = codigo != null && e.estado() == 401;
                            if (!(e.requiereCodigo() || codigoMalo) || intento >= 3) {
                                throw e;
                            }
                            cambiarTexto(texto, "Esperando el código de Google Authenticator...");
                            codigo = pedirCodigo(espera, codigoMalo
                                    ? "El código no es correcto o ya se ha usado. Espera al siguiente y escríbelo:"
                                    : "Escribe el código de 6 dígitos que muestra Google Authenticator:");
                            if (codigo == null) {
                                throw new IllegalStateException("Inicio de sesión cancelado.");
                            }
                            cambiarTexto(texto, "Comprobando el código...");
                        }
                    }
                } finally {
                    Arrays.fill(contrasena, '\0');
                }
            }

            @Override
            protected void done() {
                espera.dispose();
            }
        };
        JButton cancelar = new JButton("Cancelar");
        cancelar.addActionListener(e -> trabajo.cancel(true));
        JPanel pie = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        pie.add(cancelar);
        espera.add(pie, BorderLayout.SOUTH);
        espera.setSize(480, 160);
        espera.setLocationRelativeTo(ventanaAcceso);
        trabajo.execute();
        espera.setVisible(true);   // es modal: vuelve cuando termina el trabajo

        if (trabajo.isCancelled()) {
            pedirAcceso(usuario);
            return;
        }
        try {
            List<DetalleArchivo> archivos = trabajo.get();
            sesion = nueva[0];
            if (registrar) {
                JOptionPane.showMessageDialog(ventanaAcceso, "Cuenta creada. Recuerda tu contraseña: sin ella no se pueden recuperar tus archivos.",
                        TITULO, JOptionPane.INFORMATION_MESSAGE);
            }
            ventanaAcceso.dispose();   // se cierra el acceso y se abre la ventana principal
            ventanaAcceso = null;
            abrirVentanaPrincipal(archivos);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException e) {
            JOptionPane.showMessageDialog(ventanaAcceso, mensajeDe(e.getCause(), true), "No se ha podido entrar", JOptionPane.ERROR_MESSAGE);
            pedirAcceso(usuario);
        }
    }

    // Pide el código de 6 dígitos desde el hilo de fondo (el diálogo se abre en el hilo de la interfaz)
    private static String pedirCodigo(java.awt.Component padre, String mensaje) throws Exception {
        String[] codigo = new String[1];
        SwingUtilities.invokeAndWait(() -> codigo[0] = JOptionPane.showInputDialog(padre, mensaje,
                "Verificación en dos pasos", JOptionPane.QUESTION_MESSAGE));
        return codigo[0] == null ? null : codigo[0].replaceAll("\\s", "");
    }

    private static void cambiarTexto(JLabel etiqueta, String texto) {
        SwingUtilities.invokeLater(() -> etiqueta.setText(texto));
    }

    // Dirección del servidor: -Dcys.servidor si se pasa; si no, la IP de red que figura en el certificado del
    // servidor (cliente_confianza.p12), que EjecutarServidor.bat crea con las IP del PC servidor.
    private static String direccionServidor() {
        String propiedad = System.getProperty("cys.servidor");
        if (propiedad != null && !propiedad.isBlank()) {
            return propiedad.trim();
        }
        Path confianza = Path.of(System.getProperty("cys.confianza", "cliente_confianza.p12"));
        try (InputStream entrada = Files.newInputStream(confianza)) {
            KeyStore almacen = KeyStore.getInstance("PKCS12");
            almacen.load(entrada, claveConfianza());
            for (String alias : Collections.list(almacen.aliases())) {
                if (almacen.getCertificate(alias) instanceof X509Certificate cert && cert.getSubjectAlternativeNames() != null) {
                    for (List<?> nombre : cert.getSubjectAlternativeNames()) {
                        // tipo 7 = iPAddress (RFC 5280)
                        if (Integer.valueOf(7).equals(nombre.get(0)) && !"127.0.0.1".equals(nombre.get(1))) {
                            return nombre.get(1) + ":8443";
                        }
                    }
                }
            }
        } catch (Exception e) {
            // Si falta el almacén o no se puede leer, se avisa al pulsar Entrar (acceder)
        }
        return "localhost:8443";
    }
    
    // La contraseña del almacén de confianza no es secreta: solo contiene el certificado PÚBLICO del servidor
    private static char[] claveConfianza() {
        String clave = System.getenv("CYS_CLAVE_CONFIANZA");
        return (clave == null || clave.isEmpty() ? "cys-confianza" : clave).toCharArray();
    }

    // Ventana de espera modal, encima de la ventana de acceso
    private static JDialog ventanaEspera(JFrame padre, JLabel texto) {
        JProgressBar barra = new JProgressBar();
        barra.setIndeterminate(true);
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.setBorder(BorderFactory.createEmptyBorder(14, 18, 10, 18));
        panel.add(texto, BorderLayout.NORTH);
        panel.add(barra, BorderLayout.CENTER);
        JDialog dialogo = new JDialog(padre, TITULO, true);
        dialogo.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        dialogo.setLayout(new BorderLayout());
        dialogo.add(panel, BorderLayout.CENTER);
        return dialogo;
    }

    // VENTANA PRINCIPAL

    private void abrirVentanaPrincipal(List<DetalleArchivo> archivos) {
        JPanel barra = new JPanel(new FlowLayout(FlowLayout.LEFT));
        botones.clear();
        anadirBoton(barra, "Cifrar archivo...", this::cifrar);
        anadirBoton(barra, "Descifrar...", this::descifrar);
        anadirBoton(barra, "Compartir...", this::compartir);
        anadirBoton(barra, "Verificación en dos pasos...", this::dobleFactor);
        anadirBoton(barra, "Cerrar sesión", this::cerrarSesion);

        ventana = new JFrame(titulo());
        ventana.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        ventana.addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                sesion.close();
                ventana.dispose();
                System.exit(0);
            }
        });
        ventana.add(barra, BorderLayout.NORTH);
        ventana.add(new JScrollPane(lista), BorderLayout.CENTER);
        ventana.add(estado, BorderLayout.SOUTH);
        ventana.setSize(820, 400);
        ventana.setLocationRelativeTo(null);
        ventana.setVisible(true);
        mostrarLista(archivos);
    }

    private String titulo() {
        return TITULO + " - " + sesion.getUsuario() + (sesion.tieneDobleFactor() ? "   (verificación en dos pasos activada)" : "");
    }

    // MEJORA: VERIFICACIÓN EN DOS PASOS CON GOOGLE AUTHENTICATOR

    private void dobleFactor() {
        if (sesion.tieneDobleFactor()) {
            String codigo = JOptionPane.showInputDialog(ventana, "<html>La verificación en dos pasos está <b>activada</b>.<br>"
                    + "Para desactivarla, escribe el código actual de Google Authenticator:</html>", "Desactivar verificación en dos pasos",
                    JOptionPane.WARNING_MESSAGE);
            if (codigo == null || codigo.isBlank()) {
                return;
            }
            enSegundoPlano("Desactivando la verificación en dos pasos...", () -> {
                sesion.desactivarDobleFactor(codigo.replaceAll("\\s", ""));
                return null;
            }, nada -> {
                ventana.setTitle(titulo());
                JOptionPane.showMessageDialog(ventana, "Verificación en dos pasos desactivada. Ya puedes borrar la cuenta de Google Authenticator.");
            });
            return;
        }
        enSegundoPlano("Preparando la verificación en dos pasos...", sesion::activarDobleFactor, this::confirmarActivacion);
    }

    // Muestra el QR y el secreto; el usuario lo añade a Google Authenticator y escribe el primer código
    private void confirmarActivacion(ClienteServidor.ActivacionDobleFactor activacion) {
        mostrarLista(sesion.listar());   // devuelve la barra de estado a su texto normal
        JLabel qr = new JLabel(new ImageIcon(CodigoQR.imagen(activacion.uri(), 5)));
        JLabel secreto = new JLabel(activacion.secreto().replaceAll("(.{4})(?!$)", "$1 "));
        secreto.setFont(new Font(Font.MONOSPACED, Font.BOLD, 15));
        JTextField campo = new JTextField(8);
        campo.setFont(new Font(Font.MONOSPACED, Font.BOLD, 18));

        JPanel texto = new JPanel(new GridLayout(0, 1, 0, 4));
        texto.add(new JLabel("<html><b>1.</b> Abre Google Authenticator en el móvil y pulsa <b>+</b> → <b>Escanear un código QR</b>.</html>"));
        texto.add(new JLabel("<html>&nbsp;&nbsp;&nbsp;&nbsp;Si no puedes escanearlo: <b>Introducir una clave de configuración</b> y escribe:</html>"));
        texto.add(secreto);
        texto.add(new JLabel("<html><b>2.</b> Escribe el código de 6 dígitos que aparece en el móvil:</html>"));
        JPanel fila = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        fila.add(campo);
        texto.add(fila);
        JPanel panel = new JPanel(new BorderLayout(12, 0));
        panel.add(qr, BorderLayout.WEST);
        panel.add(texto, BorderLayout.CENTER);

        int opcion = JOptionPane.showConfirmDialog(ventana, panel, "Activar verificación en dos pasos", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (opcion != JOptionPane.OK_OPTION) {
            return;   // el secreto se queda pendiente en el servidor y no se usa
        }
        String codigo = campo.getText().replaceAll("\\s", "");
        ocupado(true, "Comprobando el código...");
        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws Exception {
                sesion.confirmarDobleFactor(codigo);
                return null;
            }

            @Override
            protected void done() {
                ocupado(false, null);
                try {
                    get();
                    ventana.setTitle(titulo());
                    mostrarLista(sesion.listar());
                    JOptionPane.showMessageDialog(ventana, "Verificación en dos pasos activada. A partir de ahora, al entrar se pedirá\n"
                            + "la contraseña y el código de Google Authenticator.", TITULO, JOptionPane.INFORMATION_MESSAGE);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException e) {
                    if (e.getCause() instanceof ErrorServidor error && error.estado() == 400) {
                        JOptionPane.showMessageDialog(ventana, "El código no es correcto. Comprueba que la hora del móvil es automática\n"
                                + "y escribe el código que aparece ahora.", TITULO, JOptionPane.WARNING_MESSAGE);
                        confirmarActivacion(activacion);   // mismo QR: no hace falta volver a escanear
                    } else {
                        tratarError(e.getCause());
                    }
                }
            }
        }.execute();
    }

    private void anadirBoton(JPanel barra, String texto, Runnable accion) {
        JButton boton = new JButton(texto);
        boton.addActionListener(e -> accion.run());
        barra.add(boton);
        botones.add(boton);
    }

    // Guardar un archivo protegido: se cifra con una clave AES nueva y se sube al servidor
    private void cifrar() {
        JFileChooser selector = new JFileChooser();
        selector.setDialogTitle("Elige el archivo que quieres proteger");
        if (selector.showOpenDialog(ventana) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path archivo = selector.getSelectedFile().toPath();
        enSegundoPlano("Cifrando y subiendo " + archivo.getFileName() + "...", () -> sesion.cifrar(archivo),
                nuevo -> mostrarLista(sesion.listar()));
    }

    // Abrir un archivo: se baja, se comprueba su firma, se descifra en la carpeta elegida y se abre
    private void descifrar() {
        DetalleArchivo elegido = lista.getSelectedValue();
        if (elegido == null) {
            JOptionPane.showMessageDialog(ventana, "Selecciona un archivo de la lista.");
            return;
        }
        JFileChooser selector = new JFileChooser();
        selector.setDialogTitle("Carpeta donde guardar \"" + elegido.nombre() + "\"");
        selector.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (selector.showSaveDialog(ventana) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path carpeta = selector.getSelectedFile().toPath();
        enSegundoPlano("Bajando y descifrando " + elegido.nombre() + "...", () -> sesion.descifrar(elegido, carpeta), this::abrir);
    }

    // Abrir automáticamente el archivo descifrado
    private void abrir(Path destino) {
        mostrarLista(sesion.listar());
        boolean puedeAbrir = Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.OPEN);
        if (puedeAbrir) {
            try {
                Desktop.getDesktop().open(destino.toFile());
                return;
            } catch (Exception e) {
                // no hay programa para ese tipo de archivo: se avisa de dónde está
            }
        }
        JOptionPane.showMessageDialog(ventana, "Archivo guardado en:\n" + destino);
    }

    // Compartir: el archivo no se vuelve a cifrar, solo su clave AES con la clave pública del destinatario
    private void compartir() {
        DetalleArchivo elegido = lista.getSelectedValue();
        if (elegido == null) {
            JOptionPane.showMessageDialog(ventana, "Selecciona un archivo de la lista.");
            return;
        }
        String destinatario = JOptionPane.showInputDialog(ventana, "¿Con qué usuario quieres compartir \"" + elegido.nombre() + "\"?",
                "Compartir", JOptionPane.QUESTION_MESSAGE);
        if (destinatario == null || destinatario.isBlank()) {
            return;
        }
        String para = destinatario.trim();
        enSegundoPlano("Compartiendo " + elegido.nombre() + " con " + para + "...", () -> {
            sesion.compartir(elegido, para);
            return para;
        }, ok -> {
            mostrarLista(sesion.listar());
            JOptionPane.showMessageDialog(ventana, "\"" + elegido.nombre() + "\" compartido con " + para + ".\nLo verá la próxima vez que entre.");
        });
    }

    // Rellena la lista manteniendo seleccionado el archivo que lo estaba
    private void mostrarLista(List<DetalleArchivo> archivos) {
        DetalleArchivo seleccionado = lista.getSelectedValue();
        modelo.clear();
        archivos.forEach(modelo::addElement);
        for (int i = 0; seleccionado != null && i < modelo.size(); i++) {
            if (modelo.get(i).id().equals(seleccionado.id())) {
                lista.setSelectedIndex(i);
            }
        }
        estado.setText("Conectado a " + servidor + " como " + sesion.getUsuario() + "  ·  " + archivos.size()
                + (archivos.size() == 1 ? " archivo" : " archivos") + "  ·  doble clic para descifrar");
    }

    // Cerrar sesión: se borran de memoria el token y las claves y se vuelve a la pantalla de acceso
    private void cerrarSesion() {
        String usuario = sesion.getUsuario();
        sesion.close();
        ventana.dispose();
        modelo.clear();
        pedirAcceso(usuario);
    }

    // SEGUNDO PLANO Y ERRORES

    private <T> void enSegundoPlano(String texto, Tarea<T> tarea, Consumer<T> alTerminar) {
        ocupado(true, texto);
        new SwingWorker<T, Void>() {
            @Override
            protected T doInBackground() throws Exception {
                return tarea.ejecutar();
            }

            @Override
            protected void done() {
                ocupado(false, null);
                try {
                    alTerminar.accept(get());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException e) {
                    tratarError(e.getCause());
                }
            }
        }.execute();
    }

    private void ocupado(boolean si, String texto) {
        botones.forEach(b -> b.setEnabled(!si));
        lista.setEnabled(!si);
        ventana.setCursor(Cursor.getPredefinedCursor(si ? Cursor.WAIT_CURSOR : Cursor.DEFAULT_CURSOR));
        if (texto != null) {
            estado.setText(texto);
        }
    }

    private void tratarError(Throwable e) {
        if (e instanceof ErrorServidor error && error.estado() == 401) {
            JOptionPane.showMessageDialog(ventana, "La sesión ha caducado. Vuelve a entrar.", TITULO, JOptionPane.WARNING_MESSAGE);
            cerrarSesion();
            return;
        }
        mostrarLista(sesion.listar());
        JOptionPane.showMessageDialog(ventana, mensajeDe(e, false), "No se ha podido completar", JOptionPane.ERROR_MESSAGE);
    }

    // Traduce una excepción a un mensaje que entienda cualquier usuario
    private String mensajeDe(Throwable e, boolean enAcceso) {
        if (e instanceof ErrorServidor error) {
            String m = error.getMessage();
            return switch (error.estado()) {
                case 401 -> m.contains("verificación") ? "El código de verificación no es correcto o ya se ha usado." : enAcceso ? "Usuario o contraseña incorrectos." : "La sesión ha caducado. Vuelve a entrar.";
                case 404 -> m.contains("usuario") ? "El usuario destinatario no existe." : "El archivo ya no está en el servidor.";
                case 409 -> "Ese nombre de usuario ya existe. Elige otro.";
                case 413 -> "El archivo es demasiado grande para el servidor.";
                case 429 -> "Demasiados códigos incorrectos seguidos. Espera 5 minutos y vuelve a intentarlo.";
                default -> m.isBlank() ? "El servidor ha respondido con un error (" + error.estado() + ")." : m + ".";
            };
        }
        if (e instanceof FirmaNoValidaException) {
            return e.getMessage();
        }
        if (e instanceof ContrasenaIncorrectaException) {
            return "No se ha podido descifrar tu clave privada: puede que se haya modificado en el servidor.";
        }
        if (e instanceof IllegalArgumentException || e instanceof IllegalStateException) {
            return e.getMessage();
        }
        // Primero se busca un fallo de certificado en TODA la cadena de causas: Java a veces lo envuelve en un
        // error de conexión, y entonces parecería que el servidor no está encendido
        String detalle = "\n\nDetalle: " + detalleTecnico(e);
        for (Throwable causa = e; causa != null; causa = causa.getCause()) {
            if (causa instanceof SSLException || causa instanceof java.security.cert.CertificateException) {
                return "No se puede establecer una conexión segura con " + servidor + ".\n"
                        + "El certificado del servidor no es el esperado: o no incluye esta dirección (en el PC servidor\n"
                        + "ejecuta \"EjecutarServidor.bat nuevo\") o el cliente_confianza.p12 de este equipo no es el del\n"
                        + "servidor (vuelve a copiarlo)." + detalle;
            }
        }
        for (Throwable causa = e; causa != null; causa = causa.getCause()) {
            if (causa instanceof ConnectException || causa instanceof UnknownHostException || causa instanceof HttpTimeoutException) {
                return "No se puede conectar con el servidor " + servidor + ".\nComprueba que está en marcha y que la dirección es correcta." + detalle;
            }
        }
        if (e instanceof java.io.IOException) {
            return "Se ha perdido la conexión con el servidor o no se ha podido leer o escribir el archivo." + detalle;
        }
        return "Ha ocurrido un error inesperado: " + e.getMessage();
    }

    // Causa más profunda de un error (clase y mensaje), para poder saber qué ha fallado de verdad
    private static String detalleTecnico(Throwable e) {
        Throwable raiz = e;
        while (raiz.getCause() != null && raiz.getCause() != raiz) {
            raiz = raiz.getCause();
        }
        return raiz.getClass().getSimpleName() + (raiz.getMessage() == null ? "" : ": " + raiz.getMessage());
    }
}