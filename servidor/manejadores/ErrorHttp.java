package servidor.manejadores;

// Error que se devuelve al cliente con un código HTTP y un mensaje que se puede enseñar al usuario.
public class ErrorHttp extends Exception {

    private static final long serialVersionUID = 1L;
    private final int estado;
    private final String cabecera;

     public ErrorHttp(int estado, String mensaje) {
        this(estado, mensaje, null);
    }

    // Error con una cabecera extra en la respuesta ("nombre: valor"), por ejemplo Requiere-2FA: si
    public ErrorHttp(int estado, String mensaje, String cabecera) {
        super(mensaje);
        this.estado = estado;
        this.cabecera = cabecera;
    }

    public String cabecera() {
        return cabecera;
    }

    public int estado() {
        return estado;
    }
}