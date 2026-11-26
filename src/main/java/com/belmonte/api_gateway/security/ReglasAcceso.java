package com.belmonte.api_gateway.security;

import org.springframework.http.server.PathContainer;
import org.springframework.stereotype.Component;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import java.util.List;
import java.util.Set;

/**
 * Define que roles pueden llamar a cada endpoint.
 * Se evalua en orden y gana la primera regla que coincide (las especificas van antes que las generales).
 * Si ninguna coincide, se deniega.
 */
@Component
public class ReglasAcceso {

    private static final String ADMIN = "ADMIN";
    private static final String PASAJERO = "PASAJERO";
    private static final String CONDUCTOR = "CONDUCTOR";

    //metodo null = cualquier metodo
    private record Regla(String metodo, PathPattern patron, Set<String> roles) {

        boolean coincide(String metodoPeticion, PathContainer ruta) {
            return (metodo == null || metodo.equalsIgnoreCase(metodoPeticion)) && patron.matches(ruta);
        }
    }

    private static Regla regla(String metodo, String patron, String... roles) {
        return new Regla(metodo, PathPatternParser.defaultInstance.parse(patron), Set.of(roles));
    }

    //endpoints que no requieren token
    private static final List<Regla> PUBLICAS = List.of(
            regla("POST", "/api/v1/auth/login"),
            regla("POST", "/api/v1/auth/register")
    );

    //endpoints protegidos y roles permitidos
    private static final List<Regla> PROTEGIDAS = List.of(
            //ms-auth
            regla("GET", "/api/v1/auth/me", ADMIN, PASAJERO, CONDUCTOR),
            regla(null, "/api/v1/usuarios/**", ADMIN),

            //ms-pasajeros: el pasajero solo consulta su ficha; el resto es del administrador
            regla("GET", "/api/v1/pasajeros/{id:[0-9]+}", ADMIN, PASAJERO),
            regla(null, "/api/v1/pasajeros/**", ADMIN),

            //ms-conductores: el conductor solo consulta su ficha; el resto es del administrador
            regla("GET", "/api/v1/conductores/{id:[0-9]+}", ADMIN, CONDUCTOR),
            regla(null, "/api/v1/conductores/**", ADMIN),

            //ms-viajes
            regla("POST", "/api/v1/viajes", ADMIN, PASAJERO),
            regla("GET", "/api/v1/viajes/pasajero/{id:[0-9]+}", ADMIN, PASAJERO),
            regla("DELETE", "/api/v1/viajes/{id:[0-9]+}", ADMIN, PASAJERO),
            regla("GET", "/api/v1/viajes/{id:[0-9]+}", ADMIN, PASAJERO, CONDUCTOR),
            regla("GET", "/api/v1/viajes/conductor/**", ADMIN, CONDUCTOR),
            regla("PATCH", "/api/v1/viajes/{id:[0-9]+}/iniciar", ADMIN, CONDUCTOR),
            regla("PATCH", "/api/v1/viajes/{id:[0-9]+}/finalizar", ADMIN, CONDUCTOR),
            regla(null, "/api/v1/viajes/**", ADMIN),

            //ms-notificaciones: cada usuario consulta y marca su bandeja; crear, listar y borrar es del administrador
            //(los microservicios se llaman entre si directo, sin pasar por el gateway)
            regla("GET", "/api/v1/notificaciones/destinatario/**", ADMIN, PASAJERO, CONDUCTOR),
            regla("PATCH", "/api/v1/notificaciones/destinatario/**", ADMIN, PASAJERO, CONDUCTOR),
            regla("GET", "/api/v1/notificaciones/{id:[0-9]+}", ADMIN, PASAJERO, CONDUCTOR),
            regla("PATCH", "/api/v1/notificaciones/{id:[0-9]+}/leida", ADMIN, PASAJERO, CONDUCTOR),
            regla(null, "/api/v1/notificaciones/**", ADMIN),

            //ms-vehiculos: el pasajero verifica el QR, el conductor ve su vehiculo; el resto es del administrador
            regla("GET", "/api/v1/vehiculos/qr", ADMIN, PASAJERO, CONDUCTOR),
            regla("GET", "/api/v1/vehiculos/conductor/{id:[0-9]+}", ADMIN, CONDUCTOR),
            regla(null, "/api/v1/vehiculos/**", ADMIN),

            //ms-reclamos: el pasajero crea, consulta y retira sus reclamos; el administrador los gestiona
            regla("POST", "/api/v1/reclamos", ADMIN, PASAJERO),
            regla("GET", "/api/v1/reclamos/pasajero/{id:[0-9]+}", ADMIN, PASAJERO),
            regla("DELETE", "/api/v1/reclamos/{id:[0-9]+}", ADMIN, PASAJERO),
            regla(null, "/api/v1/reclamos/**", ADMIN),

            //ms-resena: el pasajero evalua al conductor; todos pueden ver el promedio
            regla("POST", "/api/v1/resenas", ADMIN, PASAJERO),
            regla("GET", "/api/v1/resenas/evaluado/{id:[0-9]+}/promedio", ADMIN, PASAJERO, CONDUCTOR),
            regla(null, "/api/v1/resenas/**", ADMIN),

            //ms-geolocalizacion: el conductor informa su ubicacion; todos pueden buscar conductores cercanos
            regla("POST", "/api/v1/ubicaciones", ADMIN, CONDUCTOR),
            regla("GET", "/api/v1/ubicaciones/cercanos", ADMIN, PASAJERO, CONDUCTOR),
            regla(null, "/api/v1/ubicaciones/**", ADMIN)
    );

    public boolean esPublica(String metodo, String ruta) {
        PathContainer contenedor = PathContainer.parsePath(ruta);
        return PUBLICAS.stream().anyMatch(regla -> regla.coincide(metodo, contenedor));
    }

    public boolean permite(String metodo, String ruta, String rol) {
        PathContainer contenedor = PathContainer.parsePath(ruta);
        return PROTEGIDAS.stream()
                .filter(regla -> regla.coincide(metodo, contenedor))
                .findFirst()
                .map(regla -> regla.roles().contains(rol))
                .orElse(false);
    }
}
