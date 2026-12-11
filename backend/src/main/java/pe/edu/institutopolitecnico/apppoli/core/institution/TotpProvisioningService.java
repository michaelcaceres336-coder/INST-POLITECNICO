
package pe.edu.institutopolitecnico.apppoli.core.institution;

import pe.edu.institutopolitecnico.apppoli.core.security.totp.TotpService;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

import java.util.Objects;

final class TotpProvisioningService {

    // =====================================================
    // 1. PARAMETROS DE APROVISIONAMIENTO
    // =====================================================

    private static final String ISSUER = "APP_POLI";

    private static final String ALGORITHM = "SHA1";

    private final TotpService totpService;


    // =====================================================
    // 2. CONSTRUCTOR
    // =====================================================

    TotpProvisioningService(
            TotpService totpService) {

        this.totpService =
                Objects.requireNonNull(totpService);
    }


    // =====================================================
    // 3. GENERAR URI DE APROVISIONAMIENTO
    //
    // El secreto recibido pertenece al llamador.
    // Este servicio no modifica ni conserva el arreglo.
    //
    // La URI resultante contiene informacion sensible.
    // Nunca debe escribirse en logs ni archivos.
    // =====================================================

    String createUri(
            InitialAdministratorData administrator,
            byte[] secret) {

        if (administrator == null) {

            throw new IllegalArgumentException(
                "Administrador inicial requerido"
            );
        }

        String account =
                administrator.correoInstitucional();

        String encodedSecret =
                totpService.encodeBase32(secret);

        String encodedIssuer =
                encodeComponent(ISSUER);

        String encodedAccount =
                encodeComponent(account);

        return "otpauth://totp/"

                + encodedIssuer

                + ":"

                + encodedAccount

                + "?secret="

                + encodedSecret

                + "&issuer="

                + encodedIssuer

                + "&algorithm="

                + ALGORITHM

                + "&digits="

                + TotpService.DIGITS

                + "&period="

                + TotpService.PERIOD_SECONDS;
    }


    // =====================================================
    // 4. CODIFICACION DE COMPONENTES URI
    //
    // Adaptar URLEncoder a codificacion de componentes
    // conforme a RFC 3986.
    //
    // Evitar interpretacion de caracteres especiales
    // como separadores o parametros adicionales.
    // =====================================================

    private static String encodeComponent(
            String value) {

        return URLEncoder.encode(
                    value,
                    StandardCharsets.UTF_8
                )

                .replace("+", "%20")

                .replace("*", "%2A")

                .replace("%7E", "~");
    }


    // =====================================================
    // 5. REPRESENTACION PROTEGIDA
    // =====================================================

    @Override
    public String toString() {

        return "TotpProvisioningService[PROTEGIDO]";
    }
}
