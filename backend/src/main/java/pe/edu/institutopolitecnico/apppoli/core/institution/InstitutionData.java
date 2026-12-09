
package pe.edu.institutopolitecnico.apppoli.core.institution;

import java.net.URI;
import java.time.ZoneId;

import java.util.Currency;
import java.util.IllformedLocaleException;
import java.util.Locale;
import java.util.Set;

record InstitutionData(

        String nombreInstitucional,
        String nombreCorto,
        String razonSocial,
        String ruc,
        String direccion,
        String correoContacto,
        String telefono,
        String sitioWeb,
        String pais,
        String zonaHoraria,
        String idioma,
        String moneda

) {

    private static final Set<String> COUNTRIES =
            Set.of(Locale.getISOCountries());

    private static final int[] RUC_WEIGHTS = {
            5, 4, 3, 2, 7,
            6, 5, 4, 3, 2
    };

    // =====================================================
    // 1. CONSTRUCTOR Y VALIDACION GENERAL
    // =====================================================

    InstitutionData {

        nombreInstitucional = required(
                nombreInstitucional,
                200,
                "Nombre institucional"
        );

        nombreCorto = optional(
                nombreCorto,
                80,
                "Nombre corto"
        );

        razonSocial = optional(
                razonSocial,
                250,
                "Razon social"
        );

        ruc = optional(
                ruc,
                11,
                "RUC"
        );

        direccion = optional(
                direccion,
                300,
                "Direccion"
        );

        correoContacto = optional(
                correoContacto,
                254,
                "Correo de contacto"
        );

        telefono = optional(
                telefono,
                40,
                "Telefono"
        );

        sitioWeb = optional(
                sitioWeb,
                500,
                "Sitio web"
        );

        pais = validateCountry(
                defaultValue(
                    pais,
                    "PE"
                )
        );

        zonaHoraria = validateTimeZone(
                defaultValue(
                    zonaHoraria,
                    "America/Lima"
                )
        );

        idioma = validateLanguage(
                defaultValue(
                    idioma,
                    "es-PE"
                )
        );

        moneda = validateCurrency(
                defaultValue(
                    moneda,
                    "PEN"
                )
        );

        validateRuc(
                ruc,
                pais
        );

        validateEmail(
                correoContacto
        );

        validateWebsite(
                sitioWeb
        );
    }

    // =====================================================
    // 2. NORMALIZACION DE CAMPOS OPCIONALES
    // =====================================================

    private static String optional(
            String value,
            int maximum,
            String field) {

        if (value == null) {

            return null;
        }

        String normalized = value.strip();

        if (normalized.isBlank()) {

            return null;
        }

        if (normalized.codePointCount(
                0,
                normalized.length()
        ) > maximum) {

            throw new IllegalArgumentException(
                    field + ": longitud excedida"
            );
        }

        if (normalized.codePoints()
                .anyMatch(Character::isISOControl)) {

            throw new IllegalArgumentException(
                    field + ": caracteres no permitidos"
            );
        }

        return normalized;
    }

    // =====================================================
    // 3. NORMALIZACION DE CAMPOS OBLIGATORIOS
    // =====================================================

    private static String required(
            String value,
            int maximum,
            String field) {

        String normalized = optional(
                value,
                maximum,
                field
        );

        if (normalized == null) {

            throw new IllegalArgumentException(
                    field + ": obligatorio"
            );
        }

        return normalized;
    }

    // =====================================================
    // 4. VALORES PREDETERMINADOS
    // =====================================================

    private static String defaultValue(
            String value,
            String fallback) {

        return value == null || value.isBlank()
                ? fallback
                : value.strip();
    }

    // =====================================================
    // 5. VALIDACION DEL RUC PERUANO
    // =====================================================

    private static void validateRuc(
            String value,
            String country) {

        if (value == null) {

            return;
        }

        if (!"PE".equals(country)) {

            throw new IllegalArgumentException(
                    "RUC reservado para Peru"
            );
        }

        if (!value.matches(
                "(10|15|16|17|20)[0-9]{9}"
        )) {

            throw new IllegalArgumentException(
                    "Formato de RUC incorrecto"
            );
        }

        int sum = 0;

        for (int i = 0; i < 10; i++) {

            int digit =
                    value.charAt(i) - '0';

            sum += digit * RUC_WEIGHTS[i];
        }

        int expected =
                (11 - (sum % 11)) % 10;

        int actual =
                value.charAt(10) - '0';

        if (actual != expected) {

            throw new IllegalArgumentException(
                    "Digito verificador de RUC incorrecto"
            );
        }
    }

    // =====================================================
    // 6. VALIDACION DEL CORREO ELECTRONICO
    // =====================================================

    private static void validateEmail(
            String value) {

        if (value == null) {

            return;
        }

        if (!value.matches(
                "[^\\s@<>]+@[^\\s@<>.]+"
                + "(?:\\.[^\\s@<>.]+)+"
        )) {

            throw new IllegalArgumentException(
                    "Correo de contacto incorrecto"
            );
        }
    }

    // =====================================================
    // 7. VALIDACION DEL SITIO WEB
    // =====================================================

    private static void validateWebsite(
            String value) {

        if (value == null) {

            return;
        }

        try {

            URI uri = URI.create(value);

            String scheme = uri.getScheme();

            if (scheme == null

                    || !(
                        scheme.equalsIgnoreCase("https")
                        || scheme.equalsIgnoreCase("http")
                    )

                    || uri.getHost() == null

                    || uri.getRawUserInfo() != null) {

                throw new IllegalArgumentException();
            }

        } catch (IllegalArgumentException e) {

            throw new IllegalArgumentException(
                    "Sitio web incorrecto"
            );
        }
    }

    // =====================================================
    // 8. VALIDACION DEL PAIS
    // =====================================================

    private static String validateCountry(
            String value) {

        String normalized = required(
                value,
                2,
                "Pais"
        ).toUpperCase(Locale.ROOT);

        if (!COUNTRIES.contains(normalized)) {

            throw new IllegalArgumentException(
                    "Pais no reconocido"
            );
        }

        return normalized;
    }

    // =====================================================
    // 9. VALIDACION DE ZONA HORARIA
    // =====================================================

    private static String validateTimeZone(
            String value) {

        String normalized = required(
                value,
                100,
                "Zona horaria"
        );

        if (!ZoneId.getAvailableZoneIds()
                .contains(normalized)) {

            throw new IllegalArgumentException(
                    "Zona horaria no reconocida"
            );
        }

        return normalized;
    }

    // =====================================================
    // 10. VALIDACION DEL IDIOMA
    // =====================================================

    private static String validateLanguage(
            String value) {

        String normalized = required(
                value,
                20,
                "Idioma"
        );

        Locale locale;

        try {

            locale = new Locale.Builder()

                    .setLanguageTag(normalized)

                    .build();

        } catch (IllformedLocaleException e) {

            throw new IllegalArgumentException(
                    "Idioma no valido"
            );
        }

        if (locale.getLanguage().isBlank()) {

            throw new IllegalArgumentException(
                    "Idioma no valido"
            );
        }

        return required(
                locale.toLanguageTag(),
                20,
                "Idioma"
        );
    }

    // =====================================================
    // 11. VALIDACION DE MONEDA
    // =====================================================

    private static String validateCurrency(
            String value) {

        String normalized = required(
                value,
                3,
                "Moneda"
        ).toUpperCase(Locale.ROOT);

        try {

            Currency currency =
                    Currency.getInstance(normalized);

            if ("XXX".equals(
                    currency.getCurrencyCode())) {

                throw new IllegalArgumentException();
            }

            return currency.getCurrencyCode();

        } catch (IllegalArgumentException e) {

            throw new IllegalArgumentException(
                    "Moneda no reconocida"
            );
        }
    }
}
