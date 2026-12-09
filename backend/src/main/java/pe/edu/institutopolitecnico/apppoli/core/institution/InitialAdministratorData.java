
package pe.edu.institutopolitecnico.apppoli.core.institution;

import java.util.Locale;
import java.util.Set;

record InitialAdministratorData(

        String tipoDocumento,
        String nroDocumento,
        String paisEmisorDocumento,
        String nombres,
        String apellidoPaterno,
        String apellidoMaterno,
        String correoInstitucional

) {

    private static final Set<String> DOCUMENT_TYPES =
            Set.of(
                "DNI",
                "CE",
                "PASAPORTE"
            );

    private static final Set<String> COUNTRIES =
            Set.of(Locale.getISOCountries());

    // =====================================================
    // 1. CONSTRUCTOR Y VALIDACION GENERAL
    // =====================================================

    InitialAdministratorData {

        tipoDocumento = validateDocumentType(
                tipoDocumento
        );

        paisEmisorDocumento = validateCountry(
                paisEmisorDocumento
        );

        nroDocumento = validateDocumentNumber(
                nroDocumento,
                tipoDocumento,
                paisEmisorDocumento
        );

        nombres = required(
                nombres,
                150,
                "Nombres"
        );

        apellidoPaterno = optional(
                apellidoPaterno,
                150,
                "Apellido paterno"
        );

        apellidoMaterno = optional(
                apellidoMaterno,
                150,
                "Apellido materno"
        );

        correoInstitucional = validateEmail(
                correoInstitucional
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

        if (value.codePoints()
                .anyMatch(Character::isISOControl)) {

            throw new IllegalArgumentException(
                field + ": caracteres no permitidos"
            );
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

        return normalized;
    }

    // =====================================================
    // 3. VALIDACION DE CAMPOS OBLIGATORIOS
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
    // 4. TIPO DE DOCUMENTO
    // =====================================================

    private static String validateDocumentType(
            String value) {

        String normalized = required(
                value,
                20,
                "Tipo de documento"
        );

        if (!normalized.matches("[A-Za-z]+")) {

            throw new IllegalArgumentException(
                "Tipo de documento incorrecto"
            );
        }

        normalized =
                normalized.toUpperCase(Locale.ROOT);

        if (!DOCUMENT_TYPES.contains(normalized)) {

            throw new IllegalArgumentException(
                "Tipo de documento no admitido"
            );
        }

        return normalized;
    }

    // =====================================================
    // 5. PAIS EMISOR DEL DOCUMENTO
    // =====================================================

    private static String validateCountry(
            String value) {

        String normalized = required(
                value,
                2,
                "Pais emisor"
        );

        if (!normalized.matches("[A-Za-z]{2}")) {

            throw new IllegalArgumentException(
                "Codigo de pais incorrecto"
            );
        }

        normalized =
                normalized.toUpperCase(Locale.ROOT);

        if (!COUNTRIES.contains(normalized)) {

            throw new IllegalArgumentException(
                "Pais emisor no reconocido"
            );
        }

        return normalized;
    }

    // =====================================================
    // 6. NUMERO DE DOCUMENTO
    // =====================================================

    private static String validateDocumentNumber(
            String value,
            String documentType,
            String country) {

        String normalized = required(
                value,
                40,
                "Numero de documento"
        );

        if (!normalized.matches("[A-Za-z0-9]+")) {

            throw new IllegalArgumentException(
                "Numero de documento incorrecto"
            );
        }

        normalized =
                normalized.toUpperCase(Locale.ROOT);

        if ("DNI".equals(documentType)) {

            if (!"PE".equals(country)) {

                throw new IllegalArgumentException(
                    "DNI reservado para documentos peruanos"
                );
            }

            if (!normalized.matches("[0-9]{8}")) {

                throw new IllegalArgumentException(
                    "El DNI debe tener ocho digitos"
                );
            }
        }

        return normalized;
    }

    // =====================================================
    // 7. CORREO INSTITUCIONAL
    // =====================================================

    private static String validateEmail(
            String value) {

        String normalized = required(
                value,
                254,
                "Correo institucional"
        );

        int separator =
                normalized.indexOf('@');

        if (separator <= 0

                || separator != normalized.lastIndexOf('@')

                || separator == normalized.length() - 1) {

            throw invalidEmail();
        }

        String local =
                normalized.substring(
                    0,
                    separator
                );

        String domain =
                normalized.substring(
                    separator + 1
                );

        if (local.length() > 64

                || !local.matches(
                    "[A-Za-z0-9._%+\\-]+"
                )

                || local.startsWith(".")

                || local.endsWith(".")

                || local.contains("..")) {

            throw invalidEmail();
        }

        String[] labels =
                domain.split("\\.", -1);

        if (labels.length < 2) {

            throw invalidEmail();
        }

        for (String label : labels) {

            if (!label.matches(
                    "[A-Za-z0-9]"
                    + "(?:[A-Za-z0-9-]{0,61}"
                    + "[A-Za-z0-9])?"
            )) {

                throw invalidEmail();
            }
        }

        return local
                + "@"
                + domain.toLowerCase(Locale.ROOT);
    }

    private static IllegalArgumentException
            invalidEmail() {

        return new IllegalArgumentException(
            "Correo institucional incorrecto"
        );
    }

    // =====================================================
    // 8. PROTECCION DE DATOS PERSONALES EN LOGS
    // =====================================================

    @Override
    public String toString() {

        return "InitialAdministratorData[PROTEGIDO]";
    }
}
