
package pe.edu.institutopolitecnico.apppoli.core.institution;

import pe.edu.institutopolitecnico.apppoli.core.security.totp.TotpService;

import pe.edu.institutopolitecnico.apppoli.core.institution
        .InstitutionTotpEnrollmentSessionService.AuthorizationContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.MessageDigest;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import java.util.Arrays;
import java.util.UUID;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class InstitutionTotpEnrollmentSessionServiceTests {

    private static final Instant START =
            Instant.parse("2026-01-01T12:00:00Z");

    private static final UUID INSTALLATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000001"
            );

    private static final UUID AUTHORIZATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000002"
            );

    private InstitutionTotpEnrollmentSessionService service;

    private MutableClock clock;

    private AuthorizationContext authorization;

    private InitialAdministratorData administrator;


    // =====================================================
    // PREPARACION
    // =====================================================

    @BeforeEach
    void setUp() {

        clock = new MutableClock(START);

        service =
                new InstitutionTotpEnrollmentSessionService(
                    new TotpService(),
                    clock
                );

        authorization = new AuthorizationContext(
                AUTHORIZATION,
                INSTALLATION,
                START.plus(Duration.ofMinutes(15))
        );

        administrator = new InitialAdministratorData(

                "DNI",

                "00000001",

                "PE",

                "Administrador",

                "Prueba",

                null,

                "administrador@example.invalid"
        );
    }

    @AfterEach
    void tearDown() {

        service.close();
    }


    // =====================================================
    // 1. GENERACION DE VINCULACION
    // =====================================================

    @Test
    void prepareGeneratesSecretAndIdentifiers() {

        try (var prepared =
                service.prepare(
                    authorization,
                    administrator
                )) {

            assertNotNull(
                    prepared.enrollmentId()
            );

            assertNotNull(
                    prepared.authenticatorId()
            );

            assertNotEquals(

                    prepared.enrollmentId(),

                    prepared.authenticatorId()
            );

            assertNull(
                    prepared.reservationId()
            );

            byte[] secret =
                    prepared.copySecret();

            try {

                assertEquals(
                        TotpService.SECRET_LENGTH,
                        secret.length
                );

            } finally {

                Arrays.fill(
                        secret,
                        (byte) 0
                );
            }
        }
    }


    // =====================================================
    // 2. VIGENCIA MAXIMA
    // =====================================================

    @Test
    void maximumLifetimeIsTenMinutes() {

        try (var prepared =
                service.prepare(
                    authorization,
                    administrator
                )) {

            assertEquals(

                    START.plus(Duration.ofMinutes(10)),

                    prepared.expiresAt()
            );
        }
    }


    // =====================================================
    // 3. LIMITAR VIGENCIA A LA AUTORIZACION
    // =====================================================

    @Test
    void lifetimeCannotExceedAuthorization() {

        var shortAuthorization =
                new AuthorizationContext(

                    AUTHORIZATION,

                    INSTALLATION,

                    START.plus(Duration.ofMinutes(3))
                );

        try (var prepared =
                service.prepare(
                    shortAuthorization,
                    administrator
                )) {

            assertEquals(

                    shortAuthorization.expiresAt(),

                    prepared.expiresAt()
            );
        }
    }


    // =====================================================
    // 4. AUTORIZACION VENCIDA
    // =====================================================

    @Test
    void rejectExpiredAuthorization() {

        clock.advance(
                Duration.ofMinutes(15)
        );

        assertThrows(

                IllegalStateException.class,

                () -> service.prepare(
                    authorization,
                    administrator
                )
        );
    }


    // =====================================================
    // 5. AUTORIZACION EXCESIVA
    // =====================================================

    @Test
    void rejectExcessiveAuthorizationLifetime() {

        var invalid =
                new AuthorizationContext(

                    AUTHORIZATION,

                    INSTALLATION,

                    START.plus(Duration.ofMinutes(16))
                );

        assertThrows(

                IllegalStateException.class,

                () -> service.prepare(
                    invalid,
                    administrator
                )
        );
    }


    // =====================================================
    // 6. VINCULACION DUPLICADA
    // =====================================================

    @Test
    void rejectDuplicateEnrollment() {

        prepare();

        var anotherAuthorization =
                new AuthorizationContext(

                    UUID.randomUUID(),

                    INSTALLATION,

                    authorization.expiresAt()
                );

        assertThrows(

                IllegalStateException.class,

                () -> service.prepare(
                    anotherAuthorization,
                    administrator
                )
        );
    }


    // =====================================================
    // 7. INSTALACION INCORRECTA
    // =====================================================

    @Test
    void rejectWrongInstallation() {

        UUID enrollmentId = prepare();

        var invalid =
                new AuthorizationContext(

                    AUTHORIZATION,

                    UUID.randomUUID(),

                    authorization.expiresAt()
                );

        assertThrows(

                IllegalStateException.class,

                () -> service.reserve(
                    invalid,
                    administrator,
                    enrollmentId
                )
        );
    }


    // =====================================================
    // 8. ADMINISTRADOR INCORRECTO
    // =====================================================

    @Test
    void rejectWrongAdministrator() {

        UUID enrollmentId = prepare();

        var anotherAdministrator =
                new InitialAdministratorData(

                    "DNI",

                    "00000002",

                    "PE",

                    "Otro",

                    "Administrador",

                    null,

                    "otro@example.invalid"
                );

        assertThrows(

                IllegalStateException.class,

                () -> service.reserve(
                    authorization,
                    anotherAdministrator,
                    enrollmentId
                )
        );
    }


    // =====================================================
    // 9. AUTORIZACION INCORRECTA
    // =====================================================

    @Test
    void rejectWrongAuthorization() {

        UUID enrollmentId = prepare();

        var invalid =
                new AuthorizationContext(

                    UUID.randomUUID(),

                    INSTALLATION,

                    authorization.expiresAt()
                );

        assertThrows(

                IllegalStateException.class,

                () -> service.reserve(
                    invalid,
                    administrator,
                    enrollmentId
                )
        );
    }


    // =====================================================
    // 10. CONTEXTO DE AUTORIZACION INMUTABLE
    // =====================================================

    @Test
    void rejectModifiedAuthorizationContext() {

        UUID enrollmentId = prepare();

        service.cancel(
                authorization,
                administrator,
                enrollmentId
        );

        var modified =
                new AuthorizationContext(

                    AUTHORIZATION,

                    INSTALLATION,

                    START.plus(Duration.ofMinutes(14))
                );

        assertThrows(

                IllegalStateException.class,

                () -> service.prepare(
                    modified,
                    administrator
                )
        );
    }


    // =====================================================
    // 11. CANCELACION
    // =====================================================

    @Test
    void cancelPendingEnrollment() {

        UUID enrollmentId = prepare();

        service.cancel(
                authorization,
                administrator,
                enrollmentId
        );

        assertThrows(

                IllegalStateException.class,

                () -> reserve(enrollmentId)
        );

        UUID newEnrollment = prepare();

        assertNotEquals(

                enrollmentId,

                newEnrollment
        );
    }


    // =====================================================
    // 12. LIMPIEZA POR VENCIMIENTO
    // =====================================================

    @Test
    void purgeExpiredEnrollment() {

        UUID enrollmentId = prepare();

        clock.advance(
                Duration.ofMinutes(10)
        );

        service.purgeExpired();

        assertThrows(

                IllegalStateException.class,

                () -> reserve(enrollmentId)
        );

        assertNotEquals(

                enrollmentId,

                prepare()
        );
    }


    // =====================================================
    // 13. RESERVA EXCLUSIVA
    // =====================================================

    @Test
    void reserveEnrollmentExclusively() {

        UUID enrollmentId = prepare();

        try (var reservation =
                reserve(enrollmentId)) {

            assertNotNull(
                    reservation.reservationId()
            );

            assertThrows(

                    IllegalStateException.class,

                    () -> reserve(enrollmentId)
            );
        }
    }


    // =====================================================
    // 14. LIBERACION DE RESERVA
    // =====================================================

    @Test
    void releasePermitsNewReservation() {

        UUID enrollmentId = prepare();

        UUID firstReservation;

        try (var reservation =
                reserve(enrollmentId)) {

            firstReservation =
                    reservation.reservationId();
        }

        service.release(

                authorization,

                administrator,

                enrollmentId,

                firstReservation
        );

        try (var reservation =
                reserve(enrollmentId)) {

            assertNotEquals(

                    firstReservation,

                    reservation.reservationId()
            );
        }
    }


    // =====================================================
    // 15. RECHAZAR RESERVAS OBSOLETAS
    // =====================================================

    @Test
    void rejectObsoleteReservation() {

        UUID enrollmentId = prepare();

        UUID firstReservation;

        try (var reservation =
                reserve(enrollmentId)) {

            firstReservation =
                    reservation.reservationId();
        }

        service.release(

                authorization,

                administrator,

                enrollmentId,

                firstReservation
        );

        try (var reservation =
                reserve(enrollmentId)) {

            assertThrows(

                    IllegalStateException.class,

                    () -> service.release(

                        authorization,

                        administrator,

                        enrollmentId,

                        firstReservation
                    )
            );

            assertThrows(

                    IllegalStateException.class,

                    () -> service.consume(

                        authorization,

                        administrator,

                        enrollmentId,

                        firstReservation
                    )
            );

            assertThrows(

                    IllegalStateException.class,

                    () -> service.invalidate(

                        authorization,

                        administrator,

                        enrollmentId,

                        firstReservation
                    )
            );
        }
    }


    // =====================================================
    // 16. CONSUMO DEFINITIVO
    // =====================================================

    @Test
    void consumeEnrollmentAfterCommit() {

        UUID enrollmentId = prepare();

        try (var reservation =
                reserve(enrollmentId)) {

            service.consume(

                    authorization,

                    administrator,

                    enrollmentId,

                    reservation.reservationId()
            );
        }

        assertThrows(

                IllegalStateException.class,

                () -> reserve(enrollmentId)
        );

        assertThrows(

                IllegalStateException.class,

                this::prepare
        );
    }


    // =====================================================
    // 17. RESULTADO TRANSACCIONAL DESCONOCIDO
    // =====================================================

    @Test
    void invalidateAfterUnknownTransactionOutcome() {

        UUID enrollmentId = prepare();

        try (var reservation =
                reserve(enrollmentId)) {

            service.invalidate(

                    authorization,

                    administrator,

                    enrollmentId,

                    reservation.reservationId()
            );
        }

        assertThrows(

                IllegalStateException.class,

                () -> reserve(enrollmentId)
        );

        assertThrows(

                IllegalStateException.class,

                this::prepare
        );
    }


    // =====================================================
    // 18. LIMITE DE CINCO INTENTOS
    // =====================================================

    @Test
    void enforceMaximumAttempts() {

        UUID enrollmentId = prepare();

        for (int attempt = 0;
                attempt < 5;
                attempt++) {

            try (var reservation =
                    reserve(enrollmentId)) {

                service.release(

                        authorization,

                        administrator,

                        enrollmentId,

                        reservation.reservationId()
                );
            }
        }

        assertThrows(

                IllegalStateException.class,

                () -> reserve(enrollmentId)
        );
    }


    // =====================================================
    // 19. LIMITE DE VINCULACIONES
    // =====================================================

    @Test
    void cancellationDoesNotResetEnrollmentLimit() {

        for (int index = 0;
                index < 3;
                index++) {

            UUID enrollmentId = prepare();

            service.cancel(

                    authorization,

                    administrator,

                    enrollmentId
            );
        }

        assertThrows(

                IllegalStateException.class,

                this::prepare
        );
    }


    // =====================================================
    // 20. RESERVA EXPIRADA
    // =====================================================

    @Test
    void expiredReservationRetainsExclusiveLock() {

        UUID enrollmentId = prepare();

        try (var reservation =
                reserve(enrollmentId)) {

            clock.advance(
                    Duration.ofMinutes(10)
            );

            service.purgeExpired();

            var newAuthorization =
                    new AuthorizationContext(

                        UUID.randomUUID(),

                        INSTALLATION,

                        clock.instant().plus(
                            Duration.ofMinutes(15)
                        )
                    );

            assertThrows(

                    IllegalStateException.class,

                    () -> service.prepare(

                        newAuthorization,

                        administrator
                    )
            );

            service.release(

                    authorization,

                    administrator,

                    enrollmentId,

                    reservation.reservationId()
            );

            try (var prepared =
                    service.prepare(

                        newAuthorization,

                        administrator
                    )) {

                assertNotEquals(

                        enrollmentId,

                        prepared.enrollmentId()
                );
            }
        }
    }


    // =====================================================
    // 21. CONSUMO DESPUES DEL VENCIMIENTO
    // =====================================================

    @Test
    void resolveConfirmedCommitAfterExpiration() {

        UUID enrollmentId = prepare();

        try (var reservation =
                reserve(enrollmentId)) {

            clock.advance(
                    Duration.ofMinutes(15)
            );

            service.purgeExpired();

            assertDoesNotThrow(

                () -> service.consume(

                    authorization,

                    administrator,

                    enrollmentId,

                    reservation.reservationId()
                )
            );
        }

        var newAuthorization =
                new AuthorizationContext(

                    UUID.randomUUID(),

                    INSTALLATION,

                    clock.instant().plus(
                        Duration.ofMinutes(15)
                    )
                );

        assertThrows(

                IllegalStateException.class,

                () -> service.prepare(

                    newAuthorization,

                    administrator
                )
        );
    }


    // =====================================================
    // 22. CAPACIDAD LIMITADA
    // =====================================================

    @Test
    void enforceBoundedAuthorizationCapacity() {

        for (int index = 0;
                index < 32;
                index++) {

            var context =
                    new AuthorizationContext(

                        UUID.randomUUID(),

                        UUID.randomUUID(),

                        authorization.expiresAt()
                    );

            try (var prepared =
                    service.prepare(
                        context,
                        administrator
                    )) {

                service.cancel(

                        context,

                        administrator,

                        prepared.enrollmentId()
                );
            }
        }

        assertThrows(

                IllegalStateException.class,

                this::prepare
        );

        clock.advance(
                Duration.ofMinutes(16)
        );

        service.purgeExpired();

        var freshAuthorization =
                new AuthorizationContext(

                    UUID.randomUUID(),

                    INSTALLATION,

                    clock.instant().plus(
                        Duration.ofMinutes(15)
                    )
                );

        try (var prepared =
                service.prepare(
                    freshAuthorization,
                    administrator
                )) {

            assertNotNull(
                    prepared.enrollmentId()
            );
        }
    }


    // =====================================================
    // 23. RESERVAS CONCURRENTES
    // =====================================================

    @Test
    void onlyOneConcurrentReservationSucceeds()
            throws Exception {

        UUID enrollmentId = prepare();

        var executor =
                Executors.newFixedThreadPool(2);

        var start =
                new CountDownLatch(1);

        try {

            var first = executor.submit(

                () -> {

                    start.await();

                    return attemptReservation(
                            enrollmentId
                    );
                }
            );

            var second = executor.submit(

                () -> {

                    start.await();

                    return attemptReservation(
                            enrollmentId
                    );
                }
            );

            start.countDown();

            boolean firstResult =
                    first.get(
                        5,
                        TimeUnit.SECONDS
                    );

            boolean secondResult =
                    second.get(
                        5,
                        TimeUnit.SECONDS
                    );

            assertTrue(

                    firstResult ^ secondResult,

                    "Solo una reserva debe ser aceptada"
            );

        } finally {

            executor.shutdownNow();
        }
    }


    // =====================================================
    // 24. COPIAS DEFENSIVAS
    // =====================================================

    @Test
    void protectSecretWithDefensiveCopies() {

        byte[] original = null;

        byte[] modified = null;

        byte[] recovered = null;

        try (var prepared =
                service.prepare(

                    authorization,

                    administrator
                )) {

            original =
                    prepared.copySecret();

            modified =
                    prepared.copySecret();

            modified[0] ^= 1;

            try (var reservation =
                    reserve(
                        prepared.enrollmentId()
                    )) {

                recovered =
                        reservation.copySecret();

                assertTrue(

                        MessageDigest.isEqual(
                            original,
                            recovered
                        ),

                        "El secreto interno fue modificado"
                );

                assertFalse(

                        MessageDigest.isEqual(
                            modified,
                            recovered
                        )
                );
            }

            prepared.close();

            assertThrows(

                    IllegalStateException.class,

                    prepared::copySecret
            );

        } finally {

            clear(original);

            clear(modified);

            clear(recovered);
        }
    }


    // =====================================================
    // 25. CIERRE DEFINITIVO
    // =====================================================

    @Test
    void closeRejectsFurtherOperations() {

        UUID enrollmentId = prepare();

        service.close();

        assertDoesNotThrow(
                service::close
        );

        assertThrows(

                IllegalStateException.class,

                this::prepare
        );

        assertThrows(

                IllegalStateException.class,

                () -> reserve(enrollmentId)
        );

        assertThrows(

                IllegalStateException.class,

                service::purgeExpired
        );
    }


    // =====================================================
    // 26. IMPEDIR CANCELAR UNA RESERVA
    // =====================================================

    @Test
    void rejectCancellationOfReservedEnrollment() {

        UUID enrollmentId = prepare();

        try (var reservation =
                reserve(enrollmentId)) {

            assertThrows(

                    IllegalStateException.class,

                    () -> service.cancel(

                        authorization,

                        administrator,

                        enrollmentId
                    )
            );
        }
    }


    // =====================================================
    // METODOS AUXILIARES
    // =====================================================

    private UUID prepare() {

        try (var prepared =
                service.prepare(
                    authorization,
                    administrator
                )) {

            return prepared.enrollmentId();
        }
    }

    private InstitutionTotpEnrollmentSessionService
            .SecretSnapshot reserve(UUID enrollmentId) {

        return service.reserve(

                authorization,

                administrator,

                enrollmentId
        );
    }

    private boolean attemptReservation(
            UUID enrollmentId) {

        try (var reservation =
                reserve(enrollmentId)) {

            return true;

        } catch (IllegalStateException exception) {

            return false;
        }
    }

    private static void clear(byte[] value) {

        if (value != null) {

            Arrays.fill(
                    value,
                    (byte) 0
            );
        }
    }


    // =====================================================
    // RELOJ CONTROLABLE PARA PRUEBAS
    // =====================================================

    private static final class MutableClock
            extends Clock {

        private Instant current;

        private MutableClock(Instant current) {

            this.current = current;
        }

        void advance(Duration duration) {

            current =
                    current.plus(duration);
        }

        @Override
        public ZoneId getZone() {

            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {

            return Clock.fixed(
                    current,
                    zone
            );
        }

        @Override
        public Instant instant() {

            return current;
        }
    }
}
