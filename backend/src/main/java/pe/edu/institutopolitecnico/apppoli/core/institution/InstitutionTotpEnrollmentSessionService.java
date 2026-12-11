
package pe.edu.institutopolitecnico.apppoli.core.institution;

import pe.edu.institutopolitecnico.apppoli.core.security.totp.TotpService;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

final class InstitutionTotpEnrollmentSessionService
        implements AutoCloseable {

    // =====================================================
    // 1. POLITICAS DE VINCULACION
    // =====================================================

    private static final Duration MAX_VALIDITY =
            Duration.ofMinutes(10);

    private static final Duration MAX_AUTHORIZATION_VALIDITY =
            Duration.ofMinutes(15);

    private static final int MAX_ATTEMPTS = 5;

    private static final int MAX_ENROLLMENTS = 3;

    private static final int MAX_AUTHORIZATIONS = 32;

    private static final int MAX_INSTALLATIONS = 32;

    private static final UUID ZERO_UUID =
            new UUID(0L, 0L);

    private final TotpService totpService;

    private final Clock clock;

    private final Map<UUID, Session> sessions =
            new HashMap<>();

    private final Map<UUID, AuthorizationUsage> authorizations =
            new HashMap<>();

    private final Set<UUID> terminalInstallations =
            new HashSet<>();

    private boolean closed;


    // =====================================================
    // 2. CONSTRUCTOR
    // =====================================================

    InstitutionTotpEnrollmentSessionService(
            TotpService totpService,
            Clock clock) {

        this.totpService =
                Objects.requireNonNull(totpService);

        this.clock =
                Objects.requireNonNull(clock);
    }


    // =====================================================
    // 3. PREPARAR VINCULACION TEMPORAL
    // =====================================================

    synchronized SecretSnapshot prepare(
            AuthorizationContext authorization,
            InitialAdministratorData administrator) {

        requireOpen();

        Objects.requireNonNull(authorization);
        Objects.requireNonNull(administrator);

        Instant now = clock.instant();

        purgeExpiredInternal(now);

        requireValidAuthorization(
                authorization,
                now
        );

        UUID installationId =
                authorization.installationId();

        if (terminalInstallations.contains(installationId)) {

            throw new IllegalStateException(
                "La instalacion requiere verificacion"
            );
        }

        if (sessions.containsKey(installationId)) {

            throw new IllegalStateException(
                "Ya existe una vinculacion para la instalacion"
            );
        }

        if (sessions.size()
                + terminalInstallations.size()
                >= MAX_INSTALLATIONS) {

            throw new IllegalStateException(
                "Capacidad de vinculaciones agotada"
            );
        }

        AuthorizationUsage usage =
                authorizations.get(authorization.id());

        if (usage != null) {

            if (!usage.authorization.equals(authorization)) {

                throw new IllegalStateException(
                    "Contexto de autorizacion incorrecto"
                );
            }

            if (usage.enrollments >= MAX_ENROLLMENTS) {

                throw new IllegalStateException(
                    "Limite de vinculaciones alcanzado"
                );
            }

        } else {

            if (authorizations.size()
                    >= MAX_AUTHORIZATIONS) {

                throw new IllegalStateException(
                    "Capacidad de autorizaciones agotada"
                );
            }

            usage = new AuthorizationUsage(
                    authorization
            );
        }

        Instant expiresAt =
                now.plus(MAX_VALIDITY);

        if (authorization.expiresAt()
                .isBefore(expiresAt)) {

            expiresAt =
                    authorization.expiresAt();
        }

        UUID enrollmentId =
                UUID.randomUUID();

        UUID authenticatorId =
                UUID.randomUUID();

        byte[] secret =
                totpService.generateSecret();

        Session session = new Session(
                authorization,
                administrator,
                enrollmentId,
                authenticatorId,
                expiresAt,
                secret
        );

        SecretSnapshot result =
                session.snapshot(null);

        sessions.put(
                installationId,
                session
        );

        authorizations.put(
                authorization.id(),
                usage
        );

        usage.enrollments++;

        return result;
    }


    // =====================================================
    // 4. RESERVAR VINCULACION
    //
    // Cada reserva contabiliza un intento.
    // No se mantienen bloqueos Java durante operaciones JDBC.
    // =====================================================

    synchronized SecretSnapshot reserve(
            AuthorizationContext authorization,
            InitialAdministratorData administrator,
            UUID enrollmentId) {

        requireOpen();

        Instant now = clock.instant();

        purgeExpiredInternal(now);

        requireValidAuthorization(
                authorization,
                now
        );

        Session session = requireSession(
                authorization,
                administrator,
                enrollmentId
        );

        if (!session.expiresAt.isAfter(now)) {

            throw new IllegalStateException(
                "La vinculacion ha expirado"
            );
        }

        if (session.reservationId != null) {

            throw new IllegalStateException(
                "La vinculacion ya esta reservada"
            );
        }

        if (session.attempts >= MAX_ATTEMPTS) {

            throw new IllegalStateException(
                "Limite de intentos alcanzado"
            );
        }

        UUID reservationId =
                UUID.randomUUID();

        SecretSnapshot result =
                session.snapshot(reservationId);

        session.reservationId =
                reservationId;

        session.attempts++;

        return result;
    }


    // =====================================================
    // 5. LIBERAR RESERVA
    //
    // Solo debe utilizarse cuando se conoce que la
    // transaccion no fue confirmada.
    // =====================================================

    synchronized void release(
            AuthorizationContext authorization,
            InitialAdministratorData administrator,
            UUID enrollmentId,
            UUID reservationId) {

        requireOpen();

        Instant now = clock.instant();

        purgeExpiredInternal(now);

        Session session = requireReservation(
                authorization,
                administrator,
                enrollmentId,
                reservationId
        );

        if (!session.expiresAt.isAfter(now)

                || !authorization.expiresAt()
                    .isAfter(now)

                || session.attempts >= MAX_ATTEMPTS) {

            removeSession(session);

            return;
        }

        session.reservationId = null;
    }


    // =====================================================
    // 6. CONSUMIR VINCULACION
    //
    // Solo despues de un commit confirmado.
    // =====================================================

    synchronized void consume(
            AuthorizationContext authorization,
            InitialAdministratorData administrator,
            UUID enrollmentId,
            UUID reservationId) {

        requireOpen();

        purgeExpiredInternal(
                clock.instant()
        );

        Session session = requireReservation(
                authorization,
                administrator,
                enrollmentId,
                reservationId
        );

        finishSession(session);
    }


    // =====================================================
    // 7. INVALIDAR POR RESULTADO DESCONOCIDO
    //
    // Por ejemplo, una perdida de conexion durante commit.
    // No debe permitirse un segundo intento sin verificar BD.
    // =====================================================

    synchronized void invalidate(
            AuthorizationContext authorization,
            InitialAdministratorData administrator,
            UUID enrollmentId,
            UUID reservationId) {

        requireOpen();

        purgeExpiredInternal(
                clock.instant()
        );

        Session session = requireReservation(
                authorization,
                administrator,
                enrollmentId,
                reservationId
        );

        finishSession(session);
    }


    // =====================================================
    // 8. CANCELAR VINCULACION PENDIENTE
    // =====================================================

    synchronized void cancel(
            AuthorizationContext authorization,
            InitialAdministratorData administrator,
            UUID enrollmentId) {

        requireOpen();

        Instant now = clock.instant();

        purgeExpiredInternal(now);

        requireValidAuthorization(
                authorization,
                now
        );

        Session session = requireSession(
                authorization,
                administrator,
                enrollmentId
        );

        if (session.reservationId != null) {

            throw new IllegalStateException(
                "No se puede cancelar una vinculacion reservada"
            );
        }

        removeSession(session);
    }


    // =====================================================
    // 9. LIMPIEZA DE VINCULACIONES VENCIDAS
    // =====================================================

    synchronized void purgeExpired() {

        requireOpen();

        purgeExpiredInternal(
                clock.instant()
        );
    }

    private void purgeExpiredInternal(Instant now) {

        Iterator<Session> iterator =
                sessions.values().iterator();

        while (iterator.hasNext()) {

            Session session =
                    iterator.next();

            if (!session.expiresAt.isAfter(now)) {

                clear(session.secret);

                // Una reserva expirada conserva su bloqueo
                // hasta conocer el resultado transaccional.

                if (session.reservationId == null) {

                    iterator.remove();
                }
            }
        }

        authorizations.values().removeIf(

            usage -> !usage.authorization
                    .expiresAt()
                    .isAfter(now)
        );
    }


    // =====================================================
    // 10. VALIDAR AUTORIZACION
    // =====================================================

    private void requireValidAuthorization(
            AuthorizationContext authorization,
            Instant now) {

        Objects.requireNonNull(authorization);

        if (!authorization.expiresAt().isAfter(now)) {

            throw new IllegalStateException(
                "La autorizacion ha expirado"
            );
        }

        if (authorization.expiresAt().isAfter(

                now.plus(MAX_AUTHORIZATION_VALIDITY))) {

            throw new IllegalStateException(
                "Vigencia de autorizacion incorrecta"
            );
        }
    }


    // =====================================================
    // 11. VALIDAR IDENTIDAD DE VINCULACION
    // =====================================================

    private Session requireSession(
            AuthorizationContext authorization,
            InitialAdministratorData administrator,
            UUID enrollmentId) {

        Objects.requireNonNull(authorization);
        Objects.requireNonNull(administrator);
        Objects.requireNonNull(enrollmentId);

        Session session =
                sessions.get(
                    authorization.installationId()
                );

        if (session == null

                || !session.authorization
                    .equals(authorization)

                || !session.administrator
                    .equals(administrator)

                || !session.enrollmentId
                    .equals(enrollmentId)) {

            throw new IllegalStateException(
                "Vinculacion no disponible"
            );
        }

        return session;
    }


    // =====================================================
    // 12. VALIDAR IDENTIDAD DE RESERVA
    // =====================================================

    private Session requireReservation(
            AuthorizationContext authorization,
            InitialAdministratorData administrator,
            UUID enrollmentId,
            UUID reservationId) {

        Objects.requireNonNull(reservationId);

        Session session = requireSession(
                authorization,
                administrator,
                enrollmentId
        );

        if (!reservationId.equals(
                session.reservationId)) {

            throw new IllegalStateException(
                "Reserva no disponible"
            );
        }

        return session;
    }


    // =====================================================
    // 13. ELIMINAR ESTADO TEMPORAL
    // =====================================================

    private void removeSession(Session session) {

        clear(session.secret);

        sessions.remove(
                session.authorization.installationId()
        );
    }

    private void finishSession(Session session) {

        UUID installationId =
                session.authorization.installationId();

        removeSession(session);

        // Impedir nuevas vinculaciones para una instalacion
        // consumida o con resultado transaccional desconocido.

        terminalInstallations.add(
                installationId
        );
    }


    // =====================================================
    // 14. CIERRE DEL SERVICIO
    // =====================================================

    @Override
    public synchronized void close() {

        if (closed) {

            return;
        }

        sessions.values().forEach(

            session -> clear(session.secret)
        );

        sessions.clear();

        authorizations.clear();

        terminalInstallations.clear();

        closed = true;
    }

    private void requireOpen() {

        if (closed) {

            throw new IllegalStateException(
                "Servicio de vinculacion cerrado"
            );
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
    // 15. CONTEXTO INTERNO DE AUTORIZACION
    //
    // Debe construirse exclusivamente desde el backend.
    // No representa un token Bearer ni una identidad HTTP.
    // =====================================================

    record AuthorizationContext(
            UUID id,
            UUID installationId,
            Instant expiresAt) {

        AuthorizationContext {

            Objects.requireNonNull(id);
            Objects.requireNonNull(installationId);
            Objects.requireNonNull(expiresAt);

            if (ZERO_UUID.equals(id)

                    || ZERO_UUID.equals(installationId)) {

                throw new IllegalArgumentException(
                    "Identidad de autorizacion incorrecta"
                );
            }
        }

        @Override
        public String toString() {

            return "AuthorizationContext[PROTEGIDO]";
        }
    }


    // =====================================================
    // 16. CONTROL DE USO POR AUTORIZACION
    // =====================================================

    private static final class AuthorizationUsage {

        private final AuthorizationContext authorization;

        private int enrollments;

        private AuthorizationUsage(
                AuthorizationContext authorization) {

            this.authorization = authorization;
        }
    }


    // =====================================================
    // 17. ESTADO INTERNO DE VINCULACION
    // =====================================================

    private static final class Session {

        private final AuthorizationContext authorization;

        private final InitialAdministratorData administrator;

        private final UUID enrollmentId;

        private final UUID authenticatorId;

        private final Instant expiresAt;

        private final byte[] secret;

        private int attempts;

        private UUID reservationId;

        private Session(
                AuthorizationContext authorization,
                InitialAdministratorData administrator,
                UUID enrollmentId,
                UUID authenticatorId,
                Instant expiresAt,
                byte[] secret) {

            this.authorization = authorization;

            this.administrator = administrator;

            this.enrollmentId = enrollmentId;

            this.authenticatorId = authenticatorId;

            this.expiresAt = expiresAt;

            this.secret = secret;
        }

        private SecretSnapshot snapshot(
                UUID reservationId) {

            return new SecretSnapshot(
                    enrollmentId,
                    authenticatorId,
                    reservationId,
                    expiresAt,
                    secret
            );
        }

        @Override
        public String toString() {

            return "Session[PROTEGIDA]";
        }
    }


    // =====================================================
    // 18. COPIA CONTROLADA DEL SECRETO
    //
    // El llamador debe cerrar este objeto mediante
    // try-with-resources.
    //
    // Cada arreglo devuelto por copySecret pertenece
    // al llamador, quien debe limpiarlo.
    //
    // close() no libera una reserva transaccional.
    // =====================================================

    static final class SecretSnapshot
            implements AutoCloseable {

        private final UUID enrollmentId;

        private final UUID authenticatorId;

        private final UUID reservationId;

        private final Instant expiresAt;

        private byte[] secret;

        private SecretSnapshot(
                UUID enrollmentId,
                UUID authenticatorId,
                UUID reservationId,
                Instant expiresAt,
                byte[] secret) {

            this.enrollmentId = enrollmentId;

            this.authenticatorId = authenticatorId;

            this.reservationId = reservationId;

            this.expiresAt = expiresAt;

            this.secret = secret.clone();
        }

        UUID enrollmentId() {

            return enrollmentId;
        }

        UUID authenticatorId() {

            return authenticatorId;
        }

        UUID reservationId() {

            return reservationId;
        }

        Instant expiresAt() {

            return expiresAt;
        }

        synchronized byte[] copySecret() {

            if (secret == null) {

                throw new IllegalStateException(
                    "Copia de secreto cerrada"
                );
            }

            return secret.clone();
        }

        @Override
        public synchronized void close() {

            clear(secret);

            secret = null;
        }

        @Override
        public String toString() {

            return "SecretSnapshot[PROTEGIDO]";
        }
    }
}
