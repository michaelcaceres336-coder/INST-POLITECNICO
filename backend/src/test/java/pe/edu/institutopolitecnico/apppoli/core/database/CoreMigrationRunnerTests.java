package pe.edu.institutopolitecnico.apppoli.core.database;

import org.flywaydb.core.api.CoreMigrationType;
import org.flywaydb.core.api.MigrationInfo;
import org.flywaydb.core.api.MigrationState;
import org.flywaydb.core.api.MigrationVersion;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class CoreMigrationRunnerTests {

    private static final String DATABASE =
            "politecnica_v2_dev";

    private static final String UUID_FICTICIO =
            "00000000-0000-4000-8000-000000000001";

    private MigrationInfo migration(
            String version,
            MigrationState state) {

        var migration = mock(MigrationInfo.class);

        when(migration.getType())
                .thenReturn(CoreMigrationType.SQL);

        when(migration.getVersion())
                .thenReturn(
                        MigrationVersion.fromVersion(version)
                );

        when(migration.getState())
                .thenReturn(state);

        return migration;
    }

    @Test
    void acceptAuthorizedDestination() {

        assertEquals(
                1,
                CoreMigrationRunner.validateApproval(
                        DATABASE, "1", UUID_FICTICIO
                )
        );
    }

    @Test
    void rejectOriginalDatabase() {

        assertThrows(
                IllegalArgumentException.class,

                () -> CoreMigrationRunner.validateApproval(
                        "politecnica_bd",
                        "1",
                        UUID_FICTICIO
                )
        );
    }

    @Test
    void rejectInvalidIdentity() {

        assertThrows(
                IllegalArgumentException.class,

                () -> CoreMigrationRunner.validateApproval(
                        DATABASE,
                        "1",
                        "identidad-invalida"
                )
        );
    }

    @Test
    void detectNoPendingMigrations() {

        MigrationInfo[] migrations = {

            migration(
                    "1",
                    MigrationState.SUCCESS
            )
        };

        assertEquals(
                0,
                CoreMigrationRunner.validatePlan(
                        migrations, 1
                )
        );
    }

    @Test
    void detectPendingMigration() {

        MigrationInfo[] migrations = {

            migration(
                    "1",
                    MigrationState.SUCCESS
            ),

            migration(
                    "2",
                    MigrationState.PENDING
            )
        };

        assertEquals(
                1,
                CoreMigrationRunner.validatePlan(
                        migrations, 2
                )
        );
    }

    @Test
    void rejectUnauthorizedVersion() {

        MigrationInfo[] migrations = {

            migration(
                    "1",
                    MigrationState.SUCCESS
            ),

            migration(
                    "2",
                    MigrationState.PENDING
            )
        };

        assertThrows(
                IllegalStateException.class,

                () -> CoreMigrationRunner.validatePlan(
                        migrations, 1
                )
        );
    }

    @Test
    void rejectFailedMigration() {

        MigrationInfo[] migrations = {

            migration(
                    "1",
                    MigrationState.FAILED
            )
        };

        assertThrows(
                IllegalStateException.class,

                () -> CoreMigrationRunner.validatePlan(
                        migrations, 1
                )
        );
    }

    @Test
    void rejectMissingVersion() {

        MigrationInfo[] migrations = {

            migration(
                    "1",
                    MigrationState.SUCCESS
            ),

            migration(
                    "3",
                    MigrationState.PENDING
            )
        };

        assertThrows(
                IllegalStateException.class,

                () -> CoreMigrationRunner.validatePlan(
                        migrations, 3
                )
        );
    }
}