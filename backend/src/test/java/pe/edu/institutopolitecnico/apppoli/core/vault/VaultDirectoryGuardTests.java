package pe.edu.institutopolitecnico.apppoli.core.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;

import static org.junit.jupiter.api.Assertions.*;

class VaultDirectoryGuardTests {

    @TempDir
    Path directory;

    @Test
    void rejectMissingDirectory() {

        var guard = new VaultDirectoryGuard(
                directory.resolve("missing").toString()
        );

        assertThrows(
                GeneralSecurityException.class,
                guard::verify
        );
    }

    @Test
    void rejectFileInsteadOfDirectory() throws Exception {

        Path file = directory.resolve("invalid");

        Files.createFile(file);

        var guard = new VaultDirectoryGuard(
                file.toString()
        );

        assertThrows(
                GeneralSecurityException.class,
                guard::verify
        );
    }
}