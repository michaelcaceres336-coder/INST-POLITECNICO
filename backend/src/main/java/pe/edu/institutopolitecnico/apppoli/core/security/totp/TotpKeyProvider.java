package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.UUID;

public interface TotpKeyProvider {

    /** Returns the version used for new TOTP enrollments. */
    int currentKeyVersion();

    /** Returns a caller-owned AES key array that must be cleared after use. */
    byte[] loadKey(
            UUID installationId,
            int keyVersion)
            throws IOException, GeneralSecurityException;
}
