package pe.edu.institutopolitecnico.apppoli.core.vault;

import javax.crypto.SecretKey;

import java.io.IOException;
import java.security.GeneralSecurityException;

public interface VaultKeyProvider {

    SecretKey loadKey()
            throws IOException, GeneralSecurityException;
}