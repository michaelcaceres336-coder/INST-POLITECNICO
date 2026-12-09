package pe.edu.institutopolitecnico.apppoli.core.vault;

import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

@Service
public class VaultCryptoService {

    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    private static final int KEY_SIZE = 256;
    private static final int IV_SIZE = 12;
    private static final int TAG_SIZE = 128;

    private static final byte VERSION = 1;

    private final SecureRandom secureRandom = new SecureRandom();

    public SecretKey generateKey() throws GeneralSecurityException {

        KeyGenerator generator = KeyGenerator.getInstance(ALGORITHM);
        generator.init(KEY_SIZE, secureRandom);

        return generator.generateKey();
    }

    public byte[] encrypt(byte[] data, SecretKey key)
            throws GeneralSecurityException {

        byte[] iv = new byte[IV_SIZE];
        secureRandom.nextBytes(iv);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);

        cipher.init(
                Cipher.ENCRYPT_MODE,
                key,
                new GCMParameterSpec(TAG_SIZE, iv)
        );

        cipher.updateAAD(new byte[]{VERSION});

        byte[] encrypted = cipher.doFinal(data);

        return ByteBuffer.allocate(1 + iv.length + encrypted.length)
                .put(VERSION)
                .put(iv)
                .put(encrypted)
                .array();
    }

    public byte[] decrypt(byte[] data, SecretKey key)
            throws GeneralSecurityException {

        if (data == null || data.length < 1 + IV_SIZE + TAG_SIZE / 8) {
            throw new GeneralSecurityException("Formato de boveda invalido");
        }

        ByteBuffer buffer = ByteBuffer.wrap(data);

        byte version = buffer.get();

        if (version != VERSION) {
            throw new GeneralSecurityException("Version de boveda no soportada");
        }

        byte[] iv = new byte[IV_SIZE];
        buffer.get(iv);

        byte[] encrypted = new byte[buffer.remaining()];
        buffer.get(encrypted);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);

        cipher.init(
                Cipher.DECRYPT_MODE,
                key,
                new GCMParameterSpec(TAG_SIZE, iv)
        );

        cipher.updateAAD(new byte[]{version});

        return cipher.doFinal(encrypted);
    }
}