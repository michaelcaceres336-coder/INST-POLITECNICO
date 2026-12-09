package pe.edu.institutopolitecnico.apppoli.core.vault;

import com.sun.jna.Platform;
import com.sun.jna.platform.win32.Advapi32;
import com.sun.jna.platform.win32.Advapi32Util;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.Kernel32Util;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.platform.win32.Win32Exception;

import com.sun.security.auth.module.UnixSystem;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.security.GeneralSecurityException;

@Service
public class VaultDirectoryGuard {

    private final Path directory;

    public VaultDirectoryGuard(
            @Value("${app-poli.setup.directory:${user.home}/.app-poli-v2/dev}")
            String directory) {

        this.directory = Path.of(directory)
                .toAbsolutePath()
                .normalize();
    }

    public void verify()
            throws IOException, GeneralSecurityException {

        if (!Files.isDirectory(
                directory, LinkOption.NOFOLLOW_LINKS)) {

            throw new GeneralSecurityException(
                    "Directorio de boveda no disponible"
            );
        }

        if (Platform.isWindows()) {

            verifyWindows();

        } else if (Platform.isLinux()) {

            verifyLinux();

        } else {

            throw new GeneralSecurityException(
                    "Sistema operativo no soportado"
            );
        }

        if (!Files.isReadable(directory)
                || !Files.isWritable(directory)) {

            throw new GeneralSecurityException(
                    "Directorio de boveda no accesible"
            );
        }
    }

    private void verifyWindows()
            throws GeneralSecurityException {

        try {

            // Rechazar enlaces y puntos de redireccion.
            for (Path path = directory;
                    path != null;
                    path = path.getParent()) {

                int attributes = Kernel32Util.getFileAttributes(
                        path.toString()
                );

                if ((attributes
                        & WinNT.FILE_ATTRIBUTE_REPARSE_POINT) != 0) {

                    throw new GeneralSecurityException(
                            "Ruta de boveda no permitida"
                    );
                }
            }

            String sid = currentWindowsSid();

            verifyWindowsAcl(directory, sid);

            // El directorio padre tambien debe ser privado.
            Path parent = directory.getParent();

            if (parent == null) {
                throw new GeneralSecurityException(
                        "Directorio padre invalido"
                );
            }

            verifyWindowsAcl(parent, sid);

        } catch (Win32Exception e) {

            throw new GeneralSecurityException(
                    "No se pudieron verificar los permisos Windows"
            );
        }
    }

    private void verifyWindowsAcl(Path path, String sid)
            throws GeneralSecurityException {

        var descriptor =
                Advapi32Util.getFileSecurityDescriptor(
                        path.toFile(), false
                );

        String owner = Advapi32Util.convertSidToStringSid(
                descriptor.getOwner()
        );

        if (!sid.equals(owner)) {

            throw new GeneralSecurityException(
                    "Propietario del directorio invalido"
            );
        }

        if ((descriptor.Control
                & WinNT.SE_DACL_PROTECTED) == 0) {

            throw new GeneralSecurityException(
                    "La ACL no esta protegida"
            );
        }

        var acl = descriptor.getDiscretionaryACL();

        if (acl == null) {

            throw new GeneralSecurityException(
                    "ACL no disponible"
            );
        }

        var entries = acl.getACEs();

        if (entries.length != 1
                || !(entries[0] instanceof
                        WinNT.ACCESS_ALLOWED_ACE allowed)
                || !sid.equals(allowed.getSidString())
                || allowed.AceFlags != (
                        WinNT.OBJECT_INHERIT_ACE
                        | WinNT.CONTAINER_INHERIT_ACE)
                || allowed.Mask != WinNT.FILE_ALL_ACCESS) {

            throw new GeneralSecurityException(
                    "Permisos Windows no autorizados"
            );
        }
    }

    private String currentWindowsSid()
            throws GeneralSecurityException {

        WinNT.HANDLEByReference token =
                new WinNT.HANDLEByReference();

        if (!Advapi32.INSTANCE.OpenProcessToken(
                Kernel32.INSTANCE.GetCurrentProcess(),
                WinNT.TOKEN_QUERY,
                token)) {

            throw new GeneralSecurityException(
                    "No se pudo identificar la cuenta Windows"
            );
        }

        try {

            return Advapi32Util.getTokenAccount(
                    token.getValue()
            ).sidString;

        } finally {

            Kernel32.INSTANCE.CloseHandle(token.getValue());
        }
    }

    private void verifyLinux()
            throws IOException, GeneralSecurityException {

        for (Path path = directory;
                path != null;
                path = path.getParent()) {

            if (!Files.isDirectory(
                    path, LinkOption.NOFOLLOW_LINKS)) {

                throw new GeneralSecurityException(
                        "Ruta de boveda no permitida"
                );
            }
        }

        long uid = new UnixSystem().getUid();

        var attributes = Files.readAttributes(
                directory,
                "unix:uid,mode",
                LinkOption.NOFOLLOW_LINKS
        );

        long owner =
                ((Number) attributes.get("uid")).longValue();

        int mode =
                ((Number) attributes.get("mode")).intValue();

        if (uid == 0 || owner != uid) {

            throw new GeneralSecurityException(
                    "Propietario Linux no autorizado"
            );
        }

        if ((mode & 07777) != 0700) {

            throw new GeneralSecurityException(
                    "El directorio requiere permisos 0700"
            );
        }
    }
}