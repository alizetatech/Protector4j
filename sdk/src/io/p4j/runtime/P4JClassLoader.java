package io.p4j.runtime;

import java.io.ByteArrayInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.nio.file.Path;
import java.security.AllPermission;
import java.security.CodeSource;
import java.security.Permissions;
import java.security.ProtectionDomain;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Objects;

/**
 * Native-backed parallel ClassLoader for single JARs, Maven Shade Uber-JARs,
 * and Spring Boot Fat JARs.
 *
 * - Never receives plaintext .class bytes in Java: nativeMintClassToken() returns
 *   only a 28-byte ephemeral P4JT token, which JVMTI ClassFileLoadHook swaps for
 *   the decrypted class inside native C++ memory.
 * - Attaches a valid ProtectionDomain & CodeSource pointing to the .p4jx path so
 *   applications inspecting getProtectionDomain().getCodeSource().getLocation()
 *   resolve their installation directory seamlessly.
 */
public final class P4JClassLoader extends ClassLoader {

    static {
        registerAsParallelCapable();
    }

    private final ProtectionDomain defaultDomain;

    public P4JClassLoader(ClassLoader parent) {
        super(parent);
        this.defaultDomain = buildProtectionDomain();
    }

    private ProtectionDomain buildProtectionDomain() {
        try {
            String archiveProp = System.getProperty("p4j.archive.path", "");
            Path p = archiveProp.isBlank() ? Path.of("app.p4jx").toAbsolutePath() : Path.of(archiveProp).toAbsolutePath();
            URL codeSourceUrl = p.toUri().toURL();
            CodeSource cs = new CodeSource(codeSourceUrl, (Certificate[]) null);
            Permissions perms = new Permissions();
            perms.add(new AllPermission());
            return new ProtectionDomain(cs, perms, this, null);
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    protected Class<?> findClass(String binaryName) throws ClassNotFoundException {
        Objects.requireNonNull(binaryName, "binaryName");
        String internalName = binaryName.replace('.', '/');

        byte[] token = nativeMintClassToken(internalName);
        if (token == null) {
            throw new ClassNotFoundException(binaryName);
        }

        int lastDot = binaryName.lastIndexOf('.');
        if (lastDot > 0) {
            String pkgName = binaryName.substring(0, lastDot);
            if (getDefinedPackage(pkgName) == null) {
                try {
                    definePackage(pkgName, null, null, null, null, null, null, null);
                } catch (IllegalArgumentException ignored) {
                    // Concurrent thread already defined package
                }
            }
        }

        return super.defineClass(binaryName, token, 0, token.length, defaultDomain);
    }

    @Override
    protected URL findResource(String name) {
        String norm = normalizePath(name);
        if (norm == null || norm.endsWith(".class")) {
            return null;
        }
        int count = nativeGetResourceCount(norm);
        if (count <= 0) {
            return null;
        }
        return buildMemoryUrl(norm, 0);
    }

    @Override
    protected Enumeration<URL> findResources(String name) throws IOException {
        String norm = normalizePath(name);
        if (norm == null || norm.endsWith(".class")) {
            return Collections.emptyEnumeration();
        }
        int count = nativeGetResourceCount(norm);
        if (count <= 0) {
            return Collections.emptyEnumeration();
        }
        List<URL> urls = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            URL u = buildMemoryUrl(norm, i);
            if (u != null) {
                urls.add(u);
            }
        }
        return Collections.enumeration(urls);
    }

    @Override
    public InputStream getResourceAsStream(String name) {
        String norm = normalizePath(name);
        if (norm == null || norm.endsWith(".class")) {
            return null;
        }
        InputStream parentStream = getParent() != null ? getParent().getResourceAsStream(norm) : null;
        if (parentStream != null) {
            return parentStream;
        }
        if (nativeGetResourceCount(norm) > 0) {
            byte[] data = nativeReadEncryptedResourceAt(norm, 0);
            if (data != null) {
                return new ByteArrayInputStream(data);
            }
        }
        return null;
    }

    private static String normalizePath(String name) {
        if (name == null) {
            return null;
        }
        return name.startsWith("/") ? name.substring(1) : name;
    }

    private static URL buildMemoryUrl(String resourcePath, int index) {
        try {
            return new URL("p4j", "vault", -1, "/r" + index + "/" + resourcePath, new P4JMemoryUrlHandler(resourcePath, index));
        } catch (MalformedURLException e) {
            return null;
        }
    }

    private static final class P4JMemoryUrlHandler extends URLStreamHandler {
        private final String resourcePath;
        private final int index;

        P4JMemoryUrlHandler(String resourcePath, int index) {
            this.resourcePath = resourcePath;
            this.index = index;
        }

        @Override
        protected URLConnection openConnection(URL u) {
            return new URLConnection(u) {
                private byte[] cached;

                @Override
                public void connect() throws IOException {
                    if (!connected) {
                        cached = nativeReadEncryptedResourceAt(resourcePath, index);
                        if (cached == null) {
                            throw new FileNotFoundException("Encrypted resource not found: " + resourcePath);
                        }
                        connected = true;
                    }
                }

                @Override
                public int getContentLength() {
                    try {
                        connect();
                        return cached.length;
                    } catch (IOException e) {
                        return -1;
                    }
                }

                @Override
                public InputStream getInputStream() throws IOException {
                    connect();
                    return new ByteArrayInputStream(cached);
                }
            };
        }
    }

    private static native byte[] nativeMintClassToken(String internalName);

    private static native int nativeGetResourceCount(String resourcePath);

    private static native byte[] nativeReadEncryptedResourceAt(String resourcePath, int index);
}
