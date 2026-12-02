package io.p4j.runtime;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.net.JarURLConnection;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.net.URLStreamHandlerFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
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
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.zip.ZipEntry;

/**
 * Native-backed parallel ClassLoader for single JARs, Maven Shade Uber-JARs,
 * and Spring Boot 3.x Fat JARs.
 *
 * Registers a global URLStreamHandlerFactory so that even when Spring's UrlResource
 * reconstructs jar: or p4j: URLs from Strings/URIs during @ComponentScan and
 * @EnableJpaRepositories, all metadata reads stay 100% in memory via p4j_core.
 */
public final class P4JClassLoader extends ClassLoader {

    private static final String VIRTUAL_JAR_PREFIX = "file:/p4j-vault/metadata.jar!/";
    private static final AtomicBoolean FACTORY_INSTALLED = new AtomicBoolean(false);
    private static volatile P4JClassLoader primaryInstance;

    static {
        registerAsParallelCapable();
    }

    private static final byte[] EMPTY_ZIP_EOCD = new byte[]{
            0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0
    };

    private final ProtectionDomain defaultDomain;
    private volatile InMemoryVaultJarFile virtualJarFile;
    private final Object jarLock = new Object();

    public P4JClassLoader(ClassLoader parent) {
        super(parent);
        this.defaultDomain = buildProtectionDomain();
        primaryInstance = this;
        installGlobalUrlFactory();
    }

    private static void installGlobalUrlFactory() {
        if (!FACTORY_INSTALLED.compareAndSet(false, true)) {
            return;
        }
        try {
            URLStreamHandler jdkJarHandler = (URLStreamHandler) Class
                    .forName("sun.net.www.protocol.jar.Handler")
                    .getDeclaredConstructor()
                    .newInstance();
            Method jdkParseUrl = URLStreamHandler.class.getDeclaredMethod(
                    "parseURL", URL.class, String.class, int.class, int.class);
            jdkParseUrl.setAccessible(true);
            Method jdkOpenConn = URLStreamHandler.class.getDeclaredMethod("openConnection", URL.class);
            jdkOpenConn.setAccessible(true);

            URL.setURLStreamHandlerFactory(new URLStreamHandlerFactory() {
                @Override
                public URLStreamHandler createURLStreamHandler(String protocol) {
                    if ("p4j".equals(protocol)) {
                        return new GlobalP4JProtocolHandler();
                    }
                    if ("jar".equals(protocol)) {
                        return new GlobalJarProtocolHandler(jdkJarHandler, jdkParseUrl, jdkOpenConn);
                    }
                    return null;
                }
            });
        } catch (Throwable ignored) {
            // Fallback if factory was already installed by a host container
        }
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
                }
            }
        }

        Class<?> defined = super.defineClass(binaryName, token, 0, token.length, defaultDomain);
        if ("org.apache.catalina.webresources.TomcatURLStreamHandlerFactory".equals(binaryName)) {
            try {
                defined.getMethod("disable").invoke(null);
            } catch (Throwable ignored) {
            }
        }
        return defined;
    }

    @Override
    protected URL findResource(String name) {
        String norm = normalizePath(name);
        if (norm == null) {
            return null;
        }
        if (norm.endsWith(".class")) {
            String internalName = norm.substring(0, norm.length() - 6);
            if (!nativeHasProtectedClass(internalName)) {
                return null;
            }
            return buildClassSkeletonUrl(norm, internalName);
        }
        int count = nativeGetResourceCount(norm);
        if (count > 0) {
            return buildMemoryUrl(norm, 0);
        }
        if (nativeHasPackagePrefix(norm)) {
            return buildVirtualJarUrl(norm);
        }
        return null;
    }

    @Override
    protected Enumeration<URL> findResources(String name) throws IOException {
        String norm = normalizePath(name);
        if (norm == null) {
            return Collections.emptyEnumeration();
        }
        if (norm.endsWith(".class")) {
            String internalName = norm.substring(0, norm.length() - 6);
            if (!nativeHasProtectedClass(internalName)) {
                return Collections.emptyEnumeration();
            }
            URL u = buildClassSkeletonUrl(norm, internalName);
            return u != null ? Collections.enumeration(List.of(u)) : Collections.emptyEnumeration();
        }
        int count = nativeGetResourceCount(norm);
        if (count > 0) {
            List<URL> urls = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                URL u = buildMemoryUrl(norm, i);
                if (u != null) {
                    urls.add(u);
                }
            }
            return Collections.enumeration(urls);
        }
        if (nativeHasPackagePrefix(norm)) {
            URL u = buildVirtualJarUrl(norm);
            return u != null ? Collections.enumeration(List.of(u)) : Collections.emptyEnumeration();
        }
        return Collections.emptyEnumeration();
    }

    @Override
    public InputStream getResourceAsStream(String name) {
        String norm = normalizePath(name);
        if (norm == null) {
            return null;
        }
        InputStream parentStream = getParent() != null ? getParent().getResourceAsStream(norm) : null;
        if (parentStream != null) {
            return parentStream;
        }
        if (norm.endsWith(".class")) {
            String internalName = norm.substring(0, norm.length() - 6);
            byte[] skeleton = nativeReadClassSkeleton(internalName);
            return skeleton != null ? new ByteArrayInputStream(skeleton) : null;
        }
        if (nativeGetResourceCount(norm) > 0) {
            byte[] data = nativeReadEncryptedResourceAt(norm, 0);
            if (data != null) {
                return new ByteArrayInputStream(data);
            }
        }
        return null;
    }

    private InMemoryVaultJarFile getOrCreateVirtualJarFile() throws IOException {
        InMemoryVaultJarFile existing = virtualJarFile;
        if (existing != null) {
            return existing;
        }
        synchronized (jarLock) {
            if (virtualJarFile == null) {
                Path stubZip = Files.createTempFile("p4j_vjar_", ".jar");
                Files.write(stubZip, EMPTY_ZIP_EOCD);
                stubZip.toFile().deleteOnExit();
                virtualJarFile = new InMemoryVaultJarFile(stubZip.toFile());
            }
            return virtualJarFile;
        }
    }

    private static String normalizePath(String name) {
        if (name == null) {
            return null;
        }
        return name.startsWith("/") ? name.substring(1) : name;
    }

    private static URL buildMemoryUrl(String resourcePath, int index) {
        try {
            return new URL("p4j", "vault", -1, "/r" + index + "/" + resourcePath);
        } catch (MalformedURLException e) {
            return null;
        }
    }

    private static URL buildClassSkeletonUrl(String classResourcePath, String internalName) {
        try {
            return new URL("p4j", "vault", -1, "/cls/" + classResourcePath);
        } catch (MalformedURLException e) {
            return null;
        }
    }

    private URL buildVirtualJarUrl(String dirPrefix) {
        try {
            String clean = dirPrefix.endsWith("/") ? dirPrefix : (dirPrefix.isEmpty() ? "" : dirPrefix + "/");
            return new URL("jar", "", -1, VIRTUAL_JAR_PREFIX + clean);
        } catch (MalformedURLException e) {
            return null;
        }
    }

    private static final class GlobalP4JProtocolHandler extends URLStreamHandler {
        @Override
        protected URLConnection openConnection(URL u) throws IOException {
            String path = u.getPath();
            if (path == null) {
                throw new FileNotFoundException("Empty p4j URL path");
            }
            if (path.startsWith("/cls/") && path.endsWith(".class")) {
                String internal = path.substring(5, path.length() - 6);
                return new VaultStreamConnection(u, internal, 0, true);
            }
            if (path.startsWith("/r")) {
                int slash = path.indexOf('/', 2);
                if (slash > 2) {
                    int idx = Integer.parseInt(path.substring(2, slash));
                    String resPath = path.substring(slash + 1);
                    return new VaultStreamConnection(u, resPath, idx, false);
                }
            }
            throw new FileNotFoundException("Invalid p4j URL: " + u);
        }
    }

    private static final class GlobalJarProtocolHandler extends URLStreamHandler {
        private final URLStreamHandler jdkJarHandler;
        private final Method jdkParseUrl;
        private final Method jdkOpenConn;

        GlobalJarProtocolHandler(URLStreamHandler jdkJarHandler, Method jdkParseUrl, Method jdkOpenConn) {
            this.jdkJarHandler = jdkJarHandler;
            this.jdkParseUrl = jdkParseUrl;
            this.jdkOpenConn = jdkOpenConn;
        }

        @Override
        protected void parseURL(URL u, String spec, int start, int limit) {
            String raw = spec.substring(start, limit);
            String base = u.getFile();
            if (raw.startsWith(VIRTUAL_JAR_PREFIX) || (base != null && base.startsWith(VIRTUAL_JAR_PREFIX))) {
                String file;
                if (raw.startsWith("file:")) {
                    file = raw;
                } else {
                    int bang = base != null ? base.indexOf("!/") : -1;
                    String basePrefix = bang >= 0 ? base.substring(0, bang + 2) : VIRTUAL_JAR_PREFIX;
                    String baseEntry = bang >= 0 ? base.substring(bang + 2) : "";
                    if (raw.startsWith("/")) {
                        file = basePrefix + raw.substring(1);
                    } else if (!baseEntry.isEmpty() && raw.startsWith(baseEntry)) {
                        file = basePrefix + raw;
                    } else {
                        int lastSlash = baseEntry.lastIndexOf('/');
                        String dir = lastSlash >= 0 ? baseEntry.substring(0, lastSlash + 1) : "";
                        file = basePrefix + dir + raw;
                    }
                }
                setURL(u, "jar", "", -1, null, null, file, null, null);
                return;
            }
            try {
                jdkParseUrl.invoke(jdkJarHandler, u, spec, start, limit);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }

        @Override
        protected URLConnection openConnection(URL u) throws IOException {
            String file = u.getFile();
            if (file != null && file.startsWith(VIRTUAL_JAR_PREFIX)) {
                return new JarURLConnection(u) {
                    private byte[] cachedBytes;

                    private byte[] loadEntryBytes() throws IOException {
                        if (cachedBytes != null) {
                            return cachedBytes;
                        }
                        String entry = getEntryName();
                        if (entry != null && entry.endsWith(".class")) {
                            String internalName = entry.substring(0, entry.length() - 6);
                            byte[] skel = nativeReadClassSkeleton(internalName);
                            if (skel != null) {
                                cachedBytes = skel;
                                return cachedBytes;
                            }
                        }
                        if (entry != null && nativeGetResourceCount(entry) > 0) {
                            byte[] data = nativeReadEncryptedResourceAt(entry, 0);
                            if (data != null) {
                                cachedBytes = data;
                                return cachedBytes;
                            }
                        }
                        throw new FileNotFoundException("Virtual JAR entry not found: " + entry);
                    }

                    @Override
                    public void connect() {
                        connected = true;
                    }

                    @Override
                    public JarFile getJarFile() throws IOException {
                        P4JClassLoader loader = primaryInstance;
                        if (loader == null) {
                            throw new IOException("P4JClassLoader not initialized");
                        }
                        return loader.getOrCreateVirtualJarFile();
                    }

                    @Override
                    public JarEntry getJarEntry() throws IOException {
                        String entry = getEntryName();
                        if (entry == null || entry.isEmpty()) {
                            return null;
                        }
                        return getJarFile().getJarEntry(entry);
                    }

                    @Override
                    public int getContentLength() {
                        long len = getContentLengthLong();
                        return len > Integer.MAX_VALUE ? -1 : (int) len;
                    }

                    @Override
                    public long getContentLengthLong() {
                        try {
                            return loadEntryBytes().length;
                        } catch (IOException e) {
                            return -1L;
                        }
                    }

                    @Override
                    public InputStream getInputStream() throws IOException {
                        return new ByteArrayInputStream(loadEntryBytes());
                    }
                };
            }
            try {
                return (URLConnection) jdkOpenConn.invoke(jdkJarHandler, u);
            } catch (Exception e) {
                if (e.getCause() instanceof IOException ioe) {
                    throw ioe;
                }
                throw new IOException(e);
            }
        }
    }

    private static final class InMemoryVaultJarFile extends JarFile {
        private volatile List<JarEntry> cachedEntries;

        InMemoryVaultJarFile(File stubFile) throws IOException {
            super(stubFile);
        }

        private List<JarEntry> loadEntries() {
            List<JarEntry> list = cachedEntries;
            if (list != null) {
                return list;
            }
            byte[] raw = nativeListAllClassPaths();
            if (raw == null || raw.length == 0) {
                cachedEntries = List.of();
                return cachedEntries;
            }
            String text = new String(raw, StandardCharsets.UTF_8);
            String[] lines = text.split("\n");
            List<JarEntry> built = new ArrayList<>(lines.length);
            for (String line : lines) {
                if (!line.isEmpty()) {
                    JarEntry je = new JarEntry(line);
                    je.setSize(1);
                    built.add(je);
                }
            }
            cachedEntries = Collections.unmodifiableList(built);
            return cachedEntries;
        }

        @Override
        public Enumeration<JarEntry> entries() {
            return Collections.enumeration(loadEntries());
        }

        @Override
        public JarEntry getJarEntry(String name) {
            if (name != null && name.endsWith(".class")) {
                String internalName = name.substring(0, name.length() - 6);
                if (nativeHasProtectedClass(internalName)) {
                    JarEntry je = new JarEntry(name);
                    je.setSize(1);
                    return je;
                }
            }
            return null;
        }

        @Override
        public ZipEntry getEntry(String name) {
            return getJarEntry(name);
        }

        @Override
        public InputStream getInputStream(ZipEntry ze) throws IOException {
            if (ze == null) {
                throw new FileNotFoundException("Null ZipEntry");
            }
            String name = ze.getName();
            if (name.endsWith(".class")) {
                String internalName = name.substring(0, name.length() - 6);
                byte[] skel = nativeReadClassSkeleton(internalName);
                if (skel != null) {
                    return new ByteArrayInputStream(skel);
                }
            }
            throw new FileNotFoundException("Class skeleton not found: " + name);
        }

        @Override
        public void close() {
        }
    }

    private static final class P4JMemoryUrlHandler extends URLStreamHandler {
        private final String targetPath;
        private final int index;
        private final boolean isClassSkeleton;

        P4JMemoryUrlHandler(String targetPath, int index, boolean isClassSkeleton) {
            this.targetPath = targetPath;
            this.index = index;
            this.isClassSkeleton = isClassSkeleton;
        }

        @Override
        protected URLConnection openConnection(URL u) {
            return new VaultStreamConnection(u, targetPath, index, isClassSkeleton);
        }
    }

    private static final class VaultStreamConnection extends URLConnection {
        private final String targetPath;
        private final int index;
        private final boolean isClassSkeleton;
        private byte[] cached;

        VaultStreamConnection(URL u, String targetPath, int index, boolean isClassSkeleton) {
            super(u);
            this.targetPath = targetPath;
            this.index = index;
            this.isClassSkeleton = isClassSkeleton;
        }

        @Override
        public void connect() throws IOException {
            if (!connected) {
                cached = isClassSkeleton
                        ? nativeReadClassSkeleton(targetPath)
                        : nativeReadEncryptedResourceAt(targetPath, index);
                if (cached == null) {
                    throw new FileNotFoundException("Encrypted entry not found: " + targetPath);
                }
                connected = true;
            }
        }

        @Override
        public int getContentLength() {
            long len = getContentLengthLong();
            return len > Integer.MAX_VALUE ? -1 : (int) len;
        }

        @Override
        public long getContentLengthLong() {
            try {
                connect();
                return cached.length;
            } catch (IOException e) {
                return -1L;
            }
        }

        @Override
        public InputStream getInputStream() throws IOException {
            connect();
            return new ByteArrayInputStream(cached);
        }
    }

    private static native byte[] nativeMintClassToken(String internalName);

    private static native boolean nativeHasProtectedClass(String internalName);

    private static native boolean nativeHasPackagePrefix(String prefix);

    private static native byte[] nativeListAllClassPaths();

    private static native byte[] nativeReadClassSkeleton(String internalName);

    private static native int nativeGetResourceCount(String resourcePath);

    private static native byte[] nativeReadEncryptedResourceAt(String resourcePath, int index);
}
