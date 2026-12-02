package io.p4j.packer;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarInputStream;
import java.util.jar.Manifest;

/**
 * CLI Packer supporting:
 *  - Standard Java JARs
 *  - Spring Boot Fat JARs (BOOT-INF/classes + BOOT-INF/lib/*.jar + Start-Class)
 *  - WAR archives (WEB-INF/classes + WEB-INF/lib/*.jar)
 *  - Automatic transparent method-level Metaspace hollowing (zero source code changes)
 *  - Embedded native white-box key binding & SHA-256 jvm.dll pinning
 */
public final class P4JPacker {

    public static void main(String[] args) throws Exception {
        Path inputJar = null;
        Path outputP4jx = null;
        Path outputKey = null;
        Path pinnedJvmPath = null;
        String embeddedSeedHex = null;
        String overrideMainClass = null;
        boolean enableAntiDebug = true;
        boolean autoHollow = true;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--input", "-i" -> inputJar = Path.of(args[++i]);
                case "--output", "-o" -> outputP4jx = Path.of(args[++i]);
                case "--key-out", "-k" -> outputKey = Path.of(args[++i]);
                case "--embedded-seed" -> embeddedSeedHex = args[++i].trim();
                case "--pin-jvm" -> pinnedJvmPath = Path.of(args[++i]);
                case "--main-class", "-m" -> overrideMainClass = args[++i];
                case "--no-antidebug" -> enableAntiDebug = false;
                case "--annotated-only" -> autoHollow = false;
                default -> throw new IllegalArgumentException("Unknown argument: " + args[i]);
            }
        }

        if (inputJar == null || outputP4jx == null || (outputKey == null && embeddedSeedHex == null)) {
            System.err.println("Usage: P4JPacker --input <app.jar> --output <app.p4jx> (--embedded-seed <64hex> | --key-out <runtime.p4jk>) [--pin-jvm <jvm.dll>] [--main-class <Main>] [--annotated-only]");
            System.exit(1);
        }

        byte[] embeddedShareB = null;
        if (embeddedSeedHex != null) {
            embeddedShareB = HexFormat.of().parseHex(embeddedSeedHex);
            if (embeddedShareB.length != 32) {
                throw new IllegalArgumentException("--embedded-seed must be exactly 64 hex characters (32 bytes)");
            }
        }

        List<ClassHollower.HollowResult> classes = new ArrayList<>();
        Set<String> seenClasses = new HashSet<>();
        List<P4JXContainerWriter.RawResource> resources = new ArrayList<>();

        String manifestMainClass = null;
        String springStartClass = null;
        int nestedJarsProcessed = 0;

        try (JarFile jar = new JarFile(inputJar.toFile())) {
            Manifest manifest = jar.getManifest();
            if (manifest != null) {
                Attributes mainAttrs = manifest.getMainAttributes();
                manifestMainClass = mainAttrs.getValue(Attributes.Name.MAIN_CLASS);
                springStartClass = mainAttrs.getValue("Start-Class");
            }

            String resolvedMain = overrideMainClass != null
                    ? overrideMainClass
                    : (springStartClass != null ? springStartClass : manifestMainClass);
            String appPackagePrefix = deriveApplicationPackagePrefix(resolvedMain);

            boolean isFatArchive = (springStartClass != null)
                    || jar.getEntry("BOOT-INF/classes/") != null
                    || jar.getEntry("WEB-INF/classes/") != null;

            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }

                String rawName = entry.getName();
                byte[] bytes;
                try (InputStream is = jar.getInputStream(entry)) {
                    bytes = is.readAllBytes();
                }

                if (isFatArchive) {
                    if (rawName.startsWith("BOOT-INF/classes/") || rawName.startsWith("WEB-INF/classes/")) {
                        String stripped = rawName.startsWith("BOOT-INF/classes/")
                                ? rawName.substring("BOOT-INF/classes/".length())
                                : rawName.substring("WEB-INF/classes/".length());
                        if (!stripped.isEmpty()) {
                            ingestEntry(stripped, bytes, autoHollow, classes, seenClasses, resources);
                        }
                    } else if ((rawName.startsWith("BOOT-INF/lib/") || rawName.startsWith("WEB-INF/lib/"))
                            && rawName.toLowerCase(Locale.ROOT).endsWith(".jar")) {
                        ingestNestedJar(bytes, classes, seenClasses, resources);
                        nestedJarsProcessed++;
                    } else if (!rawName.startsWith("org/springframework/boot/loader/")
                            && !isIgnoredMetaEntry(rawName)) {
                        resources.add(new P4JXContainerWriter.RawResource(rawName, bytes));
                    }
                } else {
                    if (!isIgnoredMetaEntry(rawName)) {
                        // In Maven Shade / Gradle Shadow Uber-JARs, scope automatic method hollowing
                        // to the application's own package tree while encrypting 100% of all classes!
                        boolean hollowEntry = autoHollow
                                && (appPackagePrefix.isEmpty() || rawName.startsWith(appPackagePrefix));
                        ingestEntry(rawName, bytes, hollowEntry, classes, seenClasses, resources);
                    }
                }
            }
        }

        String finalMainClass = overrideMainClass != null
                ? overrideMainClass
                : (springStartClass != null ? springStartClass : manifestMainClass);

        if (finalMainClass == null || finalMainClass.isBlank()) {
            throw new IllegalStateException("No Main-Class / Start-Class found in MANIFEST.MF and --main-class not specified.");
        }

        // Auto-synthesize META-INF/spring.components if not already present so Spring Boot
        // @ComponentScan, @EnableJpaRepositories, and @EntityScan resolve all beans directly
        boolean hasSpringComponents = resources.stream()
                .anyMatch(r -> "META-INF/spring.components".equals(r.path()));
        int indexedSpringBeans = 0;
        if (!hasSpringComponents) {
            StringBuilder sb = new StringBuilder();
            for (ClassHollower.HollowResult cls : classes) {
                if (!cls.springStereotypes().isEmpty()) {
                    sb.append(cls.internalClassName().replace('/', '.'))
                      .append('=')
                      .append(String.join(",", cls.springStereotypes()))
                      .append('\n');
                    indexedSpringBeans++;
                }
            }
            if (indexedSpringBeans > 0) {
                resources.add(new P4JXContainerWriter.RawResource(
                        "META-INF/spring.components",
                        sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8)
                ));
            }
        }

        P4JXContainerWriter writer = new P4JXContainerWriter();
        P4JXContainerWriter.PackSummary summary = writer.writeContainer(
                finalMainClass.trim(),
                classes,
                resources,
                enableAntiDebug,
                embeddedShareB,
                pinnedJvmPath,
                outputP4jx,
                outputKey
        );

        System.out.println("[P4J-Packer] Sealed container v2 created successfully:");
        System.out.println("  Input Archive      : " + inputJar.toAbsolutePath()
                + (nestedJarsProcessed > 0 ? " (Fat JAR with " + nestedJarsProcessed + " nested libs)" : ""));
        System.out.println("  Output .p4jx       : " + outputP4jx.toAbsolutePath() + " (" + summary.outputBytes() + " bytes)");
        System.out.println("  Resolved Main-Class: " + finalMainClass);
        System.out.println("  Encrypted Classes  : " + summary.totalClasses());
        System.out.println("  Hollowed Methods   : " + summary.hollowedMethods()
                + " (" + summary.autoWrappedMethods() + " auto-wrapped transparently)");
        System.out.println("  Encrypted Assets   : " + summary.totalResources()
                + (indexedSpringBeans > 0 ? " (auto-indexed " + indexedSpringBeans + " Spring beans)" : ""));
        System.out.println("  Key Storage Mode   : " + (embeddedShareB != null ? "EMBEDDED WHITE-BOX NATIVE" : "EXTERNAL .p4jk"));
        System.out.println("  Pinned JVM SHA-256 : " + summary.jvmSha256Hex());
    }

    private static void ingestNestedJar(
            byte[] nestedJarBytes,
            List<ClassHollower.HollowResult> classes,
            Set<String> seenClasses,
            List<P4JXContainerWriter.RawResource> resources
    ) throws IOException {
        try (JarInputStream jis = new JarInputStream(new ByteArrayInputStream(nestedJarBytes))) {
            JarEntry ne;
            while ((ne = jis.getNextJarEntry()) != null) {
                if (ne.isDirectory()) {
                    continue;
                }
                String name = ne.getName();
                if (isIgnoredMetaEntry(name)) {
                    continue;
                }
                byte[] entryBytes = jis.readAllBytes();
                ingestEntry(name, entryBytes, false, classes, seenClasses, resources);
            }
        }
    }

    private static void ingestEntry(
            String entryName,
            byte[] bytes,
            boolean autoHollowClasses,
            List<ClassHollower.HollowResult> classes,
            Set<String> seenClasses,
            List<P4JXContainerWriter.RawResource> resources
    ) throws IOException {
        if (entryName.startsWith("META-INF/versions/")) {
            // Skip multi-release overrides (e.g. Java 21+ classes inside dependencies) to stay compatible with Java 17 runtime
            return;
        }
        if (entryName.endsWith(".class")) {
            if (entryName.equals("module-info.class")
                    || entryName.endsWith("/package-info.class")
                    || entryName.startsWith("io/p4j/runtime/")) {
                return;
            }
            ClassHollower.HollowResult processed = ClassHollower.processClass(bytes, autoHollowClasses);
            if (seenClasses.add(processed.internalClassName())) {
                classes.add(processed);
            }
        } else {
            resources.add(new P4JXContainerWriter.RawResource(entryName, bytes));
        }
    }

    private static String deriveApplicationPackagePrefix(String mainClassBinaryName) {
        if (mainClassBinaryName == null || mainClassBinaryName.isBlank()) {
            return "";
        }
        String internal = mainClassBinaryName.trim().replace('.', '/');
        int lastSlash = internal.lastIndexOf('/');
        if (lastSlash <= 0) {
            return "";
        }
        String pkg = internal.substring(0, lastSlash);
        String[] parts = pkg.split("/");
        if (parts.length >= 3) {
            return parts[0] + "/" + parts[1] + "/" + parts[2] + "/";
        } else if (parts.length == 2) {
            return parts[0] + "/" + parts[1] + "/";
        }
        return parts[0] + "/";
    }

    private static boolean isIgnoredMetaEntry(String name) {
        String upper = name.toUpperCase(Locale.ROOT);
        if (upper.equals("META-INF/MANIFEST.MF")) {
            return true;
        }
        // Strip JAR signature files so repacked encrypted classes don't trigger signer mismatch
        if (upper.startsWith("META-INF/")
                && (upper.endsWith(".SF") || upper.endsWith(".DSA") || upper.endsWith(".RSA") || upper.endsWith(".EC"))) {
            return true;
        }
        return false;
    }
}
