package com.acme.bootapp;

import org.example.audit.AuditTrailPlugin;
import org.example.payment.PaymentGatewayPlugin;

import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Properties;

/**
 * Simulated Spring Boot Start-Class packaged inside BOOT-INF/classes/ with nested
 * dependency JARs under BOOT-INF/lib/*.jar and zero references to Protector4J SDK.
 */
public class BootApplication {

    public static void main(String[] args) throws Exception {
        ClassLoader cl = Thread.currentThread().getContextClassLoader();

        // 1. Load BOOT-INF/classes/application.properties from encrypted vault
        Properties props = new Properties();
        try (InputStream is = cl.getResourceAsStream("application.properties")) {
            if (is == null) {
                throw new IllegalStateException("Missing application.properties in Fat JAR!");
            }
            props.load(is);
        }

        // 2. Discover ALL AutoConfiguration.imports across multiple nested BOOT-INF/lib/*.jar!
        Enumeration<URL> urls = cl.getResources(
                "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports");
        List<String> discoveredConfigs = new ArrayList<>();
        while (urls.hasMoreElements()) {
            URL u = urls.nextElement();
            try (InputStream is = u.openStream()) {
                String content = new String(is.readAllBytes(), StandardCharsets.UTF_8).trim();
                if (!content.isEmpty()) {
                    discoveredConfigs.add(content);
                }
            }
        }

        if (discoveredConfigs.size() != 2) {
            throw new AssertionError("Expected 2 AutoConfiguration.imports across nested JARs, got: " + discoveredConfigs);
        }

        // 2b. Verify Spring Boot SimpleMetadataReader / ASM ClassPathResource behavior on .class resources:
        //     both nested BOOT-INF/lib/*.jar classes and hollowed BOOT-INF/classes/* skeletons must resolve.
        URL libClsUrl = cl.getResource("org/example/payment/PaymentGatewayPlugin.class");
        if (libClsUrl == null) {
            throw new AssertionError("Missing .class resource URL for nested BOOT-INF/lib class!");
        }
        try (InputStream libClsIn = libClsUrl.openStream();
             InputStream appSkelIn = cl.getResourceAsStream("com/acme/bootapp/BootApplication.class")) {
            byte[] libBytes = libClsIn.readAllBytes();
            byte[] appBytes = appSkelIn != null ? appSkelIn.readAllBytes() : new byte[0];
            if (libBytes.length < 10 || libBytes[0] != (byte) 0xCA || libBytes[1] != (byte) 0xFE) {
                throw new AssertionError("Invalid .class stream from BOOT-INF/lib!");
            }
            if (appBytes.length < 10 || appBytes[0] != (byte) 0xCA || appBytes[1] != (byte) 0xFE) {
                throw new AssertionError("Invalid hollowed .class skeleton stream from BOOT-INF/classes!");
            }
        }

        // 2c. Verify Spring Boot @ComponentScan / @EnableJpaRepositories package directory scanning:
        //     getResources("com/acme/bootapp") must return a jar: URL whose JarFile lists BootApplication.class
        Enumeration<URL> pkgUrls = cl.getResources("com/acme/bootapp");
        if (!pkgUrls.hasMoreElements()) {
            throw new AssertionError("Package directory URL missing for @ComponentScan!");
        }
        URL pkgUrl = pkgUrls.nextElement();
        if (!"jar".equals(pkgUrl.getProtocol())) {
            throw new AssertionError("Expected jar: protocol for package scan, got: " + pkgUrl);
        }
        // Simulate Spring UrlResource.createRelative() reconstructing URL from String without handler
        URL reconstructedEntryUrl = new URL("jar:file:/p4j-vault/metadata.jar!/com/acme/bootapp/BootApplication.class");
        java.net.URLConnection recCon = reconstructedEntryUrl.openConnection();
        if (recCon.getContentLengthLong() <= 0) {
            throw new AssertionError("Spring AbstractFileResolvingResource.isReadable() requires contentLengthLong > 0!");
        }
        try (InputStream recIn = recCon.getInputStream()) {
            byte[] recBytes = recIn.readAllBytes();
            if (recBytes.length < 10 || recBytes[0] != (byte) 0xCA) {
                throw new AssertionError("Failed reading reconstructed virtual JAR URL!");
            }
        }
        java.net.JarURLConnection jarCon = (java.net.JarURLConnection) pkgUrl.openConnection();
        java.util.jar.JarFile vJar = jarCon.getJarFile();
        boolean foundBootAppInScan = false;
        Enumeration<java.util.jar.JarEntry> jarEntries = vJar.entries();
        while (jarEntries.hasMoreElements()) {
            String eName = jarEntries.nextElement().getName();
            if ("com/acme/bootapp/BootApplication.class".equals(eName)) {
                foundBootAppInScan = true;
                try (InputStream is = vJar.getInputStream(vJar.getJarEntry(eName))) {
                    byte[] scannedBytes = is.readAllBytes();
                    if (scannedBytes.length < 10 || scannedBytes[0] != (byte) 0xCA) {
                        throw new AssertionError("Invalid scanned class skeleton!");
                    }
                }
            }
        }
        if (!foundBootAppInScan) {
            throw new AssertionError("BootApplication.class not discovered during package scan!");
        }

        // 3. Instantiate classes from nested BOOT-INF/lib/*.jar + execute auto-hollowed business service
        PaymentGatewayPlugin payment = (PaymentGatewayPlugin)
                cl.loadClass("org.example.payment.PaymentGatewayPlugin").getDeclaredConstructor().newInstance();
        AuditTrailPlugin audit = (AuditTrailPlugin)
                cl.loadClass("org.example.audit.AuditTrailPlugin").getDeclaredConstructor().newInstance();

        String appName = props.getProperty("spring.application.name");
        if (!"acme-enterprise-boot".equals(appName)) {
            throw new AssertionError("Expected spring.application.name=acme-enterprise-boot, got: " + appName);
        }
        String result = executeBootWorkflow(appName, payment, audit);
        System.out.println("[FAT-JAR-OK] " + result + " | AutoConfigs=" + discoveredConfigs.size());
    }

    private static String executeBootWorkflow(
            String appName,
            PaymentGatewayPlugin payment,
            AuditTrailPlugin audit
    ) {
        String settlement = payment.processSettlement("TX-7788", 49900L);
        String log = audit.recordEvent(appName, settlement);
        return appName + " => " + log;
    }
}
