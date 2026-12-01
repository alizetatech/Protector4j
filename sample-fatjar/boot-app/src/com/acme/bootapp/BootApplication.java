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
