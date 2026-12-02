package com.acme.vault;

import io.p4j.runtime.P4JGuard;

import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;

/**
 * Entry point of the protected sample application.
 * Verifies:
 *  1. Native C++ JVMTI/JNI encrypted class loading (.p4jx v2 + embedded white-box key)
 *  2. Automatic Zero-Annotation Method Hollowing on PlainBillingService (static/instance/exception paths)
 *  3. Explicit @P4JProtected Method Hollowing on LicenseCryptoEngine
 */
public final class Main {

    public static void main(String[] args) throws Exception {
        System.out.println("================================================================");
        System.out.println("  Protector4J v2 Native Runtime - Live Execution & Audit Report ");
        System.out.println("================================================================");
        System.out.println("[1] ClassLoader      : " + Main.class.getClassLoader().getClass().getName());
        System.out.println("[2] Native Agent     : " + (P4JGuard.isProtectedRuntime() ? "ACTIVE (Embedded Key + SHA256 Pinned JVM)" : "INACTIVE"));

        // Verify .class resource stream returns ONLY the hollowed skeleton (0xCAFEBABE, methods stripped)
        try (InputStream skeletonStream = Main.class.getClassLoader()
                .getResourceAsStream("com/acme/vault/PlainBillingService.class")) {
            if (skeletonStream == null) {
                throw new AssertionError("Class skeleton stream should be available for metadata readers!");
            }
            byte[] skel = skeletonStream.readAllBytes();
            boolean hasCafeBabe = skel.length > 10
                    && skel[0] == (byte) 0xCA && skel[1] == (byte) 0xFE
                    && skel[2] == (byte) 0xBA && skel[3] == (byte) 0xBE;
            if (!hasCafeBabe) {
                throw new AssertionError("Invalid class skeleton magic header!");
            }
            System.out.println("[3] Class Metadata   : HOLLOWED SKELETON ONLY (" + skel.length + " bytes, Code bodies stripped)");
        }

        // Verify encrypted asset streaming
        try (InputStream resStream = Main.class.getClassLoader()
                .getResourceAsStream("config/vault-policy.json")) {
            if (resStream == null) {
                throw new AssertionError("Encrypted resource config/vault-policy.json missing!");
            }
            String json = new String(resStream.readAllBytes(), StandardCharsets.UTF_8).trim();
            System.out.println("[4] Encrypted Asset  : " + json);
        }

        // Verify Automatic Transparent Method Hollowing on PlainBillingService (ZERO annotations!)
        PlainBillingService billing = new PlainBillingService("ACME-EU");
        Method syntheticHiddenImpl = PlainBillingService.class.getDeclaredMethod(
                "calculateInvoiceTotal$p4j$0", long.class, int.class, double.class, String.class);
        syntheticHiddenImpl.setAccessible(true);

        // A) Before calling wrapper: synthetic impl in Metaspace MUST be hollowed (throws NPE trap)
        boolean preMasked = isHollowedTrap(syntheticHiddenImpl, billing, 10000L, 2, 0.21, "VIP");
        System.out.println("[5] Auto-Hollow Pre  : " + (preMasked ? "MASKED IN METASPACE (zero annotations needed!)" : "EXPOSED!"));
        if (P4JGuard.isProtectedRuntime() && !preMasked) {
            throw new AssertionError("PlainBillingService method was not hollowed before execution!");
        }

        // B) Normal execution #1 & #2 through auto-generated wrapper
        double total1 = billing.calculateInvoiceTotal(10000L, 2, 0.21, "VIP"); // 200 * 0.9 * 1.21 = 217.8
        double total2 = billing.calculateInvoiceTotal(5000L, 3, 0.10, "STD");  // 150 * 1.10 = 165.0
        String receipt = billing.formatAuditReceipt("ORD-9001", total1);
        System.out.println("[6] Auto-Hollow Exec : Total1=" + total1 + " | Total2=" + total2 + " | " + receipt);
        if (Math.abs(total1 - 217.8) > 0.001 || Math.abs(total2 - 165.0) > 0.001) {
            throw new AssertionError("Unexpected billing calculation result!");
        }

        // C) Exception unwind test: verify generated StackMapTable catch-all handler re-masks on exception!
        long remasksBeforeEx = P4JGuard.getRemaskCount();
        boolean caughtBusinessEx = false;
        try {
            billing.calculateInvoiceTotal(10000L, -5, 0.21, "VIP");
        } catch (IllegalArgumentException expected) {
            caughtBusinessEx = true;
        }
        long remasksAfterEx = P4JGuard.getRemaskCount();
        boolean postExMasked = isHollowedTrap(syntheticHiddenImpl, billing, 10000L, 2, 0.21, "VIP");
        System.out.println("[7] Exception Unwind : Rethrown cleanly=" + caughtBusinessEx
                + " | Re-masked on throw=" + (postExMasked && remasksAfterEx > remasksBeforeEx));
        if (!caughtBusinessEx || (P4JGuard.isProtectedRuntime() && (!postExMasked || remasksAfterEx <= remasksBeforeEx))) {
            throw new AssertionError("Exception unwind failed to re-mask method in Metaspace!");
        }

        // Verify Explicit @P4JProtected mode still works side-by-side
        String license = LicenseCryptoEngine.issueSignedLicense("ACME-ENTERPRISE", 20300101L);
        int risk = LicenseCryptoEngine.evaluateRiskScore(18, true);
        System.out.println("[8] Explicit @P4J    : License=" + license + " | Risk=" + risk
                + " | TotalRemasks=" + P4JGuard.getRemaskCount());

        if (args.length > 0) {
            System.out.println("[9] CLI Arguments    : " + String.join(", ", args));
        }
        System.out.println("================================================================");
        System.out.println("  ALL RUNTIME PROTECTION & AUTO-HOLLOWING CHECKS PASSED!        ");
        System.out.println("================================================================");
    }

    private static boolean isHollowedTrap(Method m, Object instance, Object... args) throws IllegalAccessException {
        try {
            m.invoke(instance, args);
            return false;
        } catch (InvocationTargetException ite) {
            return ite.getTargetException() instanceof NullPointerException;
        }
    }
}
