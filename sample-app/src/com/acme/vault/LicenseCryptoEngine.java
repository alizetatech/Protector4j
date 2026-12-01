package com.acme.vault;

import io.p4j.runtime.P4JGuard;
import io.p4j.runtime.P4JProtected;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

/**
 * Sample high-value intellectual property module whose sensitive methods are
 * protected with @P4JProtected (Method-Level Metaspace Hollowing).
 */
public final class LicenseCryptoEngine {

    private LicenseCryptoEngine() {
    }

    /**
     * Public safe wrapper that acquires the native P4JGuard scope, executes the
     * hollowed @P4JProtected method on demand, and guarantees immediate Metaspace
     * re-masking via try-with-resources.
     */
    public static String issueSignedLicense(String customerId, long expirationEpochDay) {
        try (var ignored = P4JGuard.unlock(
                LicenseCryptoEngine.class,
                "computeLicenseSignatureRaw",
                "(Ljava/lang/String;J)Ljava/lang/String;")) {
            return computeLicenseSignatureRaw(customerId, expirationEpochDay);
        }
    }

    /**
     * Sensitive proprietary algorithm.
     * In .p4jx and in idle JVM Metaspace, this method's entire Code attribute
     * (including branches, StackMapTable, exception handlers, and local vars) is
     * replaced by a 2-byte trap stub (aconst_null; athrow).
     */
    @P4JProtected
    public static String computeLicenseSignatureRaw(String customerId, long expirationEpochDay) {
        if (customerId == null || customerId.isBlank()) {
            throw new IllegalArgumentException("customerId cannot be blank");
        }

        // Multi-branch logic & loop to exercise StackMapTable and exception table restoration
        long rollingFactor = 0x5F3759DF0042L ^ expirationEpochDay;
        for (int round = 0; round < 16; round++) {
            int ch = customerId.charAt(round % customerId.length());
            if ((round & 1) == 0) {
                rollingFactor = Long.rotateLeft(rollingFactor ^ (ch * 0x9E3779B97F4A7C15L), 7);
            } else {
                rollingFactor = Long.rotateRight(rollingFactor + ch + round, 3);
            }
        }

        try {
            String payload = "ENT-V4|" + customerId.trim().toUpperCase() + "|" + expirationEpochDay + "|" + Long.toHexString(rollingFactor);
            byte[] domainKey = ("P4J-PROPRIETARY-DOMAIN-" + (rollingFactor & 0xFFFFL)).getBytes(StandardCharsets.UTF_8);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(domainKey, "HmacSHA256"));
            byte[] tag = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            return "LIC-" + HexFormat.of().withUpperCase().formatHex(tag, 0, 12);
        } catch (Exception e) {
            throw new IllegalStateException("Proprietary license derivation error", e);
        }
    }

    /**
     * Second @P4JProtected method on the same class to verify independent per-method
     * splicing and re-masking in Metaspace.
     */
    @P4JProtected
    public static int evaluateRiskScoreRaw(int transactionsPerMinute, boolean crossBorder) {
        int score = transactionsPerMinute * 3;
        if (crossBorder) {
            score += 45;
        }
        if (score > 100) {
            return 100;
        }
        return Math.max(score, 5);
    }

    public static int evaluateRiskScore(int transactionsPerMinute, boolean crossBorder) {
        try (var ignored = P4JGuard.unlock(
                LicenseCryptoEngine.class,
                "evaluateRiskScoreRaw",
                "(IZ)I")) {
            return evaluateRiskScoreRaw(transactionsPerMinute, crossBorder);
        }
    }
}
