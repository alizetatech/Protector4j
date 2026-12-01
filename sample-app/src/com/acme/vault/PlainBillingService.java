package com.acme.vault;

/**
 * 100% Plain Standard Java Class (ZERO imports or annotations from io.p4j.*).
 *
 * P4JPacker automatically rewrites every business method in this class at pack-time:
 *  - Extracts the real Code attribute into the AES-256-GCM Method Vault
 *  - Replaces it in Metaspace with a 2-byte trap (aconst_null; athrow)
 *  - Injects a StackMapTable-verified try/finally bytecode wrapper automatically.
 */
public class PlainBillingService {

    private final String merchantCode;

    public PlainBillingService(String merchantCode) {
        this.merchantCode = merchantCode;
    }

    public double calculateInvoiceTotal(long unitCents, int quantity, double taxRate, String tier) {
        if (quantity <= 0) {
            throw new IllegalArgumentException("Quantity must be positive: " + quantity);
        }
        double subtotal = (unitCents / 100.0) * quantity;
        if ("VIP".equalsIgnoreCase(tier)) {
            subtotal *= 0.90; // 10% VIP discount
        }
        double total = subtotal * (1.0 + taxRate);
        return Math.round(total * 100.0) / 100.0;
    }

    public String formatAuditReceipt(String orderId, double amount) {
        long checksum = 0xCAFEBABEL;
        for (int i = 0; i < orderId.length(); i++) {
            checksum = (checksum * 31) ^ orderId.charAt(i);
        }
        return merchantCode + "::" + orderId + "::EUR=" + amount + "::CHK=" + Long.toHexString(checksum & 0xFFFFL);
    }
}
