package org.example.payment;

public class PaymentGatewayPlugin {
    public String processSettlement(String txId, long cents) {
        return "SETTLED[" + txId + ":" + cents + "]";
    }
}
