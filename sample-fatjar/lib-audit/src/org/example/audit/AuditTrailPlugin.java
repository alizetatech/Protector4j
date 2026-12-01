package org.example.audit;

public class AuditTrailPlugin {
    public String recordEvent(String actor, String action) {
        return "AUDIT[" + actor + "->" + action + "]";
    }
}
