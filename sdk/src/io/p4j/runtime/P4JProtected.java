package io.p4j.runtime;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a sensitive method for Method-Level Metaspace Hollowing.
 *
 * When packed into a .p4jx container:
 * 1. The method's real JVM bytecode (Code attribute, StackMapTable, LineNumberTable,
 *    LocalVariableTable, exception handlers) is stripped from the class skeleton and
 *    encrypted separately in the .p4jx Method Vault using AES-256-GCM.
 * 2. In JVM Metaspace, the method initially contains only a 2-byte trap stub (aconst_null; athrow).
 * 3. Only while inside a P4JGuard.unlock(...) native scope is the bytecode decrypted in C++,
 *    injected via JVMTI RedefineClasses, and immediately re-masked upon scope exit.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.METHOD)
public @interface P4JProtected {
}
