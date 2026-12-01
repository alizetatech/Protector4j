package io.p4j.runtime;

import java.util.Objects;

/**
 * Native bridge to the Protector4J C++ JVMTI Runtime (p4j_core.dll).
 *
 * Supports both:
 *  1. Zero-allocation automatic bytecode wrapper hooks (enterAuto / exitAuto) injected
 *     transparently by P4JPacker into unmodified .jar / Spring Boot applications.
 *  2. Explicit RAII scope (unlock) for manual @P4JProtected methods.
 */
public final class P4JGuard {

    private P4JGuard() {
    }

    /**
     * Invoked automatically by P4JPacker-generated method wrappers right before
     * calling the hollowed synthetic implementation method.
     */
    public static void enterAuto(Class<?> owner, String methodName, String descriptor) {
        if (!isNativeAgentActive()) {
            return;
        }
        String internalClassName = owner.getName().replace('.', '/');
        nativeAcquireMethod(owner, internalClassName, methodName, descriptor);
    }

    /**
     * Invoked automatically by P4JPacker-generated method wrappers on both normal return
     * and any Throwable unwind to immediately re-mask the method in JVM Metaspace.
     */
    public static void exitAuto(Class<?> owner, String methodName, String descriptor) {
        if (!isNativeAgentActive()) {
            return;
        }
        String internalClassName = owner.getName().replace('.', '/');
        nativeReleaseMethod(owner, internalClassName, methodName, descriptor);
    }

    /**
     * Explicit RAII scope for methods manually annotated with @P4JProtected.
     */
    public static Scope unlock(Class<?> owner, String methodName, String descriptor) {
        Objects.requireNonNull(owner, "owner");
        Objects.requireNonNull(methodName, "methodName");
        Objects.requireNonNull(descriptor, "descriptor");

        if (!isNativeAgentActive()) {
            return Scope.NOOP;
        }

        String internalClassName = owner.getName().replace('.', '/');
        nativeAcquireMethod(owner, internalClassName, methodName, descriptor);
        return new Scope(owner, internalClassName, methodName, descriptor, true);
    }

    public static boolean isProtectedRuntime() {
        try {
            return isNativeAgentActive();
        } catch (UnsatisfiedLinkError e) {
            return false;
        }
    }

    public static long getRemaskCount() {
        if (!isProtectedRuntime()) {
            return 0L;
        }
        return nativeGetRemaskCount();
    }

    private static native boolean isNativeAgentActive();

    private static native void nativeAcquireMethod(
            Class<?> targetClass,
            String internalClassName,
            String methodName,
            String descriptor
    );

    private static native void nativeReleaseMethod(
            Class<?> targetClass,
            String internalClassName,
            String methodName,
            String descriptor
    );

    private static native long nativeGetRemaskCount();

    public static final class Scope implements AutoCloseable {
        static final Scope NOOP = new Scope(null, null, null, null, false);

        private final Class<?> targetClass;
        private final String internalClassName;
        private final String methodName;
        private final String descriptor;
        private boolean active;

        private Scope(Class<?> targetClass, String internalClassName, String methodName, String descriptor, boolean active) {
            this.targetClass = targetClass;
            this.internalClassName = internalClassName;
            this.methodName = methodName;
            this.descriptor = descriptor;
            this.active = active;
        }

        @Override
        public void close() {
            if (active) {
                active = false;
                nativeReleaseMethod(targetClass, internalClassName, methodName, descriptor);
            }
        }
    }
}
