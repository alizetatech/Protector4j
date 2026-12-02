package io.p4j.packer;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/**
 * Seals hollowed class skeletons, per-method Code attributes, resources, and optional
 * pinned jvm.dll SHA-256 hash into the authenticated .p4jx container format (Version 2).
 */
public final class P4JXContainerWriter {

    public static final byte[] MAGIC = new byte[]{'P', '4', 'J', 'X'};
    public static final int VERSION = 2;
    public static final int FLAG_ANTIDEBUG = 0x0001;
    public static final int FLAG_METHOD_HOLLOWING = 0x0002;
    public static final int FLAG_PINNED_JVM = 0x0004;
    public static final int FLAG_EMBEDDED_KEY = 0x0008;
    public static final int KDF_ITERATIONS = 210_000;
    private static final int GCM_IV_LEN = 12;
    private static final int GCM_TAG_LEN = 16;

    private final SecureRandom rng = new SecureRandom();

    public record RawResource(String path, byte[] data) {
    }

    public record PackSummary(
            int totalClasses,
            int hollowedMethods,
            int autoWrappedMethods,
            int totalResources,
            long outputBytes,
            String jvmSha256Hex
    ) {
    }

    private record EncryptedSlice(byte[] iv, byte[] tag, long offset, int length) {
    }

    public PackSummary writeContainer(
            String mainClass,
            List<ClassHollower.HollowResult> classes,
            List<RawResource> resources,
            boolean enableAntiDebug,
            byte[] embeddedShareB,
            Path pinnedJvmDllPath,
            Path outputP4jx,
            Path optionalOutputKeyFile
    ) throws IOException, GeneralSecurityException {

        byte[] salt = new byte[16];
        byte[] shareA = new byte[32];
        byte[] shareB = new byte[32];
        rng.nextBytes(salt);
        rng.nextBytes(shareA);

        boolean useEmbeddedKey = (embeddedShareB != null && embeddedShareB.length == 32);
        if (useEmbeddedKey) {
            System.arraycopy(embeddedShareB, 0, shareB, 0, 32);
        } else {
            rng.nextBytes(shareB);
        }

        byte[] pinnedJvmHash = null;
        String jvmHashHex = "NONE";
        if (pinnedJvmDllPath != null) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            pinnedJvmHash = md.digest(Files.readAllBytes(pinnedJvmDllPath));
            jvmHashHex = HexFormat.of().formatHex(pinnedJvmHash);
        }

        byte[] combinedSecret = new byte[32];
        for (int i = 0; i < 32; i++) {
            combinedSecret[i] = (byte) (shareA[i] ^ shareB[i]);
        }
        String combinedHex = HexFormat.of().formatHex(combinedSecret);
        Arrays.fill(combinedSecret, (byte) 0);

        SecretKey masterKey = deriveAesKey(combinedHex.toCharArray(), salt, KDF_ITERATIONS);

        int flags = FLAG_METHOD_HOLLOWING
                | (enableAntiDebug ? FLAG_ANTIDEBUG : 0)
                | (pinnedJvmHash != null ? FLAG_PINNED_JVM : 0)
                | (useEmbeddedKey ? FLAG_EMBEDDED_KEY : 0);

        // 1. Build 60-byte Outer Header (authenticated via GCM AAD)
        ByteArrayOutputStream outerHeaderOut = new ByteArrayOutputStream(60);
        DataOutputStream outerDos = new DataOutputStream(outerHeaderOut);
        outerDos.write(MAGIC);
        outerDos.writeShort(VERSION);
        outerDos.writeShort(flags);
        outerDos.write(salt);
        outerDos.writeInt(KDF_ITERATIONS);
        outerDos.write(shareA);
        outerDos.flush();
        byte[] outerHeaderBytes = outerHeaderOut.toByteArray();

        // 2. Stream-encrypt Blob Arena to a temp file to avoid multi-hundred-MB ByteArrayOutputStream heap spikes
        Path tempArenaFile = Files.createTempFile("p4j_arena_", ".tmp");
        long arenaBytesWritten = 0;
        try {
            record ClassEntry(String internalName, EncryptedSlice slice) {}
            record MethodEntry(ClassHollower.ExtractedMethod meta, EncryptedSlice slice) {}
            record ResourceEntry(String path, EncryptedSlice slice) {}

            List<ClassEntry> classEntries = new ArrayList<>(classes.size());
            List<MethodEntry> methodEntries = new ArrayList<>();
            List<ResourceEntry> resourceEntries = new ArrayList<>(resources.size());
            int totalAutoWrapped = 0;

            try (OutputStream arenaOut = new java.io.BufferedOutputStream(Files.newOutputStream(tempArenaFile), 1024 * 1024)) {
                for (int i = 0; i < classes.size(); i++) {
                    ClassHollower.HollowResult cls = classes.get(i);
                    totalAutoWrapped += cls.autoWrappedCount();
                    byte[] aad = ("P4JX-CLS:" + cls.internalClassName()).getBytes(StandardCharsets.UTF_8);
                    EncryptedSlice slice = appendEncryptedBlob(masterKey, cls.hollowClassBytes(), aad, arenaOut, arenaBytesWritten);
                    arenaBytesWritten += slice.length();
                    classEntries.add(new ClassEntry(cls.internalClassName(), slice));

                    for (ClassHollower.ExtractedMethod m : cls.extractedMethods()) {
                        String mAadStr = "P4JX-MTD:" + m.ownerInternalName() + "#" + m.methodName() + m.methodDesc();
                        byte[] mAad = mAadStr.getBytes(StandardCharsets.UTF_8);
                        EncryptedSlice mSlice = appendEncryptedBlob(masterKey, m.originalCodeAttributeBody(), mAad, arenaOut, arenaBytesWritten);
                        arenaBytesWritten += mSlice.length();
                        methodEntries.add(new MethodEntry(m, mSlice));
                    }
                    classes.set(i, null); // Release plaintext class bytes for GC immediately
                }

                for (int i = 0; i < resources.size(); i++) {
                    RawResource res = resources.get(i);
                    byte[] aad = ("P4JX-RES:" + res.path()).getBytes(StandardCharsets.UTF_8);
                    EncryptedSlice slice = appendEncryptedBlob(masterKey, res.data(), aad, arenaOut, arenaBytesWritten);
                    arenaBytesWritten += slice.length();
                    resourceEntries.add(new ResourceEntry(res.path(), slice));
                    resources.set(i, null); // Release plaintext resource bytes for GC immediately
                }
            }

            // 3. Serialize & Encrypt Directory Index (including optional pinned jvm.dll SHA-256)
            ByteArrayOutputStream indexPlainOut = new ByteArrayOutputStream(32 * 1024);
            DataOutputStream idxDos = new DataOutputStream(indexPlainOut);

            writeUtf8(idxDos, mainClass);

            if (pinnedJvmHash != null) {
                idxDos.writeByte(1);
                idxDos.write(pinnedJvmHash);
            } else {
                idxDos.writeByte(0);
            }

            idxDos.writeInt(classEntries.size());
            for (ClassEntry ce : classEntries) {
                writeUtf8(idxDos, ce.internalName());
                idxDos.write(ce.slice().iv());
                idxDos.write(ce.slice().tag());
                idxDos.writeLong(ce.slice().offset());
                idxDos.writeInt(ce.slice().length());
            }

            idxDos.writeInt(methodEntries.size());
            for (MethodEntry me : methodEntries) {
                writeUtf8(idxDos, me.meta().ownerInternalName());
                writeUtf8(idxDos, me.meta().methodName());
                writeUtf8(idxDos, me.meta().methodDesc());
                idxDos.writeInt(me.meta().hollowAttrLenOffset());
                idxDos.write(me.slice().iv());
                idxDos.write(me.slice().tag());
                idxDos.writeLong(me.slice().offset());
                idxDos.writeInt(me.slice().length());
            }

            idxDos.writeInt(resourceEntries.size());
            for (ResourceEntry re : resourceEntries) {
                writeUtf8(idxDos, re.path());
                idxDos.write(re.slice().iv());
                idxDos.write(re.slice().tag());
                idxDos.writeLong(re.slice().offset());
                idxDos.writeInt(re.slice().length());
            }
            idxDos.flush();

            byte[] indexPlainBytes = indexPlainOut.toByteArray();
            byte[] indexIv = new byte[GCM_IV_LEN];
            rng.nextBytes(indexIv);
            Cipher indexCipher = Cipher.getInstance("AES/GCM/NoPadding");
            indexCipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(128, indexIv));
            indexCipher.updateAAD(outerHeaderBytes);
            byte[] indexEncryptedWithTag = indexCipher.doFinal(indexPlainBytes);

            int indexCipherLen = indexPlainBytes.length;
            byte[] indexCiphertext = Arrays.copyOfRange(indexEncryptedWithTag, 0, indexCipherLen);
            byte[] indexTag = Arrays.copyOfRange(indexEncryptedWithTag, indexCipherLen, indexCipherLen + GCM_TAG_LEN);

            // 4. Write sealed .p4jx
            if (outputP4jx.getParent() != null) {
                Files.createDirectories(outputP4jx.getParent());
            }
            try (OutputStream fileOut = new java.io.BufferedOutputStream(Files.newOutputStream(outputP4jx), 1024 * 1024);
                 DataOutputStream fileDos = new DataOutputStream(fileOut)) {
                fileDos.write(outerHeaderBytes);
                fileDos.write(indexIv);
                fileDos.write(indexTag);
                fileDos.writeInt(indexCipherLen);
                fileDos.write(indexCiphertext);
                fileDos.flush();
                Files.copy(tempArenaFile, fileOut);
                fileOut.flush();
            }

            // 5. Optionally write external .p4jk if not using embedded native white-box key
            if (optionalOutputKeyFile != null) {
                if (optionalOutputKeyFile.getParent() != null) {
                    Files.createDirectories(optionalOutputKeyFile.getParent());
                }
                try (OutputStream keyOut = Files.newOutputStream(optionalOutputKeyFile)) {
                    keyOut.write(new byte[]{'P', '4', 'J', 'K'});
                    keyOut.write(shareB);
                }
            }
            Arrays.fill(shareB, (byte) 0);

            return new PackSummary(
                    classEntries.size(),
                    methodEntries.size(),
                    totalAutoWrapped,
                    resourceEntries.size(),
                    Files.size(outputP4jx),
                    jvmHashHex
            );
        } finally {
            Files.deleteIfExists(tempArenaFile);
        }
    }

    private EncryptedSlice appendEncryptedBlob(
            SecretKey key,
            byte[] plaintext,
            byte[] aad,
            OutputStream arenaOut,
            long currentOffset
    ) throws GeneralSecurityException, IOException {
        byte[] iv = new byte[GCM_IV_LEN];
        rng.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        cipher.updateAAD(aad);
        byte[] out = cipher.doFinal(plaintext);

        int cipherLen = plaintext.length;
        arenaOut.write(out, 0, cipherLen);
        byte[] tag = Arrays.copyOfRange(out, cipherLen, cipherLen + GCM_TAG_LEN);

        return new EncryptedSlice(iv, tag, currentOffset, cipherLen);
    }

    private static SecretKey deriveAesKey(char[] hexPassword, byte[] salt, int iterations)
            throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(hexPassword, salt, iterations, 256);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = skf.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    private static void writeUtf8(DataOutputStream dos, String s) throws IOException {
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > 65535) {
            throw new IOException("UTF-8 string exceeds 65535 bytes: " + s);
        }
        dos.writeShort(bytes.length);
        dos.write(bytes);
    }
}
