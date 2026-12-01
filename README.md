# Protector4J Architecture Prototype v2 (Hardened C++17 JVMTI/JNI + Auto-Hollowing + Spring Boot Fat JARs)

Implementación completa inspirada en **Protector4J (VLINX)** con las tres ampliaciones avanzadas integradas:
1. **Vaciado automático de métodos en Metaspace 100 % transparente** (sin tocar ni anotar el código fuente Java).
2. **Soporte nativo para Fat JARs / Spring Boot (`BOOT-INF/classes` + `BOOT-INF/lib/*.jar` + `Start-Class`) y WARs**.
3. **Endurecimiento nativo C++ contra ingeniería inversa** (pinning `SHA-256` de `jvm.dll` previo a `LoadLibraryW`, clave *white-box* dividida e incrustada en binario sin archivos `.p4jk` en disco, y ofuscación `constexpr` de cadenas en PE `.rdata`).

---

## Arquitectura v2

```mermaid
flowchart TD
    subgraph Packer["Empaquetador Automático v2 (P4JPacker - Java 17)"]
        InJar["JAR Estándar / Spring Boot Fat JAR / WAR"] --> Unpack["Extractor BOOT-INF/classes + BOOT-INF/lib/*.jar"]
        Unpack --> AutoHollow["ClassHollower (Inyección automática de Wrappers + StackMapTable)"]
        AutoHollow -->|"Cuerpos Code originales"| MethodVault["Bóveda de Métodos (AES-256-GCM individual)"]
        AutoHollow -->|"Esqueletos con trampa (aconst_null; athrow)"| ClassVault["Bóveda de Clases (AES-256-GCM individual)"]
        JvmBin["runtime/bin/server/jvm.dll"] -->|"Hash SHA-256"| Pinning["Pinning Criptográfico de JVM"]
        MethodVault --> Container["Contenedor Sellado (.p4jx v2)"]
        ClassVault --> Container
        Pinning --> Container
    end

    subgraph Runtime["Runtime Nativo Endurecido (p4j-launcher.exe + p4j_core.dll)"]
        Launcher["p4j-launcher.exe (Cadenas ofuscadas P4J_OBF)"] -->|"1. Verifica SHA-256(jvm.dll) ANTES de LoadLibraryW"| CheckJvm["Anti-Patching de JVM"]
        CheckJvm -->|"2. Purga JAVA_TOOL_OPTIONS, bloquea -javaagent / JDWP"| Firewall["Firewall Pre-JVM + DisableAttachMechanism"]
        Firewall -->|"3. Reconstruye ShareB desde 4 tablas White-Box"| Agent["p4j_core.dll (Windows CNG + VirtualLock)"]
        Container --> Agent
        Agent <-->|"4. enterAuto -> RedefineClasses -> Ejecución -> exitAuto (Re-mask)"| Metaspace["JVM Metaspace"]
    end
```

---

## Capacidades Clave

### 1. Vaciado Transparente en Metaspace sin Modificar Código Java
* [ClassHollower.java](packer/src/io/p4j/packer/ClassHollower.java) analiza cualquier `.class` estándar (sin importar `io.p4j.*`) y divide automáticamente cada método de negocio `M(...)` en:
  * **`M$p4j$<k>(...)` (`private synthetic`)**: En el esqueleto cargado en Metaspace solo contiene 2 bytes (`0x01 aconst_null`, `0xBF athrow`), sin `LineNumberTable`, `LocalVariableTable` ni `StackMapTable`. Su atributo `Code` real queda cifrado con `AES-256-GCM` en la bóveda nativa.
  * **`M(...)` (Wrapper autogenerado)**: Llama a `P4JGuard.enterAuto`, invoca `M$p4j$<k>` dentro de un bloque `try/catch(any)` verificado con un frame `StackMapTable` (`same_locals_1_stack_item_frame_extended`) y garantiza `P4JGuard.exitAuto` tanto en retorno normal como si el método lanza una excepción.
* Sigue soportando también el modo explícito con `@P4JProtected`.

### 2. Soporte para Spring Boot Fat JARs y Múltiples Recursos en Memoria
* [P4JPacker.java](packer/src/io/p4j/packer/P4JPacker.java) detecta automáticamente archivos Fat JAR (`Start-Class` en `MANIFEST.MF`, `BOOT-INF/classes/`, `BOOT-INF/lib/*.jar`) y archivos WAR (`WEB-INF/`):
  * Aplica cifrado + vaciado automático de métodos a las clases propias (`BOOT-INF/classes/`).
  * Extrae y cifra todas las librerías anidadas (`BOOT-INF/lib/*.jar`) eliminando firmas conflictivas (`META-INF/*.SF|*.RSA`) y entradas multi-release incompatibles.
* [P4JClassLoader.java](sdk/src/io/p4j/runtime/P4JClassLoader.java) implementa un `URLStreamHandler` en memoria (`p4j://vault/...`) con soporte completo para `findResources(String)` (`Enumeration<URL>`), permitiendo descubrir múltiples `META-INF/spring.factories`, `AutoConfiguration.imports` y `META-INF/services/*` sin extraer nada a disco.

### 3. Endurecimiento Nativo C++ contra Ingeniería Inversa
* **Pinning `SHA-256` de `jvm.dll` (Doble Verificación)**:
  1. [p4j_launcher.cpp](native/src/p4j_launcher.cpp) calcula el `SHA-256` de `jvm.dll` **antes de invocar `LoadLibraryW`**. Si un atacante parchea 1 solo bit de `jvm.dll` para enganchar `ClassFileParser` o `RedefineClasses`, el proceso aborta con código `93`.
  2. [p4j_agent.cpp](native/src/p4j_agent.cpp) vuelve a verificar en `Agent_OnLoad` el módulo `jvm.dll` cargado en memoria contra el hash autenticado dentro de `.p4jx`.
* **Clave White-Box Dividida en Binario (Cero archivos `.p4jk` en `dist/`)**:
  * [build.ps1](scripts/build.ps1) genera en cada compilación 4 tablas aleatorias de 256 bits (`EMBED_S0..S3`) combinadas mediante rotación no lineal y adición modular (`rotl8(S0 ^ S1, 3) ^ (S2 + S3)`), reconstruidas en páginas bloqueadas (`VirtualLock`) dentro de `p4j_core.dll`.
* **Ofuscación de Cadenas en Tiempo de Compilación (`P4J_OBF`)**:
  * [p4j_obfuscate.h](native/include/p4j_obfuscate.h) cifra en `constexpr` todos los literales sensibles (`-javaagent`, `JAVA_TOOL_OPTIONS`, `-XX:+DisableAttachMechanism`, `P4JX-CLS:`, etc.), dejándolos invisibles ante `strings`, IDA Pro o Ghidra en la sección `.rdata`.

---

## Uso Rápido

### 1. Compilar todo el sistema y el paquete `dist/`
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

### 2. Ejecutar la suite completa de 9 pruebas (funcionales, Fat JAR y adversarias)
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\verify.ps1
```

### 3. Proteger cualquier `.jar` o Spring Boot Fat JAR tuyo en un solo comando
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\protect-jar.ps1 `
  -InputJar "C:\ruta\a\tu-app-spring-boot.jar" `
  -OutputDir "C:\ruta\a\salida-protegida"
```
Esto generará una carpeta autónoma lista para distribuir con `p4j-launcher.exe`, `p4j_core.dll`, `app.p4jx`, `p4j-sdk.jar`, `runtime/` y `run.bat` (sin ningún `.jar` original ni archivo de clave externo).
