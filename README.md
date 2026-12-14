# Protector4J Native Runtime

> **Protector multiplataforma (Windows x64 y Linux x86_64) para aplicaciones Java, Swing y Spring Boot 3.x.**  
> Cifrado autenticado `AES-256-GCM`, carga nativa en C++17 (`JNI` / `JVMTI`), vaciado dinámico de métodos en **Metaspace**, pinning criptográfico `SHA-256` de la JVM y defensas anti-debug / anti-volcado.

---

## Arquitectura General

```mermaid
flowchart TD
    subgraph Packer["Empaquetador (.p4jx v2 - Java 17)"]
        JAR["JAR Estándar / Uber-JAR / Spring Boot Fat JAR"] --> Parser["ClassHollower + Indexador"]
        Parser -->|"Extrae Code de métodos propios"| Vault["Bóveda de Métodos (AES-256-GCM)"]
        Parser -->|"Deja trampa 2B (aconst_null; athrow)"| Skel["Esqueletos de Clase (AES-256-GCM)"]
        Parser -->|"Sintetiza si aplica"| SpringIdx["META-INF/spring.components"]
        JVM["jvm.dll / libjvm.so"] -->|"Hash SHA-256"| Pin["Pinning Criptográfico"]
        Vault & Skel & SpringIdx & Pin --> P4JX["Contenedor Sellado app.p4jx"]
    end

    subgraph Runtime["Runtime Nativo C++17 (Windows & Linux)"]
        Launcher["p4j-launcher (.exe / ELF)"] -->|"1. Verifica SHA-256 de la JVM antes de cargar"| Anti["Anti-Debug + Firewall Pre-JVM"]
        Anti -->|"2. Carga jlink runtime sin jmap/jcmd/jdwp"| Agent["p4j_core (.dll / .so) + CNG/OpenSSL"]
        P4JX --> Agent
        Agent <-->|"3. Token efímero P4JT -> ClassFileLoadHook"| Metaspace["JVM Metaspace"]
        Metaspace <-->|"4. Descifrado bajo demanda -> RedefineClasses -> Re-mask (60 ms)"| Agent
    end
```

---

## Características Principales

| Capacidad | Implementación |
| :--- | :--- |
| **Contenedor cifrado `.p4jx` v2** | Cifrado AEAD **`AES-256-GCM`** por clase, por método y por recurso (IV CSPRNG de 96 bits + Tag de 128 bits + AAD vinculado), con índice de directorio también cifrado y empaquetado en *streaming* para JARs grandes (>250 MB). |
| **Vaciado en Metaspace transparente** | [ClassHollower.java](packer/src/io/p4j/packer/ClassHollower.java) extrae el atributo `Code` de tus métodos propios hacia la bóveda cifrada, deja un *stub* trampa (`aconst_null; athrow`) en el Metaspace y genera un *wrapper* con `try/catch` + `StackMapTable`. También soporta anotación explícita `@P4JProtected`. |
| **Soporte Spring Boot 3.x & Fat JARs** | Desempaquetado en memoria de `BOOT-INF/classes` y `BOOT-INF/lib/*.jar`, `URLStreamHandlerFactory` global con `JarURLConnection` virtual en memoria (sirviendo únicamente esqueletos vaciados), desactivación automática de `TomcatURLStreamHandlerFactory` y síntesis automática de `META-INF/spring.components` para `@ComponentScan`, `@EnableJpaRepositories` y `@Entity`. |
| **Endurecimiento Nativo C++17** | Clave *white-box* dividida (`ShareA ^ ShareB` $\rightarrow$ `PBKDF2-HMAC-SHA256` 210.000 iter.) alojada en páginas bloqueadas (`VirtualLock` / `mlock`), ofuscación `constexpr` de cadenas (`P4J_OBF`) y verificación `SHA-256` de `jvm.dll` / `libjvm.so` previa a `LoadLibraryW` / `dlopen`. |
| **Anti-Debug y Anti-Volcado** | `-XX:+DisableAttachMechanism`, bloqueo de `-javaagent`, `jdwp`, `JAVA_TOOL_OPTIONS` / `_JAVA_OPTIONS`, `PEB->BeingDebugged` / `IsDebuggerPresent` (Windows), `prctl(PR_SET_DUMPABLE, 0)` + `TracerPid` (Linux) e imagen `jlink` sin `jmap`, `jcmd` ni `jdb`. |

---

## Estructura del Repositorio

* `sdk/` — `P4JClassLoader`, `P4JGuard` y `@P4JProtected`.
* `packer/` — `P4JPacker`, `ClassHollower` y `P4JXContainerWriter`.
* `native/` — Motor C++17 multiplataforma (`p4j_agent.cpp`, `p4j_launcher.cpp`, `p4j_crypto.cpp`, `p4j_antidebug.cpp`).
* `sample-app/` — Aplicación Java de ejemplo (auto-hollowing sin anotaciones + `@P4JProtected`).
* `sample-fatjar/` — Fixture estilo Spring Boot Fat JAR con librerías anidadas y escaneo de paquetes.
* `scripts/` — Scripts de compilación, empaquetado y verificación para Windows (`.ps1`) y Linux (`.sh`).

---

## Inicio Rápido

### Windows (JDK 17+ y Visual Studio C++ Build Tools)
```powershell
# 1. Compilar SDK, Packer, motor nativo y ejecutar la suite de 9 pruebas
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\verify.ps1

# 2. Proteger cualquier .jar o Fat JAR en una carpeta autónoma
powershell -ExecutionPolicy Bypass -File .\scripts\protect-jar.ps1 `
  -InputJar "C:\ruta\a\tu-app.jar" `
  -OutputDir ".\salida-protegida"

# 3. Ejecutar
.\salida-protegida\run.bat
```

### Linux (Debian / Ubuntu / Kali — `default-jdk`, `g++`, `libssl-dev`, `python3`)
```bash
# 1. Compilar runtime nativo Linux (dist-linux/)
bash ./scripts/build-linux.sh

# 2. Proteger cualquier .jar o Spring Boot Fat JAR para Linux
bash ./scripts/protect-jar-linux.sh /ruta/a/tu-app.jar ./salida-linux

# 3. Ejecutar en cualquier servidor Linux x86_64 (sin necesidad de JDK instalado)
./salida-linux/run.sh
```

---

## Licencia

Distribuido bajo la licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más detalles.
