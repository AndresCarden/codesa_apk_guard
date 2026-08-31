# CODESA APK Guard

`codesa_apk_guard` es un plugin de seguridad para aplicaciones Flutter en Android.

Proporciona una API Flutter respaldada por controles de seguridad implementados de forma nativa en Kotlin, orientados a detectar indicadores relacionados con manipulación de la aplicación, reempaquetado, depuración, root, hooking, emuladores, depuración USB, clonación, herramientas de modificación y alteraciones del entorno de ejecución.

> Actualmente el plugin soporta únicamente Android.

## Objetivo

CODESA APK Guard permite incorporar controles defensivos de seguridad dentro de aplicaciones Flutter sin trasladar la lógica principal de detección a Dart.

La arquitectura general es:

```text
Aplicación Flutter
        |
        v
CodesaApkGuard
        |
        v
MethodChannel
        |
        v
Plugin Android
        |
        v
Detectores nativos Kotlin
        |
        v
GuardReport
```

La aplicación consumidora puede utilizar los resultados para tomar sus propias decisiones de riesgo o utilizar el modo de bloqueo proporcionado por el plugin.

## Controles disponibles

| # | Control | Descripción |
|---|---|---|
| 1 | Code Hooking | Detecta indicadores asociados con frameworks o mecanismos de hooking e instrumentación. |
| 2 | Security Config Manipulation | Revisa configuraciones Android potencialmente inseguras o manipuladas. |
| 3 | Source Code Modification | Valida los archivos DEX instalados mediante hashes SHA-256 confiables. |
| 4 | Application Repackaging | Valida indicadores relacionados con firma e instalador de la aplicación. |
| 5 | Application Debugging | Detecta aplicaciones `debuggable`, debugger conectado o espera de debugger. |
| 6 | Rooted Device | Detecta indicadores comunes de root y ambientes con riesgo de root. |
| 7 | App Cloning Environment | Detecta indicadores relacionados con clonación o virtualización de aplicaciones. |
| 8 | Malware & Cheat Tool | Busca paquetes conocidos asociados con herramientas de modificación o cheat. |
| 9 | Emulator | Evalúa diferentes indicadores de ejecución dentro de un emulador Android. |
| 10 | USB Debugging | Comprueba si ADB / depuración USB está habilitado. |
| 11 | Speed Modification | Busca anomalías temporales que puedan indicar manipulación de velocidad. |
| 12 | Other | Categoría reservada para futuras extensiones o controles específicos. |

## Requisitos

- Flutter `>=3.44.0`
- Dart `>=3.12.0 <4.0.0`
- Android API 23 o superior
- Java 17
- Configuración Android compatible con Android Gradle Plugin 9

## Instalación

Cuando el paquete esté publicado en pub.dev:

```yaml
dependencies:
  codesa_apk_guard: ^0.1.0
```

Después:

```bash
flutter pub get
```

Durante desarrollo local puede utilizarse mediante `path`:

```yaml
dependencies:
  codesa_apk_guard:
    path: ../codesa_apk_guard_plugin_native
```

## Importación

```dart
import 'package:codesa_apk_guard/codesa_apk_guard.dart';
```

## Uso básico

Para ejecutar los controles sin cerrar automáticamente la aplicación:

```dart
final report = await CodesaApkGuard.check();
```

Después puede evaluarse el resultado:

```dart
if (report.safe) {
  print('No se detectaron amenazas configuradas.');
} else {
  for (final finding in report.detectedFindings) {
    print('Tipo: ${finding.type}');
    print('Severidad: ${finding.severity}');
    print('Confianza: ${finding.confidence}');
    print('Detalle: ${finding.details}');
  }
}
```

## Seleccionar controles específicos

Es posible indicar exactamente qué controles deben ejecutarse:

```dart
final report = await CodesaApkGuard.check(
  config: const ApkGuardConfig(
    checks: {
      ThreatType.codeHooking,
      ThreatType.applicationRepackaging,
      ThreatType.applicationDebugging,
      ThreatType.rootedDevice,
      ThreatType.emulator,
      ThreatType.usbDebugging,
    },
  ),
);
```

Los tipos disponibles son:

```dart
ThreatType.codeHooking
ThreatType.securityConfigManipulation
ThreatType.sourceCodeModification
ThreatType.applicationRepackaging
ThreatType.applicationDebugging
ThreatType.rootedDevice
ThreatType.appCloningEnvironment
ThreatType.malwareCheatTool
ThreatType.emulator
ThreatType.usbDebugging
ThreatType.speedModification
ThreatType.other
```

Cuando `checks` está vacío, la configuración enviada al código nativo permite ejecutar el conjunto de controles soportados.

`ThreatType.other` está reservado actualmente y no posee un detector nativo independiente.

## `check()` y `enforce()`

El plugin ofrece dos formas principales de ejecución.

### `CodesaApkGuard.check()`

Ejecuta los controles configurados y devuelve el reporte.

```dart
final report = await CodesaApkGuard.check();
```

Este método no cierra automáticamente la aplicación.

Es la opción apropiada cuando la aplicación consumidora desea implementar su propia política:

```dart
final report = await CodesaApkGuard.check();

if (!report.safe) {
  // Aplicar política de riesgo de la aplicación.
}
```

### `CodesaApkGuard.enforce()`

Permite ejecutar los controles utilizando el mecanismo de bloqueo del plugin.

```dart
final report = await CodesaApkGuard.enforce();
```

La configuración predeterminada utilizada por `enforce()` habilita:

```dart
blockOnDetection: true
```

Cuando se detecta una amenaza configurada y existe una Activity Android disponible, el plugin puede finalizar la tarea de la aplicación mediante:

```text
finishAffinity()
```

### Configuración explícita con `enforce()`

Si se proporciona manualmente un `ApkGuardConfig`, se utiliza el valor de `blockOnDetection` de esa configuración.

Para bloquear:

```dart
await CodesaApkGuard.enforce(
  config: const ApkGuardConfig(
    blockOnDetection: true,
    checks: {
      ThreatType.rootedDevice,
      ThreatType.emulator,
      ThreatType.usbDebugging,
    },
  ),
);
```

Si se proporciona:

```dart
blockOnDetection: false
```

el reporte podrá contener amenazas, pero el mecanismo de cierre no será aplicado.

## Configuración

Ejemplo:

```dart
const config = ApkGuardConfig(
  blockOnDetection: false,
  checks: {
    ThreatType.codeHooking,
    ThreatType.sourceCodeModification,
    ThreatType.applicationRepackaging,
    ThreatType.applicationDebugging,
    ThreatType.rootedDevice,
  },
  expectedSigningSha256: {
    'SHA256_CERTIFICADO_PRODUCCION',
  },
  expectedDexSha256: {
    'SHA256_DEX_CONFIABLE',
  },
);
```

Uso:

```dart
final report = await CodesaApkGuard.check(
  config: config,
);
```

## Modificación del código fuente

El control `Source Code Modification` calcula hashes SHA-256 de las entradas:

```text
classes*.dex
```

del APK instalado.

Los hashes esperados pueden configurarse mediante:

```dart
expectedDexSha256: {
  'SHA256_DEX_CONFIABLE',
}
```

El detector compara los hashes obtenidos del APK instalado contra el conjunto de hashes confiables configurado.

Una diferencia puede indicar que el bytecode instalado no corresponde con la referencia esperada.

### Importante sobre los hashes DEX

Los hashes confiables deben generarse y administrarse mediante un proceso de build/release controlado.

No es recomendable calcular un hash y simplemente incorporarlo dentro del mismo artefacto sin diseñar previamente la estrategia de integridad.

Modificar código o configuración de la aplicación puede modificar el DEX generado y, por consiguiente, su SHA-256.

Si no se configura `expectedDexSha256`, el detector informa que no existe una referencia DEX configurada en lugar de afirmar que hubo modificación.

## Reempaquetado de aplicación

El control `Application Repackaging` puede validar la huella SHA-256 del certificado utilizado para firmar la aplicación.

Ejemplo:

```dart
const config = ApkGuardConfig(
  expectedSigningSha256: {
    'SHA256_CERTIFICADO_PRODUCCION',
  },
);
```

En producción debe utilizarse la huella correspondiente al certificado de confianza de la aplicación.

No debe utilizarse el certificado debug como referencia de confianza para producción.

## Validación del instalador

También pueden configurarse paquetes instaladores confiables.

La configuración predeterminada contempla instaladores Android conocidos utilizados por Google Play y determinados instaladores del sistema.

Una aplicación distribuida mediante mecanismos diferentes debe definir una política acorde con su modelo de distribución.

El instalador debe considerarse una señal adicional y no una prueba absoluta de integridad.

## Code Hooking

El detector nativo busca diferentes indicadores relacionados con tecnologías de hooking o instrumentación, entre ellas:

- Frida
- Xposed
- LSPosed
- Substrate
- Riru
- Zygisk

La detección utiliza señales disponibles localmente como mapas de memoria del proceso, información del runtime y clases conocidas cuando corresponda.

Estos mecanismos son heurísticos. Una herramienta avanzada puede intentar ocultar sus indicadores.

## Manipulación de configuración de seguridad

El control revisa configuraciones relevantes de Android, entre ellas indicadores relacionados con:

- tráfico cleartext;
- aplicación `testOnly`;
- configuración de backup.

El plugin no modifica silenciosamente la política de seguridad de la aplicación consumidora.

Por ejemplo, una aplicación puede decidir utilizar:

```xml
<application
    android:allowBackup="false"
    android:usesCleartextTraffic="false">
</application>
```

La configuración final continúa siendo responsabilidad de la aplicación que integra el plugin.

## Application Debugging

El detector revisa indicadores como:

- `ApplicationInfo.FLAG_DEBUGGABLE`;
- debugger conectado;
- estado de espera de debugger.

Las aplicaciones de producción normalmente deben compilarse sin el indicador `debuggable`.

## Root

El control de root utiliza diferentes señales disponibles para la aplicación Android.

Puede revisar indicadores como:

- ubicaciones conocidas de `su`;
- ejecutables relacionados con root;
- características del build;
- características del entorno Android.

Un indicador de riesgo no necesariamente demuestra acceso root activo.

Asimismo, no detectar indicadores no garantiza que el dispositivo esté completamente libre de modificaciones.

## Clonación y virtualización

El plugin revisa indicadores asociados con clonación o virtualización:

- consistencia de identidad del paquete;
- consistencia entre UID esperado y UID del proceso;
- directorio de datos;
- rutas de archivos, cache y no-backup;
- indicadores encontrados en los mapas de memoria del proceso.

También se consideran cadenas asociadas con determinados entornos conocidos, como:

- VirtualApp
- VirtualXposed
- Parallel Space
- Dual Space
- VMOS
- F1 VM
- X8 Sandbox

La ausencia de estos indicadores no garantiza la detección de todas las plataformas de virtualización existentes.

## Malware & Cheat Tool

El plugin puede consultar identificadores de paquetes conocidos asociados con determinadas herramientas de modificación.

Android aplica restricciones de visibilidad de paquetes.

Por esta razón, el `AndroidManifest.xml` del plugin declara las consultas `<queries>` necesarias para los paquetes actualmente utilizados por este detector.

Este mecanismo no debe interpretarse como un antivirus o sistema completo de detección de malware.

## Emulator

La detección de emulador utiliza diferentes propiedades del entorno Android.

Entre las señales evaluadas pueden encontrarse:

- fingerprints genéricos o de emulador;
- modelos asociados con Android SDK / Emulator;
- hardware como `goldfish` o `ranchu`;
- productos relacionados con SDK/emulator;
- fabricantes asociados con determinados emuladores.

Se utilizan varias señales para evitar depender únicamente de una propiedad.

## USB Debugging / ADB

El plugin comprueba el estado de ADB disponible mediante Android.

Cuando está habilitado puede reportar:

```text
ADB/USB debugging is enabled
```

La decisión de bloquear una aplicación por tener ADB habilitado pertenece a la política de seguridad de la aplicación consumidora.

## Speed Modification

El detector compara la progresión del reloj del sistema con tiempo monotónico transcurrido durante un intervalo controlado.

Una diferencia significativa puede representar una anomalía temporal.

Este control es heurístico y no debe interpretarse por sí solo como prueba definitiva de la existencia de una herramienta de modificación de velocidad.

## Reporte de seguridad

`CodesaApkGuard.check()` y `CodesaApkGuard.enforce()` devuelven un `GuardReport`.

Ejemplo:

```dart
final report = await CodesaApkGuard.check();

print(report.safe);

for (final finding in report.findings) {
  print(finding.type);
  print(finding.detected);
  print(finding.severity);
  print(finding.confidence);
  print(finding.details);
}
```

Para consultar únicamente hallazgos detectados:

```dart
for (final finding in report.detectedFindings) {
  print(finding.type);
}
```

## Estrategia recomendada para producción

CODESA APK Guard debe utilizarse como una capa dentro de una estrategia de defensa en profundidad.

Para aplicaciones con operaciones sensibles se recomienda complementar estos controles con:

- autorización del lado servidor;
- sesiones y tokens revocables;
- tokens con tiempos de vida adecuados;
- decisiones de riesgo en backend;
- servicios de integridad de aplicación/dispositivo;
- almacenamiento seguro;
- TLS y políticas de seguridad de red;
- controles del proceso de firma y publicación;
- monitoreo y detección de anomalías.

Las decisiones críticas de autorización no deberían depender exclusivamente de un detector ejecutado en el cliente.

## Falsos positivos y falsos negativos

Algunos controles de seguridad Android son necesariamente heurísticos.

Una detección puede indicar un entorno sospechoso o de mayor riesgo sin demostrar necesariamente una actividad maliciosa.

De igual forma, la ausencia de un hallazgo no demuestra que el dispositivo o la aplicación no hayan sido comprometidos.

La aplicación consumidora debe definir su política teniendo en cuenta:

- tipo de amenaza;
- severidad;
- confianza;
- contexto;
- nivel de riesgo del negocio.

## Plataformas soportadas

| Plataforma | Estado |
|---|---|
| Android | Soportado |
| iOS | No implementado actualmente |
| Web | No soportado |
| Windows | No soportado |
| macOS | No soportado |
| Linux | No soportado |

## Aplicación de ejemplo

El proyecto incluye una aplicación Flutter dentro de:

```text
example/
```

Para ejecutarla:

```bash
cd example
flutter run
```

Para validar un APK Release:

```bash
flutter build apk --release
```

## Validación durante desarrollo

Desde la raíz:

```bash
flutter pub get
flutter analyze
```

Compilación Release:

```bash
cd example
flutter build apk --release
```

Validación previa a publicación:

```bash
cd ..
flutter pub publish --dry-run
```

## Limitaciones de seguridad

Los controles ejecutados en el cliente funcionan dentro de un entorno que puede estar bajo control del propietario o de un atacante.

Un atacante con capacidades suficientes puede intentar:

- modificar la APK;
- alterar código Dart o nativo;
- instrumentar funciones;
- ocultar indicadores de root;
- modificar propiedades del sistema;
- alterar resultados de los detectores;
- evadir mecanismos de bloqueo.

Por esta razón, CODESA APK Guard no afirma que una aplicación Android sea imposible de modificar, analizar, instrumentar, clonar o evadir.

El plugin proporciona señales de seguridad que pueden utilizarse como parte de una arquitectura defensiva más amplia.

## Uso responsable

Este plugin está diseñado para protección defensiva de aplicaciones.

En interfaces de producción se recomienda evitar mostrar al usuario información interna innecesariamente detallada sobre los mecanismos utilizados para detectar amenazas.

## Licencia

Consulte el archivo `LICENSE` incluido con el paquete.


