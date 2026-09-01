## 0.2.2

- Improved Android emulator detection for BlueStacks environments.
- Added BlueStacks-specific runtime property detection.
- Added additional EGL emulation and shared-filesystem runtime indicators.

## 0.2.1

- Fixed README preview image rendering on pub.dev.
- Added the CODESA APK Guard security overview image to the published package.
- Updated package metadata to reflect Android and iOS support.

## 0.2.0

- Added native iOS support.
- Added Swift Package Manager support for iOS.
- Added CocoaPods support for iOS.
- Added iOS implementations for:
  - Code Hooking
  - Security Config Manipulation
  - Source Code Modification
  - Application Repackaging
  - Application Debugging
  - Rooted Device / Jailbreak
  - App Cloning Environment
  - Malware / Cheat Tool
  - Emulator
  - USB Debugging compatibility reporting
  - Speed Modification
- Added `expectedExecutableSha256` for iOS executable integrity validation.
- Added `expectedBundleIdentifiers` for iOS application identity validation.
- Improved iOS malware/tool detection to avoid false positives from legitimate Simulator frameworks.
- Maintains Android compatibility from 0.1.0.

# Registro de cambios

Todos los cambios relevantes de este paquete serán documentados en este archivo.

## 0.1.0

Versión inicial de CODESA APK Guard.

### Funcionalidades agregadas

- Implementación nativa de seguridad para Android desarrollada en Kotlin.
- Integración con Flutter mediante `MethodChannel`.
- Integración con `ActivityAware` para el modo de bloqueo.
- API `CodesaApkGuard.check()` para ejecutar validaciones de seguridad sin cerrar automáticamente la aplicación.
- API `CodesaApkGuard.enforce()` para ejecutar validaciones y aplicar bloqueo nativo cuando corresponda.
- Política configurable mediante `blockOnDetection`.
- Selección configurable de controles de seguridad.
- Resultado estructurado mediante `GuardReport`.
- Hallazgos estructurados con estado de detección, severidad, nivel de confianza y detalle.
- Detección de Code Hooking.
- Detección de manipulación de configuración de seguridad.
- Detección de modificación del código fuente mediante validación SHA-256 de los archivos `classes*.dex` instalados.
- Detección de reempaquetado de la aplicación mediante firma e información del instalador.
- Detección de aplicaciones ejecutadas en modo depuración.
- Detección de dispositivos rooteados o entornos con indicadores de riesgo de root.
- Detección de entornos de clonación y virtualización de aplicaciones.
- Detección de paquetes conocidos asociados con herramientas de modificación o cheat.
- Detección de emuladores Android.
- Detección de depuración USB / ADB.
- Detección heurística de modificaciones de velocidad mediante anomalías de tiempo.
- Categoría `Other` reservada para futuros controles o controles específicos de la aplicación.
- Configuración de huellas SHA-256 confiables del certificado de firma.
- Configuración de hashes SHA-256 confiables de archivos DEX.
- Configuración de paquetes instaladores confiables.
- Declaraciones Android de visibilidad de paquetes necesarias para el detector actual de herramientas de modificación.
- Aplicación Flutter de ejemplo para visualizar los resultados de seguridad.
- Bloqueo nativo de la Activity mediante `finishAffinity()` cuando se detecta una amenaza configurada y `blockOnDetection` está habilitado.

### Controles de seguridad incluidos

La versión `0.1.0` incorpora las siguientes categorías:

1. Code Hooking.
2. Security Config Manipulation.
3. Source Code Modification.
4. Application Repackaging.
5. Application Debugging.
6. Rooted Device.
7. App Cloning Environment.
8. Malware & Cheat Tool.
9. Emulator.
10. USB Debugging.
11. Speed Modification.
12. Other, reservada para futuras extensiones.

### Configuración Android

- Android mínimo: API 23.
- Compatibilidad con Java 17.
- Configuración compatible con Android Gradle Plugin 9.
- Migración de la configuración Android para eliminar la aplicación explícita del Kotlin Android Gradle Plugin.
- Eliminación de la dependencia explícita `kotlin-gradle-plugin` del plugin.
- Migración de la configuración JVM de Kotlin a `kotlin.compilerOptions`.
- Eliminación de la dependencia Dart `plugin_platform_interface`, ya que no era utilizada por la implementación actual.

### Requisitos

- Flutter 3.44 o superior.
- Dart 3.12 o superior.
- Dart inferior a 4.0.
- Android API 23 o superior.
- Java 17 para la compilación Android.

### Validaciones realizadas

Durante el desarrollo inicial se realizaron validaciones funcionales sobre diferentes controles del plugin.

Se validaron escenarios relacionados con:

- ejecución normal de una aplicación Release;
- configuración segura e insegura de la aplicación;
- detección de aplicación `debuggable`;
- validación de firma y escenarios de reempaquetado;
- modificación controlada del hash esperado de archivos DEX;
- detección de un paquete controlado utilizado para validar el mecanismo de Malware & Cheat Tool;
- ejecución dentro de un emulador Android;
- ADB / USB Debugging habilitado;
- ADB / USB Debugging deshabilitado;
- ejecución del modo `check()`;
- ejecución del modo `enforce()`;
- bloqueo real de la Activity cuando `blockOnDetection=true`;
- compilación APK Release;
- análisis estático mediante `flutter analyze`;
- validación del paquete mediante `flutter pub publish --dry-run`.

### Validaciones pendientes o limitadas

Algunos controles requieren entornos especializados para realizar pruebas adversariales completas.

Entre ellos:

- pruebas reales con Frida;
- pruebas reales con Xposed o LSPosed;
- ejecución dentro de productos reales de clonación o virtualización;
- pruebas con herramientas reales de modificación de velocidad.

La ausencia de estas pruebas adversariales no significa que los detectores estén deshabilitados. Significa que su validación completa requiere ambientes específicos adicionales.

### Consideraciones de seguridad

- Las detecciones realizadas por el plugin son señales defensivas y algunas son heurísticas.
- Ningún control ejecutado únicamente en el dispositivo puede garantizar que el entorno Android no haya sido comprometido.
- Un indicador de riesgo de root no necesariamente demuestra acceso root activo.
- La ausencia de indicadores de root tampoco garantiza que el dispositivo no esté comprometido.
- La detección de emulador utiliza múltiples características del entorno Android.
- La detección de modificación de velocidad se basa en diferencias temporales y no constituye por sí sola una prueba definitiva de manipulación.
- La detección de clonación no puede garantizar la identificación de todas las implementaciones de virtualización existentes.
- La validación de integridad DEX requiere hashes SHA-256 confiables proporcionados mediante una estrategia segura de compilación y liberación.
- La validación de firma requiere configurar las huellas SHA-256 correspondientes a los certificados de producción confiables.
- Los valores utilizados como referencia de integridad deben administrarse mediante un proceso de build y release controlado.
- Los controles locales deben complementarse con autorización, validaciones de integridad, monitoreo y decisiones de riesgo del lado servidor cuando la aplicación maneje operaciones sensibles.

### Nota sobre seguridad

CODESA APK Guard debe considerarse una capa adicional dentro de una estrategia de defensa en profundidad.

El plugin no garantiza que una APK sea imposible de modificar, analizar, instrumentar, clonar o evadir.
