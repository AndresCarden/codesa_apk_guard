import 'package:codesa_apk_guard/codesa_apk_guard.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const channel = MethodChannel('codesa_apk_guard');

  tearDown(() async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  group('ApkGuardConfig', () {
    test('usa valores por defecto correctos', () {
      const config = ApkGuardConfig();

      expect(config.blockOnDetection, isFalse);
      expect(config.checks, isEmpty);
      expect(config.expectedSigningSha256, isEmpty);
      expect(config.expectedDexSha256, isEmpty);
      expect(config.expectedExecutableSha256, isEmpty);
      expect(config.expectedBundleIdentifiers, isEmpty);

      expect(
        config.expectedInstallerPackages,
        equals(
          const <String>[
            'com.android.vending',
            'com.google.android.packageinstaller',
            'com.samsung.android.packageinstaller',
          ],
        ),
      );
    });

    test('serializa configuración por defecto correctamente', () {
      const config = ApkGuardConfig();

      final map = config.toMap();

      expect(map['blockOnDetection'], isFalse);

      // Cuando checks está vacío se envía null.
      // El código nativo interpreta esto como ejecutar
      // todos los controles soportados.
      expect(map['checks'], isNull);

      expect(
        map['expectedSigningSha256'],
        equals(const <String>[]),
      );

      expect(
        map['expectedDexSha256'],
        equals(const <String>[]),
      );

      expect(
        map['expectedExecutableSha256'],
        equals(const <String>[]),
      );

      expect(
        map['expectedBundleIdentifiers'],
        equals(const <String>[]),
      );

      expect(
        map['expectedInstallerPackages'],
        equals(
          const <String>[
            'com.android.vending',
            'com.google.android.packageinstaller',
            'com.samsung.android.packageinstaller',
          ],
        ),
      );
    });

    test('serializa controles seleccionados correctamente', () {
      const config = ApkGuardConfig(
        blockOnDetection: true,
        checks: {
          ThreatType.codeHooking,
          ThreatType.rootedDevice,
          ThreatType.emulator,
          ThreatType.usbDebugging,
        },
        expectedSigningSha256: [
          'ABCDEF123456',
        ],
        expectedDexSha256: [
          '123456ABCDEF',
        ],
        expectedExecutableSha256: [
          'IOS_EXECUTABLE_SHA256',
        ],
        expectedBundleIdentifiers: [
          'com.codesa.secureapp',
        ],
        expectedInstallerPackages: [
          'com.android.vending',
        ],
      );

      final map = config.toMap();

      expect(map['blockOnDetection'], isTrue);

      expect(
        map['checks'],
        equals(
          const <String>[
            'CODE_HOOKING',
            'ROOTED_DEVICE',
            'EMULATOR',
            'USB_DEBUGGING',
          ],
        ),
      );

      expect(
        map['expectedSigningSha256'],
        equals(
          const <String>[
            'ABCDEF123456',
          ],
        ),
      );

      expect(
        map['expectedDexSha256'],
        equals(
          const <String>[
            '123456ABCDEF',
          ],
        ),
      );

      expect(
        map['expectedExecutableSha256'],
        equals(
          const <String>[
            'IOS_EXECUTABLE_SHA256',
          ],
        ),
      );

      expect(
        map['expectedBundleIdentifiers'],
        equals(
          const <String>[
            'com.codesa.secureapp',
          ],
        ),
      );

      expect(
        map['expectedInstallerPackages'],
        equals(
          const <String>[
            'com.android.vending',
          ],
        ),
      );
    });

    test('serializa todos los ThreatType correctamente', () {
      const config = ApkGuardConfig(
        checks: {
          ThreatType.codeHooking,
          ThreatType.securityConfigManipulation,
          ThreatType.sourceCodeModification,
          ThreatType.applicationRepackaging,
          ThreatType.applicationDebugging,
          ThreatType.rootedDevice,
          ThreatType.appCloningEnvironment,
          ThreatType.malwareCheatTool,
          ThreatType.emulator,
          ThreatType.usbDebugging,
          ThreatType.speedModification,
          ThreatType.other,
        },
      );

      final map = config.toMap();

      expect(
        map['checks'],
        equals(
          const <String>[
            'CODE_HOOKING',
            'SECURITY_CONFIG_MANIPULATION',
            'SOURCE_CODE_MODIFICATION',
            'APPLICATION_REPACKAGING',
            'APPLICATION_DEBUGGING',
            'ROOTED_DEVICE',
            'APP_CLONING_ENVIRONMENT',
            'MALWARE_CHEAT_TOOL',
            'EMULATOR',
            'USB_DEBUGGING',
            'SPEED_MODIFICATION',
            'OTHER',
          ],
        ),
      );
    });
  });

  group('ThreatFinding', () {
    test('convierte correctamente un Map nativo', () {
      final finding = ThreatFinding.fromMap(
        <dynamic, dynamic>{
          'type': 'ROOTED_DEVICE',
          'detected': true,
          'confidence': 95,
          'severity': 'CRITICAL',
          'details': 'Root indicator detected',
        },
      );

      expect(
        finding.type,
        ThreatType.rootedDevice,
      );

      expect(finding.detected, isTrue);
      expect(finding.confidence, 95);
      expect(
        finding.severity,
        ThreatSeverity.critical,
      );
      expect(
        finding.details,
        'Root indicator detected',
      );
    });

    test('usa valores seguros cuando faltan propiedades', () {
      final finding = ThreatFinding.fromMap(
        <dynamic, dynamic>{},
      );

      expect(finding.type, ThreatType.other);
      expect(finding.detected, isFalse);
      expect(finding.confidence, 0);
      expect(finding.severity, ThreatSeverity.info);
      expect(finding.details, isEmpty);
    });

    test('tipo desconocido se convierte en Other', () {
      final finding = ThreatFinding.fromMap(
        <dynamic, dynamic>{
          'type': 'UNKNOWN_THREAT',
          'detected': true,
          'confidence': 50,
          'severity': 'HIGH',
          'details': 'Unknown',
        },
      );

      expect(
        finding.type,
        ThreatType.other,
      );
    });

    test('severidad desconocida se convierte en info', () {
      final finding = ThreatFinding.fromMap(
        <dynamic, dynamic>{
          'type': 'EMULATOR',
          'detected': true,
          'confidence': 50,
          'severity': 'UNKNOWN',
          'details': 'Test',
        },
      );

      expect(
        finding.severity,
        ThreatSeverity.info,
      );
    });

    test('convierte confidence numérico a int', () {
      final finding = ThreatFinding.fromMap(
        <dynamic, dynamic>{
          'type': 'EMULATOR',
          'detected': true,
          'confidence': 90.9,
          'severity': 'HIGH',
          'details': 'Emulator',
        },
      );

      expect(finding.confidence, 90);
    });
  });

  group('GuardReport', () {
    test('convierte correctamente un reporte seguro', () {
      final report = GuardReport.fromMap(
        <dynamic, dynamic>{
          'safe': true,
          'findings': <dynamic>[
            <dynamic, dynamic>{
              'type': 'EMULATOR',
              'detected': false,
              'confidence': 0,
              'severity': 'INFO',
              'details': 'No emulator detected',
            },
          ],
        },
      );

      expect(report.safe, isTrue);
      expect(report.findings.length, 1);
      expect(report.detectedFindings, isEmpty);
    });

    test('devuelve únicamente hallazgos detectados', () {
      final report = GuardReport.fromMap(
        <dynamic, dynamic>{
          'safe': false,
          'findings': <dynamic>[
            <dynamic, dynamic>{
              'type': 'ROOTED_DEVICE',
              'detected': true,
              'confidence': 90,
              'severity': 'HIGH',
              'details': 'Root detected',
            },
            <dynamic, dynamic>{
              'type': 'APPLICATION_DEBUGGING',
              'detected': false,
              'confidence': 0,
              'severity': 'INFO',
              'details': 'Debugger not detected',
            },
            <dynamic, dynamic>{
              'type': 'USB_DEBUGGING',
              'detected': true,
              'confidence': 100,
              'severity': 'MEDIUM',
              'details': 'ADB enabled',
            },
          ],
        },
      );

      expect(report.safe, isFalse);
      expect(report.findings.length, 3);
      expect(report.detectedFindings.length, 2);

      expect(
        report.detectedFindings[0].type,
        ThreatType.rootedDevice,
      );

      expect(
        report.detectedFindings[1].type,
        ThreatType.usbDebugging,
      );
    });

    test('acepta findings inexistente', () {
      final report = GuardReport.fromMap(
        <dynamic, dynamic>{
          'safe': true,
        },
      );

      expect(report.safe, isTrue);
      expect(report.findings, isEmpty);
    });

    test('acepta Map vacío', () {
      final report = GuardReport.fromMap(
        <dynamic, dynamic>{},
      );

      expect(report.safe, isFalse);
      expect(report.findings, isEmpty);
    });
  });

  group('CodesaApkGuard.check', () {
    test('invoca el MethodChannel con método check', () async {
      MethodCall? capturedCall;

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        channel,
        (MethodCall methodCall) async {
          capturedCall = methodCall;

          return <String, dynamic>{
            'safe': true,
            'findings': <dynamic>[],
          };
        },
      );

      final report = await CodesaApkGuard.check();

      expect(capturedCall, isNotNull);
      expect(capturedCall!.method, 'check');

      final arguments =
          Map<dynamic, dynamic>.from(capturedCall!.arguments as Map);

      expect(
        arguments['blockOnDetection'],
        isFalse,
      );

      expect(arguments['checks'], isNull);

      expect(report.safe, isTrue);
      expect(report.findings, isEmpty);
    });

    test('envía configuración personalizada al código nativo', () async {
      MethodCall? capturedCall;

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        channel,
        (MethodCall methodCall) async {
          capturedCall = methodCall;

          return <String, dynamic>{
            'safe': false,
            'findings': <dynamic>[
              <String, dynamic>{
                'type': 'EMULATOR',
                'detected': true,
                'confidence': 90,
                'severity': 'HIGH',
                'details': 'Emulator detected',
              },
            ],
          };
        },
      );

      final report = await CodesaApkGuard.check(
        config: const ApkGuardConfig(
          checks: {
            ThreatType.emulator,
          },
          expectedSigningSha256: [
            'CERT_SHA256',
          ],
          expectedDexSha256: [
            'DEX_SHA256',
          ],
          expectedExecutableSha256: [
            'IOS_EXECUTABLE_SHA256',
          ],
          expectedBundleIdentifiers: [
            'com.codesa.secureapp',
          ],
          expectedInstallerPackages: [
            'com.android.vending',
          ],
        ),
      );

      expect(
        capturedCall!.method,
        'check',
      );

      final arguments =
          Map<dynamic, dynamic>.from(capturedCall!.arguments as Map);

      expect(
        arguments['checks'],
        equals(
          const <String>[
            'EMULATOR',
          ],
        ),
      );

      expect(
        arguments['expectedSigningSha256'],
        equals(
          const <String>[
            'CERT_SHA256',
          ],
        ),
      );

      expect(
        arguments['expectedDexSha256'],
        equals(
          const <String>[
            'DEX_SHA256',
          ],
        ),
      );

      expect(
        arguments['expectedExecutableSha256'],
        equals(
          const <String>[
            'IOS_EXECUTABLE_SHA256',
          ],
        ),
      );

      expect(
        arguments['expectedBundleIdentifiers'],
        equals(
          const <String>[
            'com.codesa.secureapp',
          ],
        ),
      );

      expect(
        arguments['expectedInstallerPackages'],
        equals(
          const <String>[
            'com.android.vending',
          ],
        ),
      );

      expect(report.safe, isFalse);
      expect(report.detectedFindings.length, 1);

      expect(
        report.detectedFindings.single.type,
        ThreatType.emulator,
      );
    });

    test('resultado nulo genera reporte vacío y no seguro', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        channel,
        (MethodCall methodCall) async {
          return null;
        },
      );

      final report = await CodesaApkGuard.check();

      expect(report.safe, isFalse);
      expect(report.findings, isEmpty);
    });
  });

  group('CodesaApkGuard.enforce', () {
    test('usa blockOnDetection true por defecto', () async {
      MethodCall? capturedCall;

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        channel,
        (MethodCall methodCall) async {
          capturedCall = methodCall;

          return <String, dynamic>{
            'safe': false,
            'findings': <dynamic>[
              <String, dynamic>{
                'type': 'USB_DEBUGGING',
                'detected': true,
                'confidence': 100,
                'severity': 'MEDIUM',
                'details': 'ADB enabled',
              },
            ],
          };
        },
      );

      final report = await CodesaApkGuard.enforce();

      expect(
        capturedCall!.method,
        'enforce',
      );

      final arguments =
          Map<dynamic, dynamic>.from(capturedCall!.arguments as Map);

      expect(
        arguments['blockOnDetection'],
        isTrue,
      );

      expect(report.safe, isFalse);

      expect(
        report.detectedFindings.single.type,
        ThreatType.usbDebugging,
      );
    });

    test('respeta blockOnDetection false cuando se configura', () async {
      MethodCall? capturedCall;

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        channel,
        (MethodCall methodCall) async {
          capturedCall = methodCall;

          return <String, dynamic>{
            'safe': true,
            'findings': <dynamic>[],
          };
        },
      );

      final report = await CodesaApkGuard.enforce(
        config: const ApkGuardConfig(
          blockOnDetection: false,
          checks: {
            ThreatType.rootedDevice,
          },
        ),
      );

      final arguments =
          Map<dynamic, dynamic>.from(capturedCall!.arguments as Map);

      expect(
        capturedCall!.method,
        'enforce',
      );

      expect(
        arguments['blockOnDetection'],
        isFalse,
      );

      expect(
        arguments['checks'],
        equals(
          const <String>[
            'ROOTED_DEVICE',
          ],
        ),
      );

      expect(report.safe, isTrue);
    });

    test('resultado nulo genera reporte vacío y no seguro', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
        channel,
        (MethodCall methodCall) async {
          return null;
        },
      );

      final report = await CodesaApkGuard.enforce();

      expect(report.safe, isFalse);
      expect(report.findings, isEmpty);
    });
  });
}
