import 'package:flutter/services.dart';

enum ThreatType {
  codeHooking,
  securityConfigManipulation,
  sourceCodeModification,
  applicationRepackaging,
  applicationDebugging,
  rootedDevice,
  appCloningEnvironment,
  malwareCheatTool,
  emulator,
  usbDebugging,
  speedModification,
  other,
}

enum ThreatSeverity {
  info,
  low,
  medium,
  high,
  critical,
}

class ThreatFinding {
  const ThreatFinding({
    required this.type,
    required this.detected,
    required this.confidence,
    required this.severity,
    required this.details,
  });

  final ThreatType type;
  final bool detected;
  final int confidence;
  final ThreatSeverity severity;
  final String details;

  factory ThreatFinding.fromMap(Map<dynamic, dynamic> map) {
    return ThreatFinding(
      type: _threatTypeFromString(map['type'] as String?),
      detected: map['detected'] == true,
      confidence: (map['confidence'] as num?)?.toInt() ?? 0,
      severity: _severityFromString(map['severity'] as String?),
      details: map['details'] as String? ?? '',
    );
  }
}

class GuardReport {
  const GuardReport({
    required this.safe,
    required this.findings,
  });

  final bool safe;
  final List<ThreatFinding> findings;

  List<ThreatFinding> get detectedFindings =>
      findings.where((finding) => finding.detected).toList();

  factory GuardReport.fromMap(Map<dynamic, dynamic> map) {
    final raw = map['findings'];
    final findings = raw is List
        ? raw
            .whereType<Map>()
            .map(ThreatFinding.fromMap)
            .toList()
        : <ThreatFinding>[];

    return GuardReport(
      safe: map['safe'] == true,
      findings: findings,
    );
  }
}

class ApkGuardConfig {
  const ApkGuardConfig({
    this.blockOnDetection = false,
    this.checks = const <ThreatType>{},
    this.expectedSigningSha256 = const <String>[],
    this.expectedDexSha256 = const <String>[],
    this.expectedExecutableSha256 = const <String>[],
    this.expectedBundleIdentifiers = const <String>[],
    this.expectedInstallerPackages = const <String>[
      'com.android.vending',
      'com.google.android.packageinstaller',
      'com.samsung.android.packageinstaller',
    ],
  });

  final bool blockOnDetection;
  final Set<ThreatType> checks;
  final List<String> expectedSigningSha256;
  final List<String> expectedDexSha256;
  final List<String> expectedExecutableSha256;
  final List<String> expectedBundleIdentifiers;
  final List<String> expectedInstallerPackages;

  Map<String, dynamic> toMap() => {
        'blockOnDetection': blockOnDetection,
        'checks': checks.isEmpty
            ? null
            : checks.map(_threatTypeToString).toList(),
        'expectedSigningSha256': expectedSigningSha256,
        'expectedDexSha256': expectedDexSha256,
        'expectedExecutableSha256': expectedExecutableSha256,
        'expectedBundleIdentifiers': expectedBundleIdentifiers,
        'expectedInstallerPackages': expectedInstallerPackages,
      };
}

class CodesaApkGuard {
  CodesaApkGuard._();

  static const MethodChannel _channel =
      MethodChannel('codesa_apk_guard');

  static Future<GuardReport> check({
    ApkGuardConfig config = const ApkGuardConfig(),
  }) async {
    final result = await _channel.invokeMethod<Map<dynamic, dynamic>>(
      'check',
      config.toMap(),
    );
    return GuardReport.fromMap(result ?? const {});
  }

  static Future<GuardReport> enforce({
    ApkGuardConfig config = const ApkGuardConfig(blockOnDetection: true),
  }) async {
    final result = await _channel.invokeMethod<Map<dynamic, dynamic>>(
      'enforce',
      config.toMap(),
    );
    return GuardReport.fromMap(result ?? const {});
  }
}

ThreatType _threatTypeFromString(String? value) {
  return ThreatType.values.firstWhere(
    (item) => _threatTypeToString(item) == value,
    orElse: () => ThreatType.other,
  );
}

String _threatTypeToString(ThreatType value) {
  switch (value) {
    case ThreatType.codeHooking:
      return 'CODE_HOOKING';
    case ThreatType.securityConfigManipulation:
      return 'SECURITY_CONFIG_MANIPULATION';
    case ThreatType.sourceCodeModification:
      return 'SOURCE_CODE_MODIFICATION';
    case ThreatType.applicationRepackaging:
      return 'APPLICATION_REPACKAGING';
    case ThreatType.applicationDebugging:
      return 'APPLICATION_DEBUGGING';
    case ThreatType.rootedDevice:
      return 'ROOTED_DEVICE';
    case ThreatType.appCloningEnvironment:
      return 'APP_CLONING_ENVIRONMENT';
    case ThreatType.malwareCheatTool:
      return 'MALWARE_CHEAT_TOOL';
    case ThreatType.emulator:
      return 'EMULATOR';
    case ThreatType.usbDebugging:
      return 'USB_DEBUGGING';
    case ThreatType.speedModification:
      return 'SPEED_MODIFICATION';
    case ThreatType.other:
      return 'OTHER';
  }
}

ThreatSeverity _severityFromString(String? value) {
  return ThreatSeverity.values.firstWhere(
    (item) => item.name.toUpperCase() == value,
    orElse: () => ThreatSeverity.info,
  );
}
