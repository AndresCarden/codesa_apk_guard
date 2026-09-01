Pod::Spec.new do |s|
  s.name             = 'codesa_apk_guard'
  s.version          = '0.2.0'
  s.summary          = 'Native iOS security checks for the codesa_apk_guard Flutter plugin.'
  s.description      = <<-DESC
Native iOS security implementation for the codesa_apk_guard Flutter plugin.
Provides defensive runtime checks for hooking, security configuration changes,
executable integrity, application identity, debugger attachment, jailbreak
indicators, cloning environments, manipulation tools, Simulator execution,
USB debugging compatibility reporting and timing anomalies.
                       DESC
  s.homepage         = 'https://github.com/AndresCarden/codesa_apk_guard'
  s.license          = { :type => 'MIT', :file => '../LICENSE' }
  s.author           = { 'AndresCarden' => 'AndresCarden' }
  s.source           = { :path => '.' }

  s.source_files = 'codesa_apk_guard/Sources/codesa_apk_guard/**/*.swift'
  s.resource_bundles = {
    'codesa_apk_guard_privacy' => [
      'codesa_apk_guard/Sources/codesa_apk_guard/PrivacyInfo.xcprivacy'
    ]
  }
  s.dependency 'Flutter'
  s.platform = :ios, '13.0'

  s.swift_version = '5.0'
end
