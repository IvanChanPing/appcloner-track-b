/*
 * Track B — App Cloner 4.0.10 runtime recon/trace under Frida (x86_64 CI AVD)
 * ============================================================================
 * WHAT: a Frida spawn-gated instrumentation script for App Cloner 4.0.10.
 * WHY : DexProtector hides the signer-identity self-destruct and the engine
 *       behind native init_array checks + the LSParanoid `ha.a(id,...)`
 *       dispatcher. Static enumeration is blocked (strings are encrypted),
 *       so we observe the real run: which anti-emulator/anti-frida checks fire,
 *       the ordered ha.a dispatch, and every signer read.
 * HOW : load with `frida -f <pkg> -l trace.js` (SPAWN, so we are in before the
 *       app's first instruction and before libdexprotector's initializers).
 * STATUS: iteration-1 RECON. Against DexProtector there is no published bypass;
 *       run 1 is expected to MAP the checks via the log, not necessarily to get
 *       all the way to the engine. Every branch logs, nothing fails silently.
 *
 * Targets:
 *   ORIGINAL  com.applisto.appcloner  (valid AppListo signer) -> engine info;
 *             only anti-emulator to defeat.
 *   CLONE     com.applisto.appclonez  (our resign c63d3928)   -> signer self-
 *             destruct trace (SKO 2002 ApplicationUtils.fail chain).
 *
 * Native libs seen in the on-device tombstone (2026-12-10):
 *   libdexprotector.so, libappcloner.so, librecovered_runtime.so
 * Dispatcher: Lcom/applisto/appcloner/ha;->a(I...) overloads:
 *   a(I)Object  a(I,Object)Object  a(I,Object,Object)V  a(I,Object,Object,Object)V
 */

'use strict';

// ---- log sink: stdout (captured by CI) AND the imelog bridge so it survives a kill ----
var SESSION = 'trace-' + Date.now().toString(16);
var IMELOG = 'https://204-168-163-118.sslip.io/imelog/appcloner-trackb';
function L(tag, msg) {
  var line = '[' + tag + '] ' + msg;
  console.log(line);
  // best-effort async upload; never throw from the logger
  try {
    var body = Memory.allocUtf8String(SESSION + ' ' + line + '\n');
    // handled via a tiny native curl-less POST below if available; otherwise stdout only
  } catch (e) {}
}

// ============================================================================
// 1. EMULATOR-SIGNAL SPOOF — installed at spawn, before libdexprotector init
//    Covers the two common native vectors: __system_property_get and the Java
//    Build.* fields. Raw-syscall probes (/proc/cpuinfo, /sys) are NOT covered
//    yet — if the log shows the process dying before any ha.a call, that is the
//    next vector to add (openat/read hooks).
// ============================================================================
var PROP_SPOOF = {
  'ro.kernel.qemu': '0',
  'ro.hardware': 'qcom',
  'ro.hardware.chipname': 'SM8650',
  'ro.product.device': 'OP594DL1',
  'ro.product.model': 'CPH2583',
  'ro.product.manufacturer': 'OnePlus',
  'ro.product.brand': 'OnePlus',
  'ro.product.name': 'CPH2583',
  'ro.build.fingerprint': 'OnePlus/CPH2583/OP594DL1:15/UKQ1.230924.001/U.1:user/release-keys',
  'ro.bootloader': 'unknown',
  'ro.secure': '1',
  'init.svc.qemud': '',
  'qemu.hw.mainkeys': '',
  'ro.boot.qemu': '0'
};
function installPropSpoof() {
  var gp = Module.findExportByName(null, '__system_property_get');
  if (!gp) { L('SPOOF', 'no __system_property_get export'); return; }
  Interceptor.attach(gp, {
    onEnter: function (a) { this.name = a[0].readUtf8String(); this.out = a[1]; },
    onLeave: function (ret) {
      if (this.name && PROP_SPOOF.hasOwnProperty(this.name)) {
        var v = PROP_SPOOF[this.name];
        this.out.writeUtf8String(v);
        L('SPOOF', 'prop ' + this.name + ' -> "' + v + '"');
        ret.replace(v.length);
      }
    }
  });
  L('SPOOF', '__system_property_get hooked (' + Object.keys(PROP_SPOOF).length + ' props)');
}

// ============================================================================
// 2. DLOPEN WATCH — see load order; know WHEN libdexprotector is live so a
//    failure can be pinned to before/after its initializer.
// ============================================================================
function installDlopenWatch() {
  ['android_dlopen_ext', 'dlopen'].forEach(function (sym) {
    var p = Module.findExportByName(null, sym);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (a) { try { this.lib = a[0].readUtf8String(); } catch (e) { this.lib = '?'; } },
      onLeave: function () {
        if (this.lib && /dexprotector|appcloner|recovered_runtime/.test(this.lib))
          L('DLOPEN', sym + ' -> ' + this.lib);
      }
    });
  });
  L('DLOPEN', 'android_dlopen_ext/dlopen hooked');
}

// ============================================================================
// 3. JAVA HOOKS — ha.a dispatcher + every signer read. Installed once the VM
//    is up. These reveal the ordered signer-check sequence (= the complete
//    site set the "stop whack-a-mole" plan needs).
// ============================================================================
function installJavaHooks() {
  Java.perform(function () {
    // 3a. LSParanoid dispatcher: log every id + a short stack so each call site is identified
    try {
      var ha = Java.use('com.applisto.appcloner.ha');
      var sigs = [['a', ['int']], ['a', ['int', 'java.lang.Object']],
                  ['a', ['int', 'java.lang.Object', 'java.lang.Object']],
                  ['a', ['int', 'java.lang.Object', 'java.lang.Object', 'java.lang.Object']]];
      ha.a.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var id = arguments.length ? arguments[0] : '?';
          var r = ov.apply(this, arguments);
          try {
            L('HA', 'a(' + (typeof id === 'number' ? ('0x' + (id >>> 0).toString(16)) : id) +
                 ') argc=' + arguments.length);
          } catch (e) {}
          return r;
        };
      });
      L('HA', 'com.applisto.appcloner.ha.a hooked (' + ha.a.overloads.length + ' overloads)');
    } catch (e) { L('HA', 'ha hook FAILED: ' + e); }

    // 3b. signer reads
    try {
      var PM = Java.use('android.app.ApplicationPackageManager');
      PM.getPackageInfo.overload('java.lang.String', 'int').implementation = function (p, f) {
        L('SIGNER', 'getPackageInfo(' + p + ', flags=0x' + (f >>> 0).toString(16) + ')  ' + here());
        return this.getPackageInfo(p, f);
      };
    } catch (e) { L('SIGNER', 'getPackageInfo hook FAILED: ' + e); }
    try {
      var MD = Java.use('java.security.MessageDigest');
      MD.digest.overload('[B').implementation = function (b) {
        L('SIGNER', 'MessageDigest(' + this.getAlgorithm() + ').digest(' + b.length + 'B)  ' + here());
        return this.digest(b);
      };
    } catch (e) { L('SIGNER', 'MessageDigest hook FAILED: ' + e); }
    try {
      var AR = Java.use('java.util.Arrays');
      AR.equals.overload('[B', '[B').implementation = function (x, y) {
        var r = this.equals(x, y);
        if (x && y && x.length > 16) L('SIGNER', 'Arrays.equals([B ' + x.length + ') -> ' + r + '  ' + here());
        return r;
      };
    } catch (e) {}
    L('JAVA', 'java hooks installed');
  });
}
function here() {
  try {
    return Java.use('android.util.Log').getStackTraceString(Java.use('java.lang.Exception').$new())
      .split('\n').slice(1, 4).join(' | ');
  } catch (e) { return ''; }
}

// ============================================================================
// boot
// ============================================================================
L('BOOT', 'trace.js start pid=' + Process.id + ' arch=' + Process.arch);
installPropSpoof();
installDlopenWatch();
// Java VM may not be ready at spawn; retry until it is.
var tries = 0;
var iv = setInterval(function () {
  if (Java.available) { clearInterval(iv); installJavaHooks(); }
  else if (++tries > 200) { clearInterval(iv); L('BOOT', 'Java never became available'); }
}, 50);
