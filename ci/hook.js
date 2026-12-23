// hook.js — spawn-gate instrument to locate the SIGKILL in com.applisto.appcloner.
// Hooks the kill-family syscalls + __android_log_print(tag xunwind/applisto) + SystemProperties.get,
// and sends each with a native backtrace so the host driver prints which .so fired it.
// Loaded by ci/driver.py via frida spawn() so hooks are in place BEFORE the app runs.

function bt(ctx, mode) {
  try {
    return Thread.backtrace(ctx, mode).map(DebugSymbol.fromAddress).map(function (s) { return s.toString(); });
  } catch (e) { return ['<bt failed: ' + e + '>']; }
}

['kill', 'tgkill', 'raise', 'abort', 'exit', '_exit', 'syscall'].forEach(function (n) {
  var a = null;
  try { a = Module.getGlobalExportByName(n); } catch (e) { }
  if (!a) return;
  Interceptor.attach(a, {
    onEnter: function (args) {
      var sig = -1;
      if (n === 'kill') sig = args[1].toInt32();
      else if (n === 'tgkill') sig = args[2].toInt32();
      else if (n === 'raise') sig = args[0].toInt32();
      else if (n === 'syscall') { var nr = args[0].toInt32(); if (nr !== 62 && nr !== 234 && nr !== 200) return; sig = 9; }
      send({ call: n, sig: sig, bt: bt(this.context, Backtracer.ACCURATE) });
    }
  });
});

var lp = null;
try { lp = Module.getGlobalExportByName('__android_log_print'); } catch (e) { }
if (lp) Interceptor.attach(lp, {
  onEnter: function (args) {
    try {
      var tag = args[1].readCString(); var msg = args[2].readCString();
      if (tag && (tag.indexOf('xunwind') >= 0 || tag.indexOf('applisto') >= 0 || (msg && msg.indexOf('CFI') >= 0)))
        send({ log: tag + ': ' + msg, bt: bt(this.context, Backtracer.FUZZY).slice(0, 10) });
    } catch (e) { }
  }
});

Java.perform(function () {
  try {
    var SP = Java.use('android.os.SystemProperties');
    SP.get.overload('java.lang.String').implementation = function (k) {
      var v = this.get(k);
      if (k.indexOf('qemu') >= 0 || k.indexOf('product') >= 0 || k.indexOf('hardware') >= 0 ||
        k.indexOf('fingerprint') >= 0 || k.indexOf('build') >= 0 || k.indexOf('serial') >= 0)
        send({ prop: k, val: v });
      return v;
    };
  } catch (e) { send({ err: 'SystemProperties hook: ' + e }); }
});
send({ info: 'hooks installed' });
