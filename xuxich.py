#!/usr/bin/env python3
import ctypes, os, sys, subprocess, traceback, time

def log(*a):
    print(*a, flush=True)  # flush so we see output even if crash

log("="*60)
log("hotd0g XPC diagnostic probe")
log("="*60)
log(f"Python {sys.version}")
log(f"exe={sys.executable}")
log(f"uid={os.getuid()} gid={os.getgid()}")
log(f"platform={sys.platform}")
log(f"pid={os.getpid()}")

# ---- 1. entitlements ----
log("\n[1] Self code signature")
try:
    out = subprocess.run(["codesign","-d","--entitlements","-","--xml",sys.executable],
                         capture_output=True, timeout=5)
    log(f"rc={out.returncode}")
    txt = out.stdout.decode("utf-8","replace") + out.stderr.decode("utf-8","replace")
    hits = [l.strip() for l in txt.splitlines() if any(k in l.lower() for k in ("siri","entitlement","application","team"))]
    log("\n".join(hits[:30]) if hits else txt[:500])
except Exception as e:
    log(f"err: {type(e).__name__}: {e}")

# ---- 2. load Foundation ----
log("\n[2] Load Foundation + ObjC")
try:
    objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
    foundation = ctypes.CDLL("/System/Library/Frameworks/Foundation.framework/Foundation")
    objc.objc_getClass.restype = ctypes.c_void_p
    objc.objc_getClass.argtypes = [ctypes.c_char_p]
    objc.sel_registerName.restype = ctypes.c_void_p
    objc.sel_registerName.argtypes = [ctypes.c_char_p]
    log("loaded")
except Exception as e:
    log(f"FATAL: {e}")
    sys.exit(1)

def S(name):  return objc.sel_registerName(name.encode())
def C(name):  return objc.objc_getClass(name.encode())

# ---- 3. create NSXPCConnection ----
log("\n[3] NSXPCConnection")
try:
    NSXPCConnection = C("NSXPCConnection")
    if not NSXPCConnection:
        log("FATAL: NSXPCConnection missing")
        sys.exit(1)
    log(f"NSXPCConnection: {hex(NSXPCConnection)}")

    # create NSString for service name
    NSString = C("NSString")
    if not NSString:
        log("FATAL: NSString missing")
        sys.exit(1)
    buf = ctypes.create_string_buffer(b"com.apple.siri.VoiceShortcuts.xpc")
    f_str = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(
        ("objc_msgSend", objc))
    name_ns = f_str(NSString, S("stringWithUTF8String:"), ctypes.cast(buf, ctypes.c_void_p))
    log(f"NSString: {hex(name_ns) if name_ns else None}")
    if not name_ns:
        log("FATAL: NSString creation returned nil")
        sys.exit(1)

    # alloc
    f_alloc = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(
        ("objc_msgSend", objc))
    inst = f_alloc(NSXPCConnection, S("alloc"))
    log(f"alloc: {hex(inst) if inst else None}")

    # initWithMachServiceName:options:
    f_init = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64)(
        ("objc_msgSend", objc))
    conn = f_init(inst, S("initWithMachServiceName:options:"), name_ns, 0)
    log(f"initWithMachServiceName:options:0 -> {hex(conn) if conn else None}")
    if not conn:
        log("==> FAILURE: init returned nil (name invalid?)")
        sys.exit(1)

    # resume
    f_void = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)(
        ("objc_msgSend", objc))
    f_void(conn, S("resume"))
    log("resume sent; waiting 1s for connection to settle")
    time.sleep(1.0)

    # remoteObjectProxy
    f_proxy = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(
        ("objc_msgSend", objc))
    proxy = f_proxy(conn, S("remoteObjectProxy"))
    log(f"remoteObjectProxy -> {hex(proxy) if proxy else None}")

    if not proxy:
        log("==> FAILURE: proxy is nil (connection gate at mach-lookup)")
        log("    Check plist MachServices.RequireEntitlement")
    else:
        log("==> Connection authorized at XPC layer")

    # invalidate
    f_void(conn, S("invalidate"))
    log("invalidate sent")
except Exception as e:
    log(f"EXCEPTION in step 3: {type(e).__name__}: {e}")
    traceback.print_exc()

# ---- 4. plist check ----
log("\n[4] siriactionsd plist")
for p in ["/System/Library/LaunchDaemons/com.apple.siriactionsd.plist",
          "/System/Library/LaunchAgents/com.apple.siriactionsd.plist"]:
    if os.path.exists(p):
        log(f"exists: {p}")
        try:
            out = subprocess.run(["plutil","-p",p], capture_output=True, timeout=5)
            log(out.stdout.decode("utf-8","replace")[:3000])
        except Exception as e:
            log(f"plutil err: {e}")
    else:
        log(f"not found: {p}")

log("\n" + "="*60)
log("DONE")
log("="*60)
