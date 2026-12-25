cat > ~/Documents/hotd0g_safe.py << 'PYEND'
#!/usr/bin/env python3
import ctypes, sys, os, time

LOG = "/tmp/hotd0g_probe.log"
try: os.remove(LOG)
except: pass

def w(s):
    try: open(LOG, "a").write(s + "\n")
    except: pass
    print(s, flush=True)

w("=== start ===")
w("python: " + sys.version)
w("uid: " + str(os.getuid()))

w("step1: load objc")
objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
objc.objc_getClass.restype = ctypes.c_void_p
objc.objc_getClass.argtypes = [ctypes.c_char_p]
objc.sel_registerName.restype = ctypes.c_void_p
objc.sel_registerName.argtypes = [ctypes.c_char_p]
objc.objc_getProtocol.restype = ctypes.c_void_p
objc.objc_getProtocol.argtypes = [ctypes.c_char_p]
w("step1: objc loaded")

S = lambda n: objc.sel_registerName(n.encode())
C = lambda n: objc.objc_getClass(n.encode())

w("step2: classes")
nsxpc = C("NSXPCConnection")
nss = C("NSString")
nsiface = C("NSXPCInterface")
w("NSXPCConnection: " + str(hex(nsxpc) if nsxpc else None))
w("NSString: " + str(hex(nss) if nss else None))
w("NSXPCInterface: " + str(hex(nsiface) if nsiface else None))
if not nsxpc or not nss or not nsiface:
    w("STOP: missing classes"); sys.exit(0)

w("step3: protocol check (no dlopen first)")
p = objc.objc_getProtocol(b'VCVoiceShortcutManagerXPCInterface')
w("protocol before dlopen: " + str(hex(p) if p else None))

if not p:
    w("step4: dlopen VoiceShortcuts")
    try:
        ctypes.CDLL("/System/Library/PrivateFrameworks/VoiceShortcuts.framework/VoiceShortcuts", mode=ctypes.RTLD_GLOBAL)
        w("step4: dlopen OK")
        p = objc.objc_getProtocol(b'VCVoiceShortcutManagerXPCInterface')
        w("protocol after dlopen: " + str(hex(p) if p else None))
    except Exception as e:
        w("step4: dlopen FAIL: " + str(e))

if not p:
    w("STOP: protocol NIL, cannot build interface")
    w("=== done ==="); sys.exit(0)

w("step5: build interface + connection")
f2 = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(("objc_msgSend", objc))
iface = f2(nsiface, S("interfaceWithProtocol:"), p)
w("iface: " + str(hex(iface) if iface else None))
if not iface:
    w("STOP: iface nil"); sys.exit(0)

buf = ctypes.create_string_buffer(b"com.apple.siri.VoiceShortcuts.xpc")
svc = f2(nss, S("stringWithUTF8String:"), ctypes.cast(buf, ctypes.c_void_p))
w("svc: " + str(hex(svc) if svc else None))

f_alloc = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(("objc_msgSend", objc))
inst = f_alloc(nsxpc, S("alloc"))
f_init = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64)(("objc_msgSend", objc))
conn = f_init(inst, S("initWithMachServiceName:options:"), svc, 0)
w("conn: " + str(hex(conn) if conn else None))
if not conn:
    w("STOP: conn nil"); sys.exit(0)

f_setif = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(("objc_msgSend", objc))
f_setif(conn, S("setRemoteObjectInterface:"), iface)
w("setRemoteObjectInterface OK")

f_void = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)(("objc_msgSend", objc))
f_void(conn, S("resume"))
w("resume sent")
time.sleep(1.5)

f_proxy = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(("objc_msgSend", objc))
proxy = f_proxy(conn, S("remoteObjectProxy"))
w("proxy: " + str(hex(proxy) if proxy else None))

if proxy:
    w("step6: respondsToSelector")
    f_bool = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(("objc_msgSend", objc))
    r1 = f_bool(proxy, S("respondsToSelector:"), S("resolveBookmarkData:completion:"))
    w("resolveBookmarkData: = " + str(r1))
    r2 = f_bool(proxy, S("respondsToSelector:"), S("getVoiceShortcutsWithCompletion:"))
    w("getVoiceShortcuts: = " + str(r2))

f_void(conn, S("invalidate"))
w("invalidated")
w("=== done ===")
PYEND
