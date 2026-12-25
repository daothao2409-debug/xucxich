#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# check_rw_status.py — Kiểm tra trạng thái đọc/ghi chuẩn AppGroup (không bypass)

import os, sys, ctypes, stat, shutil, plistlib

FLAGS = [("std", 0x0000008000000000), ("legacy", 0x0000008100000000)]

BASE_DIR = (
    "/private/var/containers/Shared/SystemGroup/"
    "systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles"
)
ACCOUNTS_DIR = "/private/var/mobile/Library/Accounts"

TARGET_FILES = [
    "CloudConfigurationDetails.plist",
    "CloudConfigurationSetAsideDetails.plist",
    "MCSettingsEvents.plist",
    "UserSettings.plist",
    "ProfileTruth.plist",
    "PayloadManifest.plist",
    "PayloadDependency.plist",
    "ClientTruth.plist",
    "MCMeta.plist",
    "PublicInfo/MCMeta.plist",
    "PublicInfo/NamespacedUserSettings.plist",
    "phone/HoldingTankManifest.plist",
]

_cm = _xpc = _sb = _libc = None
_CACHES = None
_APPGROUP = None
_GROUP_ID = None


def p(*a):
    print(*a, flush=True)


def _load():
    global _cm, _xpc, _sb, _libc
    if _cm is not None:
        return
    _cm = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")
    _xpc = ctypes.CDLL("/usr/lib/system/libxpc.dylib")
    _sb = ctypes.CDLL("/usr/lib/system/libsystem_sandbox.dylib")
    _libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")

    _cm.container_query_create.restype = ctypes.c_void_p
    _cm.container_query_create.argtypes = []
    _cm.container_query_set_class.restype = None
    _cm.container_query_set_class.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    _cm.container_query_set_group_identifiers.restype = None
    _cm.container_query_set_group_identifiers.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _cm.container_query_operation_set_part.restype = None
    _cm.container_query_operation_set_part.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    _cm.container_query_operation_set_flags.restype = None
    _cm.container_query_operation_set_flags.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    _cm.container_query_get_single_result.restype = ctypes.c_void_p
    _cm.container_query_get_single_result.argtypes = [ctypes.c_void_p]
    _cm.container_query_free.restype = None
    _cm.container_query_free.argtypes = [ctypes.c_void_p]
    _cm.container_copy_sandbox_token.restype = ctypes.c_void_p
    _cm.container_copy_sandbox_token.argtypes = [ctypes.c_void_p]
    if hasattr(_cm, "container_copy_path"):
        _cm.container_copy_path.restype = ctypes.c_void_p
        _cm.container_copy_path.argtypes = [ctypes.c_void_p]

    _xpc.xpc_string_create.restype = ctypes.c_void_p
    _xpc.xpc_string_create.argtypes = [ctypes.c_char_p]

    _sb.sandbox_extension_consume.restype = ctypes.c_int64
    _sb.sandbox_extension_consume.argtypes = [ctypes.c_char_p]
    _sb.sandbox_extension_release.restype = ctypes.c_int
    _sb.sandbox_extension_release.argtypes = [ctypes.c_int64]

    _libc.free.restype = None
    _libc.free.argtypes = [ctypes.c_void_p]


def detect_appgroups():
    groups = []
    try:
        CF = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        SEC = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")

        CF.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        CF.CFStringCreateWithCString.restype = ctypes.c_void_p
        CF.CFStringGetCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]
        CF.CFStringGetCString.restype = ctypes.c_bool
        CF.CFArrayGetCount.argtypes = [ctypes.c_void_p]
        CF.CFArrayGetCount.restype = ctypes.c_long
        CF.CFArrayGetValueAtIndex.argtypes = [ctypes.c_void_p, ctypes.c_long]
        CF.CFArrayGetValueAtIndex.restype = ctypes.c_void_p
        CF.CFGetTypeID.argtypes = [ctypes.c_void_p]
        CF.CFGetTypeID.restype = ctypes.c_ulong
        CF.CFArrayGetTypeID.restype = ctypes.c_ulong
        CF.CFRelease.argtypes = [ctypes.c_void_p]

        SEC.SecTaskCreateFromSelf.argtypes = [ctypes.c_void_p]
        SEC.SecTaskCreateFromSelf.restype = ctypes.c_void_p
        SEC.SecTaskCopyValueForEntitlement.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        SEC.SecTaskCopyValueForEntitlement.restype = ctypes.c_void_p

        UTF8 = 0x08000100
        task = SEC.SecTaskCreateFromSelf(None)
        if not task:
            return groups
        key = CF.CFStringCreateWithCString(None, b"com.apple.security.application-groups", UTF8)
        val = SEC.SecTaskCopyValueForEntitlement(task, key, None)
        if val and CF.CFGetTypeID(val) == CF.CFArrayGetTypeID():
            n = CF.CFArrayGetCount(val)
            buf = ctypes.create_string_buffer(1024)
            for i in range(n):
                item = CF.CFArrayGetValueAtIndex(val, i)
                if CF.CFStringGetCString(item, buf, 1024, UTF8):
                    g = buf.value.decode("utf-8", "replace")
                    if g:
                        groups.append(g)
            CF.CFRelease(val)
        CF.CFRelease(key)
        CF.CFRelease(task)
    except Exception as e:
        p(f"[!] detect_appgroups lỗi: {e}")
    return groups


def _copy_tok(r):
    ptr = _cm.container_copy_sandbox_token(r)
    if not ptr:
        return None
    try:
        return ctypes.string_at(ptr)
    finally:
        _libc.free(ptr)


def _copy_path(r):
    if not hasattr(_cm, "container_copy_path"):
        return None
    ptr = _cm.container_copy_path(r)
    if not ptr:
        return None
    try:
        return ctypes.string_at(ptr)
    finally:
        _libc.free(ptr)


def resolve_group_container(gid):
    _load()
    for fl in (0x0000008000000000, 0x0000008100000000, 0):
        q = _cm.container_query_create()
        if not q:
            continue
        ident = _xpc.xpc_string_create(gid.encode())
        if not ident:
            _cm.container_query_free(q)
            continue
        try:
            _cm.container_query_set_class(q, 7)
            _cm.container_query_set_group_identifiers(q, ident)
            _cm.container_query_operation_set_part(q, 3)
            _cm.container_query_operation_set_flags(q, fl)
            r = _cm.container_query_get_single_result(q)
            if r:
                pth = _copy_path(r)
                if pth:
                    path = pth.decode()
                    if path.startswith("/var/"):
                        path = "/private" + path
                    return path
        finally:
            _cm.container_query_free(q)
    return None


def _cleanup(caches):
    try:
        if os.path.islink(caches) or os.path.isfile(caches):
            os.unlink(caches)
        elif os.path.isdir(caches):
            shutil.rmtree(caches)
    except OSError:
        pass


def grant_path(path, gid):
    global _CACHES, _APPGROUP, _GROUP_ID
    _load()
    appgroup = resolve_group_container(gid)
    if not appgroup:
        return None
    caches = f"{appgroup}/Library/Caches"
    path = os.path.abspath(path)
    if path.startswith("/var/"):
        path = "/private" + path

    for _name, fl in FLAGS:
        try:
            _cleanup(caches)
            os.makedirs(os.path.dirname(caches), exist_ok=True)
            os.symlink(path, caches)
        except OSError:
            continue

        q = _cm.container_query_create()
        if not q:
            _cleanup(caches)
            continue
        ident = _xpc.xpc_string_create(gid.encode())
        if not ident:
            _cm.container_query_free(q)
            _cleanup(caches)
            continue
        try:
            _cm.container_query_set_class(q, 7)
            _cm.container_query_set_group_identifiers(q, ident)
            _cm.container_query_operation_set_part(q, 3)
            _cm.container_query_operation_set_flags(q, fl)
            r = _cm.container_query_get_single_result(q)
            if not r:
                continue
            tok = _copy_tok(r)
            if not tok:
                continue
            h = _sb.sandbox_extension_consume(tok)
            if h < 0:
                continue
            try:
                fd = os.open(path, os.O_RDONLY)
                os.close(fd)
                _CACHES = caches
                _APPGROUP = appgroup
                _GROUP_ID = gid
                return h
            except OSError:
                _sb.sandbox_extension_release(h)
                continue
        finally:
            _cm.container_query_free(q)
            _cleanup(caches)
    return None


def release(h):
    if h and h >= 0:
        _sb.sandbox_extension_release(h)


def fmt_mode(st):
    m = st.st_mode
    flags = getattr(st, "st_flags", 0)
    return (f"uid={st.st_uid} gid={st.st_gid} "
            f"mode={oct(m & 0o7777)} flags={hex(flags)} size={st.st_size}")


def check_dir_and_files(candidates):
    p(f"\n{'='*65}\n[DIR] {BASE_DIR}\n{'='*65}")
    h_dir = None
    for gid in candidates:
        h_dir = grant_path(BASE_DIR, gid)
        if h_dir is not None:
            p(f"[+] Grant DIR OK với group: {gid} -> {_APPGROUP}")
            break
    if h_dir is None:
        p("[FAIL] Không grant được quyền vào thư mục ConfigurationProfiles.")
        return

    try:
        st = os.stat(BASE_DIR)
        p(f"[STAT] {fmt_mode(st)}")
        p(f"[ACCESS] dir R={os.access(BASE_DIR, os.R_OK)} "
          f"W={os.access(BASE_DIR, os.W_OK)} X={os.access(BASE_DIR, os.X_OK)}")

        probe = os.path.join(BASE_DIR, f".wq_probe_{os.getpid()}")
        try:
            with open(probe, "wb") as f:
                f.write(b"probe")
            p("[PROBE DIR] tạo file probe: OK")
            try:
                os.unlink(probe)
                p("[PROBE DIR] xóa file probe: OK")
            except OSError as e:
                p(f"[PROBE DIR] xóa file probe FAIL: {e}")
        except OSError as e:
            p(f"[PROBE DIR] tạo file probe FAIL: errno={getattr(e, 'errno', '?')} {e}")
    finally:
        release(h_dir)

    for rel in TARGET_FILES:
        fp = os.path.join(BASE_DIR, rel)
        parent = os.path.dirname(fp)
        p(f"\n--- FILE: {rel} ---")

        h_par = None
        for gid in candidates:
            h_par = grant_path(parent, gid)
            if h_par is not None:
                break
        if h_par is None:
            p("  [FAIL] không grant được parent")
            continue
        try:
            if not os.path.exists(fp):
                p("  [STATE] không tồn tại")
                continue
            st = os.stat(fp)
            p(f"  [STAT] {fmt_mode(st)}")
            p(f"  [ACCESS] R={os.access(fp, os.R_OK)} W={os.access(fp, os.W_OK)}")
            try:
                with open(fp, "rb") as f:
                    data = f.read()
                p(f"  [READ] OK ({len(data)} bytes, fmt="
                  f"{'binary' if data.startswith(b'bplist00') else 'xml'})")
            except OSError as e:
                p(f"  [READ] FAIL: errno={getattr(e, 'errno', '?')} {e}")
            try:
                fd = os.open(fp, os.O_RDWR)
                os.close(fd)
                p("  [OPEN RDWR] OK (có quyền ghi file này)")
            except OSError as e:
                p(f"  [OPEN RDWR] FAIL: errno={getattr(e, 'errno', '?')} {e}")
        finally:
            release(h_par)


def check_accounts_dir(candidates):
    p(f"\n{'='*65}\n[ACCOUNTS DIR] {ACCOUNTS_DIR}\n{'='*65}")

    h_dir = None
    for gid in candidates:
        h_dir = grant_path(ACCOUNTS_DIR, gid)
        if h_dir is not None:
            p(f"[+] Grant ACCOUNTS OK với group: {gid} -> {_APPGROUP}")
            break

    if h_dir is None:
        p("[FAIL] Không grant được quyền vào /private/var/mobile/Library/Accounts.")
        p("       (Thường gặp: scope AppGroup không mở tới path này hoặc bị TCC/sandbox chặn)")
        return

    try:
        st = os.stat(ACCOUNTS_DIR)
        p(f"[STAT] dir: {fmt_mode(st)}")
        p(f"[ACCESS] dir R={os.access(ACCOUNTS_DIR, os.R_OK)} "
          f"W={os.access(ACCOUNTS_DIR, os.W_OK)} X={os.access(ACCOUNTS_DIR, os.X_OK)}")

        try:
            entries = sorted(os.listdir(ACCOUNTS_DIR))
        except OSError as e:
            p(f"[!] listdir FAIL: errno={getattr(e, 'errno', '?')} {e}")
            return

        p(f"[LIST] {len(entries)} mục:")
        for name in entries:
            fp = os.path.join(ACCOUNTS_DIR, name)
            try:
                st = os.lstat(fp)
            except OSError as e:
                p(f"  [LSTAT-FAIL] {name}: {e}")
                continue

            kind = "DIR" if stat.S_ISDIR(st.st_mode) else (
                "LINK" if stat.S_ISLNK(st.st_mode) else "FILE"
            )
            p(f"\n  [{kind}] {name}")
            p(f"    [STAT] {fmt_mode(st)}")
            p(f"    [ACCESS] R={os.access(fp, os.R_OK)} "
              f"W={os.access(fp, os.W_OK)} "
              f"X={os.access(fp, os.X_OK) if kind == 'DIR' else False}")

            if kind == "FILE":
                try:
                    with open(fp, "rb") as f:
                        head = f.read(16)
                    magic = "SQLite" if head.startswith(b"SQLite format 3") else (
                        "bplist" if head.startswith(b"bplist00") else (
                            "xml" if head.lstrip().startswith(b"<?xml") else
                            f"bin({head[:4].hex()})"
                        )
                    )
                    p(f"    [HEAD] {magic}")
                except OSError as e:
                    p(f"    [HEAD] FAIL: errno={getattr(e, 'errno', '?')} {e}")

                try:
                    fd = os.open(fp, os.O_RDWR)
                    os.close(fd)
                    p("    [OPEN RDWR] OK (có quyền ghi)")
                except OSError as e:
                    p(f"    [OPEN RDWR] FAIL: errno={getattr(e, 'errno', '?')} {e}")
    finally:
        release(h_dir)


def main():
    detected = detect_appgroups()
    p("=== check_rw_status.py (+ Accounts) ===")
    p(f"uid={os.getuid()} pid={os.getpid()}")
    p(f"detected AppGroups: {detected}")

    if not detected:
        p("[!] Không có AppGroup nào trong entitlement.")
        sys.exit(1)

    check_dir_and_files(detected)
    check_accounts_dir(detected)
    p("\n=== done ===")


if __name__ == "__main__":
    main()