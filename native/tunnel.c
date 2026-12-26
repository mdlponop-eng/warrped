// Warrped per-process socket tunnel.
//
// Injected by WarrpedCLI into processes whose app rule (or ancestor) is via_warp.
// Hooks the IAT entry for connect() in loaded (and later loaded) modules and turns
// TCP connect() calls into HTTP CONNECT requests through Warrped's local apps
// listener (127.0.0.1:<apps port>). The policy file decides whether this process
// should tunnel; when disabled or the local listener is down, connect() goes direct.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef WSAAPI
#define WSAAPI __stdcall
#endif
#ifndef NTAPI
#define NTAPI __stdcall
#endif

typedef int (WSAAPI *connect_fn)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *send_fn)(SOCKET, const char *, int, int);
typedef int (WSAAPI *recv_fn)(SOCKET, char *, int, int);
typedef int (WSAAPI *select_fn)(int, fd_set *, fd_set *, fd_set *, const struct timeval *);
typedef int (WSAAPI *getsockopt_fn)(SOCKET, int, int, char *, int *);

static connect_fn p_connect;
static send_fn p_send;
static recv_fn p_recv;
static select_fn p_select;
static getsockopt_fn p_getsockopt;
static HMODULE g_self;

static CRITICAL_SECTION g_lock;
static CRITICAL_SECTION g_log_lock;
static volatile LONG g_locks_ready;

// Effective state published by reload_policy(): enabled only when the policy
// file says enabled=1, this executable is in the allow list, and the port is sane.
static volatile LONG g_enabled;
static uint16_t g_port;

static wchar_t g_policy_path[MAX_PATH];
static wchar_t g_self_path[MAX_PATH];
static wchar_t g_log_path[MAX_PATH];
static volatile LONG g_log_on;
static volatile LONG g_log_all;
static volatile LONG g_ok_logged;
static volatile LONG g_fallback_logged;
static volatile LONG g_patch_count;

static int WSAAPI hook_connect(SOCKET s, const struct sockaddr *name, int namelen);

// ---------------------------------------------------------------------------
// Logging: low volume only (policy transitions, fallbacks, tunnel failures)
// ---------------------------------------------------------------------------
static void log_line(const char *msg) {
    if (!InterlockedCompareExchange(&g_locks_ready, 0, 0)) return;
    if (!InterlockedCompareExchange(&g_log_on, 0, 0)) return;
    EnterCriticalSection(&g_log_lock);
    if (g_log_on && g_log_path[0]) {
        HANDLE h = CreateFileW(g_log_path, FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            char line[600];
            int n = snprintf(line, sizeof(line), "%lu %s\r\n", (unsigned long)GetCurrentProcessId(), msg);
            if (n > 0) {
                DWORD written = 0;
                DWORD len = (DWORD)(n < (int)sizeof(line) ? n : (int)sizeof(line) - 1);
                WriteFile(h, line, len, &written, NULL);
            }
            CloseHandle(h);
        }
    }
    LeaveCriticalSection(&g_log_lock);
}

// ---------------------------------------------------------------------------
// IAT patching
// ---------------------------------------------------------------------------
#ifdef _WIN64
#define W_SNAP_BY_ORDINAL(x) IMAGE_SNAP_BY_ORDINAL64(x)
#define W_ORDINAL(x) IMAGE_ORDINAL64(x)
#else
#define W_SNAP_BY_ORDINAL(x) IMAGE_SNAP_BY_ORDINAL32(x)
#define W_ORDINAL(x) IMAGE_ORDINAL32(x)
#endif

static void patch_module(HMODULE mod) {
    if (!mod || mod == g_self) return;
    BYTE *base = (BYTE *)mod;
    __try {
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return;
        IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (!dir.VirtualAddress || !dir.Size) return;
        IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)(base + dir.VirtualAddress);
        for (; imp->Name; imp++) {
            const char *dll = (const char *)(base + imp->Name);
            int ws2 = _stricmp(dll, "ws2_32.dll") == 0;
            IMAGE_THUNK_DATA *orig = (IMAGE_THUNK_DATA *)(base + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
            IMAGE_THUNK_DATA *iat = (IMAGE_THUNK_DATA *)(base + imp->FirstThunk);
            for (; orig->u1.Function; orig++, iat++) {
                int hit = 0;
                if (W_SNAP_BY_ORDINAL(orig->u1.Ordinal)) {
                    // ws2_32!connect is export ordinal 4; some binaries (libooklasuite.dll) import by ordinal.
                    if (ws2 && (W_ORDINAL(orig->u1.Ordinal) & 0xFFFF) == 4) hit = 1;
                } else {
                    IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME *)(base + orig->u1.AddressOfData);
                    if (strcmp((const char *)ibn->Name, "connect") == 0) hit = 1;
                }
                if (!hit) continue;
                void *cur = (void *)iat->u1.Function;
                if (cur == (void *)hook_connect) continue;
                DWORD oldp = 0;
                if (VirtualProtect(iat, sizeof(void *), PAGE_READWRITE, &oldp)) {
                    iat->u1.Function = (ULONG_PTR)hook_connect;
                    VirtualProtect(iat, sizeof(void *), oldp, &oldp);
                    InterlockedIncrement(&g_patch_count);
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static void patch_all(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            patch_module(me.hModule);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
}

// LdrDllNotification: patch new modules right when they are loaded, without waiting for the poll.
typedef struct _W_LDR_DLL_LOADED_DATA {
    ULONG Flags;
    PVOID FullDllName;
    PVOID BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
} W_LDR_DLL_LOADED_DATA;

typedef LONG (NTAPI *ldr_register_fn)(ULONG, PVOID, PVOID, PVOID *);

static VOID NTAPI dll_notification(ULONG reason, const W_LDR_DLL_LOADED_DATA *data, PVOID context) {
    (void)context;
    // 1 == LDR_DLL_NOTIFICATION_REASON_LOADED
    if (reason == 1 && data && data->DllBase) patch_module((HMODULE)data->DllBase);
}

static void register_dll_notification(void) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return;
    ldr_register_fn reg = (ldr_register_fn)GetProcAddress(nt, "LdrRegisterDllNotification");
    if (!reg) return;
    PVOID cookie = NULL;
    reg(0, (PVOID)dll_notification, NULL, &cookie);
}

// ---------------------------------------------------------------------------
// Policy file: %LOCALAPPDATA%\Warrped\tunnel.conf (UTF-8 key=value lines)
//   enabled=1
//   port=41001
//   allow=C:\path\app.exe|C:\path\helper.exe
//   log=C:\Users\...\AppData\Local\Warrped\tunnel.log
//   log_all=0
// ---------------------------------------------------------------------------
static void resolve_paths(void) {
    DWORD n = GetEnvironmentVariableW(L"WARPPED_TUNNEL_POLICY", g_policy_path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        wchar_t base[MAX_PATH];
        g_policy_path[0] = 0;
        n = GetEnvironmentVariableW(L"LOCALAPPDATA", base, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            _snwprintf(g_policy_path, MAX_PATH, L"%ls\\Warrped\\tunnel.conf", base);
            g_policy_path[MAX_PATH - 1] = 0;
        }
    }
    DWORD m = GetModuleFileNameW(NULL, g_self_path, MAX_PATH);
    if (m == 0 || m >= MAX_PATH) g_self_path[0] = 0;
}

static int g_stat_valid;
static int g_last_missing = 1;
static FILETIME g_last_write;
static FILETIME g_last_created;
static DWORD g_last_size;

static void reload_policy(int force) {
    if (!g_policy_path[0]) return;
    WIN32_FILE_ATTRIBUTE_DATA fad;
    int exists = GetFileAttributesExW(g_policy_path, GetFileExInfoStandard, &fad) ? 1 : 0;
    if (!force && g_stat_valid && exists == !g_last_missing) {
        if (!exists) return;
        // write_tunnel_conf replaces the file atomically, so creation time + size + mtime
        // all change on every policy update.
        if (fad.ftLastWriteTime.dwLowDateTime == g_last_write.dwLowDateTime &&
            fad.ftLastWriteTime.dwHighDateTime == g_last_write.dwHighDateTime &&
            fad.ftCreationTime.dwLowDateTime == g_last_created.dwLowDateTime &&
            fad.ftCreationTime.dwHighDateTime == g_last_created.dwHighDateTime &&
            fad.nFileSizeLow == g_last_size && fad.nFileSizeHigh == 0) return;
    }
    g_stat_valid = 1;
    g_last_missing = !exists;
    if (exists) {
        g_last_write = fad.ftLastWriteTime;
        g_last_created = fad.ftCreationTime;
        g_last_size = fad.nFileSizeLow;
    }

    int enabled = 0, allowed = 0, log_all = 0;
    unsigned port = 0;
    wchar_t logpath[MAX_PATH];
    logpath[0] = 0;

    if (exists) {
        HANDLE h = CreateFileW(g_policy_path, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            static char bytes[65536];
            static wchar_t wbuf[65536];
            DWORD n = 0;
            if (ReadFile(h, bytes, sizeof(bytes) - 1, &n, NULL) && n > 0) {
                bytes[n] = 0;
                int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes, (int)n, wbuf,
                                               (int)(sizeof(wbuf) / sizeof(wbuf[0]) - 1));
                if (wlen <= 0) {
                    wlen = MultiByteToWideChar(CP_ACP, 0, bytes, (int)n, wbuf,
                                               (int)(sizeof(wbuf) / sizeof(wbuf[0]) - 1));
                }
                if (wlen > 0) {
                    wbuf[wlen] = 0;
                    wchar_t *p = wbuf;
                    while (*p) {
                        wchar_t *line = p;
                        while (*p && *p != L'\n' && *p != L'\r') p++;
                        if (*p) {
                            *p++ = 0;
                            while (*p == L'\n' || *p == L'\r') p++;
                        }
                        if (!*line || *line == L'#') continue;
                        wchar_t *eq = wcschr(line, L'=');
                        if (!eq) continue;
                        *eq = 0;
                        wchar_t *key = line, *val = eq + 1;
                        if (_wcsicmp(key, L"enabled") == 0) {
                            enabled = _wtoi(val) != 0;
                        } else if (_wcsicmp(key, L"port") == 0) {
                            port = (unsigned)_wtoi(val);
                        } else if (_wcsicmp(key, L"log") == 0) {
                            wcsncpy_s(logpath, MAX_PATH, val, _TRUNCATE);
                        } else if (_wcsicmp(key, L"log_all") == 0) {
                            log_all = _wtoi(val) != 0;
                        } else if (_wcsicmp(key, L"allow") == 0) {
                            wchar_t *tok = val;
                            for (;;) {
                                wchar_t *bar = wcschr(tok, L'|');
                                if (bar) *bar = 0;
                                if (*tok && g_self_path[0] && _wcsicmp(tok, g_self_path) == 0) allowed = 1;
                                if (!bar) break;
                                tok = bar + 1;
                            }
                        }
                    }
                }
            }
            CloseHandle(h);
        }
    }

    int eff = (enabled && allowed && port >= 1024 && port <= 65535) ? 1 : 0;

    EnterCriticalSection(&g_log_lock);
    if (logpath[0]) {
        if (wcscmp(logpath, g_log_path) != 0) wcsncpy_s(g_log_path, MAX_PATH, logpath, _TRUNCATE);
    } else {
        g_log_path[0] = 0;
    }
    InterlockedExchange(&g_log_on, g_log_path[0] ? 1 : 0);
    InterlockedExchange(&g_log_all, log_all ? 1 : 0);
    LeaveCriticalSection(&g_log_lock);

    long prev_enabled = InterlockedCompareExchange(&g_enabled, 0, 0);
    unsigned prev_port;
    EnterCriticalSection(&g_lock);
    prev_port = g_port;
    g_port = (uint16_t)((port >= 1024 && port <= 65535) ? port : 0);
    InterlockedExchange(&g_enabled, eff);
    LeaveCriticalSection(&g_lock);

    if (prev_enabled != eff || (eff && prev_port != g_port) || (force && g_log_on)) {
        char line[160];
        snprintf(line, sizeof(line), "policy active=%d allowed=%d enabled=%d port=%u patches=%ld",
                 eff, allowed, enabled, port, InterlockedCompareExchange(&g_patch_count, 0, 0));
        log_line(line);
    }
}

// ---------------------------------------------------------------------------
// connect() hook
// ---------------------------------------------------------------------------
static int is_local_or_unspec(const struct sockaddr *name) {
    if (name->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)name;
        uint32_t h = ntohl(a->sin_addr.s_addr);
        if ((h >> 24) == 127 || h == 0) return 1;            // loopback / unspecified
        if ((h >> 24) == 10) return 1;                        // 10/8
        if ((h >> 20) == 0xAC1) return 1;                     // 172.16/12
        if ((h >> 16) == 0xC0A8) return 1;                    // 192.168/16
        if ((h >> 16) == 0xA9FE) return 1;                    // 169.254/16
        if ((h >> 24) >= 224) return 1;                       // multicast / reserved / broadcast
        return 0;
    }
    if (name->sa_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)name;
        const unsigned char *b = a->sin6_addr.s6_addr;
        static const unsigned char lo[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        if (memcmp(b, lo, 16) == 0) return 1;
        int all_zero = 1;
        for (int i = 0; i < 16; i++) if (b[i]) { all_zero = 0; break; }
        if (all_zero) return 1;
        if ((b[0] & 0xFE) == 0xFC) return 1;                  // fc00::/7 unique local
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return 1;  // fe80::/10 link-local
        if (b[0] == 0xFF) return 1;                           // multicast
        static const unsigned char v4map[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if (memcmp(b, v4map, 12) == 0) {
            uint32_t h = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) | ((uint32_t)b[14] << 8) | b[15];
            if ((h >> 24) == 127 || h == 0) return 1;
            if ((h >> 24) == 10) return 1;
            if ((h >> 20) == 0xAC1) return 1;
            if ((h >> 16) == 0xC0A8) return 1;
            if ((h >> 16) == 0xA9FE) return 1;
            if ((h >> 24) >= 224) return 1;
        }
        return 0;
    }
    return 1;
}

static int format_target(const struct sockaddr *name, char *out, int outsz) {
    char ip[64];
    if (name->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)name;
        if (!InetNtopA(AF_INET, (PVOID)&a->sin_addr, ip, (DWORD)sizeof(ip))) return 0;
        snprintf(out, (size_t)outsz, "%s:%u", ip, (unsigned)ntohs(a->sin_port));
        return 1;
    }
    if (name->sa_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)name;
        if (!InetNtopA(AF_INET6, (PVOID)&a->sin6_addr, ip, (DWORD)sizeof(ip))) return 0;
        snprintf(out, (size_t)outsz, "[%s]:%u", ip, (unsigned)ntohs(a->sin6_port));
        return 1;
    }
    return 0;
}

static int wait_fd(SOCKET s, int for_write, int timeout_ms) {
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(s, &fds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    return p_select(0, for_write ? NULL : &fds, for_write ? &fds : NULL, NULL, &tv);
}

static int send_all(SOCKET s, const char *buf, int len, DWORD deadline) {
    int off = 0;
    while (off < len) {
        int n = p_send(s, buf + off, len - off, 0);
        if (n > 0) { off += n; continue; }
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS || err == WSAEINTR) {
            int left = (int)(deadline - GetTickCount());
            if (left <= 0 || wait_fd(s, 1, left) <= 0) { WSASetLastError(WSAETIMEDOUT); return -1; }
            continue;
        }
        return -1;
    }
    return 0;
}

static int recv_byte(SOCKET s, char *c, DWORD deadline) {
    for (;;) {
        int n = p_recv(s, c, 1, 0);
        if (n == 1) return 0;
        if (n == 0) { WSASetLastError(WSAECONNRESET); return -1; }
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS || err == WSAEINTR) {
            int left = (int)(deadline - GetTickCount());
            if (left <= 0 || wait_fd(s, 0, left) <= 0) { WSASetLastError(WSAETIMEDOUT); return -1; }
            continue;
        }
        return -1;
    }
}

// Connect the (possibly non-blocking) socket to the local listener. Returns 0 or a WSA
// error code. AF_INET6 sockets cannot connect to a sockaddr_in, so they use the listener's
// IPv6 loopback twin [::1]:port (Warrped binds both 127.0.0.1 and ::1 for each listener).
static int connect_local(SOCKET s, int family, unsigned port, DWORD deadline) {
    struct sockaddr_storage up;
    int uplen;
    memset(&up, 0, sizeof(up));
    if (family == AF_INET6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&up;
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons((u_short)port);
        a6->sin6_addr = in6addr_loopback;
        uplen = (int)sizeof(struct sockaddr_in6);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&up;
        a4->sin_family = AF_INET;
        a4->sin_port = htons((u_short)port);
        a4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        uplen = (int)sizeof(struct sockaddr_in);
    }
    int r = p_connect(s, (const struct sockaddr *)&up, uplen);
    if (r == 0) return 0;
    int err = WSAGetLastError();
    if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
        int left = (int)(deadline - GetTickCount());
        if (left > 10000) left = 10000;
        if (left <= 0 || wait_fd(s, 1, left) <= 0) return WSAETIMEDOUT;
        int soerr = 0, sl = sizeof(soerr);
        if (p_getsockopt && p_getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soerr, &sl) == 0 && soerr == 0) return 0;
        return soerr ? soerr : (err ? err : WSAECONNREFUSED);
    }
    return err ? err : WSAECONNREFUSED;
}

static int WSAAPI hook_connect(SOCKET s, const struct sockaddr *name, int namelen) {
    if (!p_connect) {
        WSASetLastError(WSANOTINITIALISED);
        return SOCKET_ERROR;
    }
    if (!InterlockedCompareExchange(&g_locks_ready, 0, 0)) return p_connect(s, name, namelen);
    long enabled = InterlockedCompareExchange(&g_enabled, 0, 0);
    unsigned port = 0;
    if (enabled) {
        EnterCriticalSection(&g_lock);
        port = g_port;
        LeaveCriticalSection(&g_lock);
    }
    if (!enabled || !port || !name || is_local_or_unspec(name)) {
        return p_connect(s, name, namelen);
    }
    if (name->sa_family == AF_INET) {
        if (namelen < (int)sizeof(struct sockaddr_in)) return p_connect(s, name, namelen);
    } else if (name->sa_family == AF_INET6) {
        if (namelen < (int)sizeof(struct sockaddr_in6)) return p_connect(s, name, namelen);
    } else {
        return p_connect(s, name, namelen);
    }
    int type = 0, tl = sizeof(type);
    if (p_getsockopt && p_getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&type, &tl) == 0 && type != SOCK_STREAM) {
        return p_connect(s, name, namelen);
    }
    char target[96];
    if (!format_target(name, target, sizeof(target))) return p_connect(s, name, namelen);

    DWORD deadline = GetTickCount() + 15000;
    int err = connect_local(s, name->sa_family, port, deadline);
    if (err) {
        if (err == WSAECONNREFUSED || err == WSAECONNRESET) {
            // The local Warrped listener is not up (stopped or crashed): keep the app working directly.
            if (InterlockedExchange(&g_fallback_logged, 1) == 0) {
                char line[200];
                snprintf(line, sizeof(line), "local proxy 127.0.0.1:%u unavailable (err=%d), going direct", port, err);
                log_line(line);
            }
            WSASetLastError(err);
            return p_connect(s, name, namelen);
        }
        WSASetLastError(err);
        goto fail;
    }

    {
        char req[256];
        int rl = snprintf(req, sizeof(req), "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target);
        if (rl <= 0 || rl >= (int)sizeof(req) || send_all(s, req, rl, deadline) != 0) goto fail;
    }
    {
        // Read the response header byte by byte so early server bytes are never swallowed.
        char resp[512];
        int got = 0, done = 0;
        while (got < (int)sizeof(resp)) {
            if (recv_byte(s, &resp[got], deadline) != 0) goto fail;
            got++;
            if (got >= 4 && resp[got - 4] == '\r' && resp[got - 3] == '\n' &&
                resp[got - 2] == '\r' && resp[got - 1] == '\n') {
                done = 1;
                break;
            }
        }
        if (!done) {
            WSASetLastError(WSAECONNRESET);
            goto fail;
        }
        int status = -1;
        if (got >= 12 && memcmp(resp, "HTTP/", 5) == 0 && resp[8] == ' ' &&
            resp[9] >= '0' && resp[9] <= '9' && resp[10] >= '0' && resp[10] <= '9' &&
            resp[11] >= '0' && resp[11] <= '9') {
            status = (resp[9] - '0') * 100 + (resp[10] - '0') * 10 + (resp[11] - '0');
        }
        if (status != 200) {
            char line[255];
            WSASetLastError(WSAECONNREFUSED);
            snprintf(line, sizeof(line), "proxy rejected CONNECT %s (status=%d)", target, status);
            log_line(line);
            return SOCKET_ERROR;
        }
    }
    if (InterlockedExchange(&g_ok_logged, 1) == 0 && InterlockedCompareExchange(&g_log_all, 0, 0)) {
        char line[200];
        snprintf(line, sizeof(line), "tunnel active via 127.0.0.1:%u first target=%s", port, target);
        log_line(line);
    }
    return 0;

fail:
    {
        int e = WSAGetLastError();
        if (!e || e == WSAEWOULDBLOCK) {
            e = WSAECONNREFUSED;
            WSASetLastError(e);
        }
        char line[224];
        snprintf(line, sizeof(line), "tunnel failed target=%s err=%d", target, e);
        log_line(line);
        return SOCKET_ERROR;
    }
}

// ---------------------------------------------------------------------------
// Worker thread: resolve policy + winsock, patch loaded modules, then poll
// ---------------------------------------------------------------------------
static DWORD WINAPI worker_thread(LPVOID param) {
    (void)param;
    InitializeCriticalSection(&g_lock);
    InitializeCriticalSection(&g_log_lock);
    InterlockedExchange(&g_locks_ready, 1);
    resolve_paths();
    HMODULE ws2 = LoadLibraryW(L"ws2_32.dll");
    if (ws2) {
        p_connect = (connect_fn)GetProcAddress(ws2, "connect");
        p_send = (send_fn)GetProcAddress(ws2, "send");
        p_recv = (recv_fn)GetProcAddress(ws2, "recv");
        p_select = (select_fn)GetProcAddress(ws2, "select");
        p_getsockopt = (getsockopt_fn)GetProcAddress(ws2, "getsockopt");
    }
    reload_policy(1);
    if (p_connect && p_send && p_recv && p_select && p_getsockopt) {
        register_dll_notification();
        patch_all();
    }
    {
        // Tell the injector that hooks are in place (it waits on this event before
        // resuming a process that was started suspended).
        wchar_t evname[64];
        _snwprintf(evname, 64, L"Local\\WarrpedTunnelReady_%lu", (unsigned long)GetCurrentProcessId());
        evname[63] = 0;
        HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, evname);
        if (ev) {
            SetEvent(ev);
            CloseHandle(ev);
        }
    }
    for (;;) {
        Sleep(400);
        reload_policy(0);
        if (p_connect && p_send && p_recv && p_select) patch_all();
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = hinst;
        DisableThreadLibraryCalls(hinst);
        HANDLE th = CreateThread(NULL, 0, worker_thread, NULL, 0, NULL);
        if (th) CloseHandle(th);
    }
    return TRUE;
}
