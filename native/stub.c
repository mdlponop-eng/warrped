// Warrped entry-point bootstrap stub (x64 / x86).
//
// The injector overwrites the first bytes of a freshly created, still suspended
// process's EXE entry point with a jump to this stub and passes a pointer to
// StubParams. When the Windows loader finishes initializing the process and jumps
// to the entry point, the stub walks the PEB module list, finds kernelbase.dll,
// loads warrped_tunnel_<arch>.dll via LoadLibraryW, waits until the tunnel DLL has
// patched the IAT (named ready event), restores the original entry bytes and page
// protection, and finally calls the real entry point.
//
// Compiled as plain position-independent code: no CRT, no globals, no string
// literals. Every pointer comes from StubParams, so the injector copies the raw
// .text section into the target process as-is (zero base relocations expected).

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <intrin.h>

typedef void *(__stdcall *load_lib_fn)(const wchar_t *path);
typedef void *(__stdcall *open_event_fn)(unsigned long access, int inherit, const wchar_t *name);
typedef unsigned long (__stdcall *wait_fn)(void *handle, unsigned long ms);
typedef int (__stdcall *vprotect_fn)(void *addr, unsigned long size, unsigned long prot,
                                     unsigned long *old);
typedef int (__stdcall *entry_fn)(void);

// StubParams layout must match native/stub_params.py (x64: 96 bytes, x86: 64 bytes).
typedef struct StubParams {
    void *entry;
    const wchar_t *dll_path;
    const wchar_t *kernelbase_name;
    const char *load_library_name;
    const char *open_event_name;
    const char *wait_name;
    const char *vprotect_name;
    const wchar_t *event_name;
    unsigned long protect;
    unsigned long len;
    unsigned char original[24];
} StubParams;

#ifdef _WIN64
#define STUB_CALL
#else
#define STUB_CALL __stdcall
#endif

static int ascii_ieq(const char *a, const char *b) {
    for (;; a++, b++) {
        unsigned int ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
        if (!ca) return 1;
    }
}

static void *find_export(void *base, const char *name) {
    if (!base || !name) return 0;
    unsigned char *b = (unsigned char *)base;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || !dir.Size) return 0;
    IMAGE_EXPORT_DIRECTORY *exp = (IMAGE_EXPORT_DIRECTORY *)(b + dir.VirtualAddress);
    DWORD *names = (DWORD *)(b + exp->AddressOfNames);
    WORD *ords = (WORD *)(b + exp->AddressOfNameOrdinals);
    DWORD *funcs = (DWORD *)(b + exp->AddressOfFunctions);
    DWORD count = exp->NumberOfNames;
    DWORD i;
    for (i = 0; i < count; i++) {
        const char *en = (const char *)(b + names[i]);
        if (ascii_ieq(en, name)) {
            DWORD rva = funcs[ords[i]];
            if (!rva) return 0;
            if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) return 0;
            return b + rva;
        }
    }
    return 0;
}

static int module_name_is(const UNICODE_STRING *full, const wchar_t *name) {
    const wchar_t *p;
    unsigned int len, start = 0, nl = 0, i;
    if (!full || !full->Buffer || !full->Length || !name) return 0;
    p = full->Buffer;
    len = (unsigned int)full->Length / sizeof(wchar_t);
    for (i = 0; i < len; i++) {
        if (p[i] == L'\\' || p[i] == L'/') start = i + 1;
    }
    while (name[nl]) nl++;
    if (len - start != nl) return 0;
    for (i = 0; i < nl; i++) {
        wchar_t ca = p[start + i], cb = name[i];
        if (ca >= L'A' && ca <= L'Z') ca = (wchar_t)(ca + 32);
        if (cb >= L'A' && cb <= L'Z') cb = (wchar_t)(cb + 32);
        if (ca != cb) return 0;
    }
    return 1;
}

static void *find_loaded_module(const wchar_t *name) {
#ifdef _WIN64
    PEB *peb = (PEB *)__readgsqword(0x60);
#else
    PEB *peb = (PEB *)__readfsdword(0x30);
#endif
    LIST_ENTRY *head, *cur;
    if (!peb || !peb->Ldr) return 0;
    head = &peb->Ldr->InMemoryOrderModuleList;
    cur = head->Flink;
    while (cur && cur != head) {
        LDR_DATA_TABLE_ENTRY *entry = CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY,
                                                        InMemoryOrderLinks);
        if (entry->DllBase && module_name_is(&entry->FullDllName, name)) return entry->DllBase;
        cur = cur->Flink;
    }
    return 0;
}

__declspec(noinline) int STUB_CALL stub(StubParams *p) {
    void *kbase, *ev;
    load_lib_fn load_lib;
    open_event_fn open_event;
    wait_fn wait;
    vprotect_fn vprotect;
    if (!p) return 0;
    kbase = find_loaded_module(p->kernelbase_name);
    load_lib = (load_lib_fn)find_export(kbase, p->load_library_name);
    open_event = (open_event_fn)find_export(kbase, p->open_event_name);
    wait = (wait_fn)find_export(kbase, p->wait_name);
    vprotect = (vprotect_fn)find_export(kbase, p->vprotect_name);

    if (load_lib && p->dll_path) {
        void *mod = load_lib(p->dll_path);
        if (mod && open_event && wait && p->event_name) {
            ev = open_event(0x00100000UL, 0, p->event_name);  // SYNCHRONIZE
            if (ev) wait(ev, 4000);
        }
    }
    {
        volatile unsigned char *dst = (volatile unsigned char *)p->entry;
        unsigned long i, n = p->len;
        if (n > (unsigned long)sizeof(p->original)) n = (unsigned long)sizeof(p->original);
        for (i = 0; i < n; i++) dst[i] = p->original[i];
    }
    if (vprotect && p->entry) {
        unsigned long old = 0;
        vprotect(p->entry, p->len, p->protect, &old);
    }
    if (!p->entry) return 0;
    return ((entry_fn)p->entry)();
}
