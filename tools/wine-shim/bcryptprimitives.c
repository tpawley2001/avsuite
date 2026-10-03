/*
 * bcryptprimitives.dll shim for Wine 6.x.
 *
 * Go 1.24+ resolves ProcessPrng from bcryptprimitives.dll during runtime
 * startup. That DLL is a Windows 10 addition and Wine 6.0.3 does not ship it,
 * so any modern Go binary dies with "bcryptprimitives.dll not found" before
 * main() runs.
 *
 * This shim only supplies the missing OS entry point: it forwards ProcessPrng
 * to the system CSPRNG that Wine does provide. Real Windows 10 and 11 have the
 * genuine DLL, so this file is never used outside the test environment.
 *
 * Build:
 *   x86_64-w64-mingw32-gcc -shared -O2 -o bcryptprimitives.dll bcryptprimitives.c
 */
#include <windows.h>
#include <stddef.h>

typedef BOOLEAN(WINAPI *RtlGenRandomFn)(PVOID, ULONG);

__declspec(dllexport) BOOL ProcessPrng(unsigned char *pbData, size_t cbData)
{
    static RtlGenRandomFn fn = NULL;
    if (fn == NULL) {
        HMODULE adv = LoadLibraryA("advapi32.dll");
        if (adv == NULL)
            return FALSE;
        fn = (RtlGenRandomFn)GetProcAddress(adv, "SystemFunction036");
        if (fn == NULL)
            return FALSE;
    }
    if (cbData > 0xFFFFFFFFu)
        return FALSE;
    return fn(pbData, (ULONG)cbData) ? TRUE : FALSE;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst;
    (void)reason;
    (void)reserved;
    return TRUE;
}
