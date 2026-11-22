#include <windows.h>
#include <cstdio>

int main()
{
    HMODULE k = GetModuleHandleW(L"kernel32.dll");
    FARPROC p = GetProcAddress(k, "SetConsoleCtrlHandler");
    std::printf("kernel32 base = 0x%llX\n", (unsigned long long)(uintptr_t)k);
    std::printf("SetConsoleCtrlHandler = 0x%llX\n", (unsigned long long)(uintptr_t)p);
    std::printf("rva = 0x%llX\n", (unsigned long long)((uintptr_t)p - (uintptr_t)k));
    return 0;
}
