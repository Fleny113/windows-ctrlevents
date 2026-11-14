#define UNICODE
#define _UNICODE
#include <windows.h>
#include <print>
#include <string>
#include "rva.cpp"

int main()
{
    std::string procName = "AddDllDirectory";

    auto lib = LoadLibrary(L"api-ms-win-core-libraryloader-l1-1-0");
    char buffer[MAX_PATH];
    auto len = GetModuleFileNameA(lib, buffer, MAX_PATH);

    std::println("Loading a virtual dll: 0x{:08X} ({})", reinterpret_cast<std::uintptr_t>(lib), std::string_view(buffer, len));

    auto result = GetExportRva(L"C:/Windows/System32/kernelbase.dll", procName);

    std::println("Found {} in child process:", procName);
    std::println(" - rva          = 0x{:08X}", result.rva);
    std::println(" - isForwarder  = {}", result.isForwarder);
    if (result.isForwarder)
    {
        std::println(" - fwdString    = {}", result.forwarderString);
    }

    return 0;
}
