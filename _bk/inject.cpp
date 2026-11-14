#define UNICODE
#define _UNICODE
#include <windows.h>
#include <tlhelp32.h>
#include <tchar.h>
#include <thread>
#include <iostream>
#include <print>
#include <chrono>
#include <string>
#include <span>
#include "rva.cpp"

using namespace std::chrono_literals;

static std::uintptr_t GetRemoteProcAddress(const std::wstring &moduleName, const std::string &procName, const DWORD dwPID)
{
    HANDLE hModuleSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, dwPID);
    if (hModuleSnap == INVALID_HANDLE_VALUE)
    {
        std::println("CreateToolhelp32Snapshot (of modules) {}", GetLastError());
        return 0;
    }

    MODULEENTRY32 me32;
    me32.dwSize = sizeof(MODULEENTRY32);

    if (!Module32First(hModuleSnap, &me32))
    {
        std::println("Module32First {}", GetLastError());
        CloseHandle(hModuleSnap);
        return 0;
    }

    do
    {
        if (_wcsicmp(me32.szModule, moduleName.data()) != 0)
        {
            continue;
        }

        std::wcout << std::format(L"Found {} in child process:\n", me32.szModule);
        std::wcout << std::format(L" - file path    = {}\n", me32.szExePath);
        std::println(" - base address = 0x{:08X}", reinterpret_cast<std::uintptr_t>(me32.modBaseAddr));

        auto result = GetExportRva(me32.szExePath, procName);

        std::println("Found {} in child process:", procName);
        std::println(" - rva          = 0x{:08X}", result.rva);
        std::println(" - isForwarder  = {}", result.isForwarder);
        if (result.isForwarder)
        {
            std::println(" - fwdString    = {}", result.forwarderString);
        }

        std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(me32.modBaseAddr) + result.rva;
        std::println(" - Result addr  = 0x{:08X}", addr);

        CloseHandle(hModuleSnap);
        return addr;
    } while (Module32Next(hModuleSnap, &me32));

    CloseHandle(hModuleSnap);
    return 0;
}

static bool RunCodeInRemoteThread(HANDLE hProcess, const std::span<uint8_t> code, DWORD *exitCode)
{
    LPVOID alloc = VirtualAllocEx(hProcess, nullptr, code.size(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!alloc)
    {
        return false;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProcess, alloc, code.data(), code.size(), &written) || written != code.size())
    {
        VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);
        return false;
    }

    DWORD threadId = 0;

    HANDLE hThread = CreateRemoteThread(hProcess, nullptr, 0, (LPTHREAD_START_ROUTINE)alloc, nullptr, 0, &threadId);
    if (!hThread)
    {
        VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);
        return false;
    }

    WaitForSingleObject(hThread, INFINITE);

    GetExitCodeThread(hThread, exitCode);

    std::println("RemoteCode: The thread {} exited with code 0x{:08X}", threadId, *exitCode);

    CloseHandle(hThread);
    VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);
    return true;
}

static std::uint8_t asmRet[] = {
    0xC3 // ret
};

constexpr std::size_t PATCH_OFFSET = 10; // offset of the imm64 right after 0xB8
constexpr std::size_t PATCH_SIZE = 8;    // size of the imm64
static std::uint8_t asmStub[] = {
    0x48, 0x83, 0xEC, 0x28,             // sub rsp,0x28 (shadow space)
    0x31, 0xC9,                         // xor ecx,ecx (NULL)
    0x31, 0xD2,                         // xor edx,edx (FALSE)
    0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, // mov rax, imm64 (pached)
    0xFF, 0xD0,                         // call rax
    0x48, 0x83, 0xC4, 0x28,             // add rsp,0x28
    0xC3                                // ret
};

constexpr std::size_t PATCH_OFFSET_32 = 5; // offset of the imm32 right after 0xB8
constexpr std::size_t PATCH_SIZE_32 = 4;   // size of the imm64
static std::uint8_t asmStub32[] = {
    0x6A, 0x00,       // push 0 (FALSE)
    0x6A, 0x00,       // push 0 (NULL)
    0xB8, 0, 0, 0, 0, // mov eax, imm32 (pached)
    0xFF, 0xD0,       // call eax
    0xC3              // ret
};

static bool EnableCtrlCInChild(HANDLE hProcess, DWORD dwPID)
{
    DWORD exitCode = 0;
    if (!RunCodeInRemoteThread(hProcess, asmRet, &exitCode))
    {
        std::println("Failed to create empty thread to load dlls.");
        return false;
    }

    std::println("Successfully created empty thread to load dlls.");

    uintptr_t addr = GetRemoteProcAddress(L"kernel32.dll", "SetConsoleCtrlHandler", dwPID);

    if (addr == 0)
    {
        std::println("Failed to find SetConsoleCtrlHandler in child process.");
        return false;
    }

    USHORT processMachine = 0;
    USHORT nativeMachine = 0;

    if (!IsWow64Process2(hProcess, &processMachine, &nativeMachine))
    {
        std::println("IsWow64Process2 failed: {}", GetLastError());
        return false;
    }

    std::span<std::uint8_t> asmStubToUse;
    bool isRunningUnderWow64 = processMachine != IMAGE_FILE_MACHINE_UNKNOWN;

    std::println("Child process is {} running under WOW64.", isRunningUnderWow64 ? "" : "not");
    std::println(" - processMachine = 0x{:04X}", processMachine);
    std::println(" - nativeMachine  = 0x{:04X}", nativeMachine);

    if (!isRunningUnderWow64)
    {
        processMachine = nativeMachine;
    }

    if (processMachine == IMAGE_FILE_MACHINE_I386)
    {
        std::println("Child process is 32-bit x86_64.");

        memcpy(&asmStub32[PATCH_OFFSET_32], &addr, PATCH_SIZE_32);
        asmStubToUse = asmStub32;
    }
    else if (processMachine == IMAGE_FILE_MACHINE_AMD64)
    {
        std::println("Child process is 64-bit x86_64.");

        memcpy(&asmStub[PATCH_OFFSET], &addr, PATCH_SIZE);
        asmStubToUse = asmStub;
    }

    if (asmStubToUse.size() == 0)
    {
        std::println("Failed to determine which stub to use.");
        return false;
    }

    // SetConsoleCtrlHandler is successful if the return value is nonzero.
    if (!RunCodeInRemoteThread(hProcess, asmStubToUse, &exitCode) || exitCode == 0)
    {
        std::println("Failed to create thread to enable CTRL+C in child.");
        return false;
    }

    std::println("Successfully enabled CTRL+C in child process.");
    return true;
}

int main()
{
    // wchar_t cmd[] = L"cmd /K \"echo starting ping && ping -t localhost || echo stopped ping && exit\"";
    wchar_t cmd[] = L"C:\\Windows\\syswow64\\PING.EXE -t localhost";

    PROCESS_INFORMATION pi{};

    STARTUPINFO si{};
    si.cb = sizeof(STARTUPINFO);

    if (!CreateProcess(nullptr, cmd, nullptr, nullptr, FALSE,
                       CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED,
                       nullptr, nullptr, &si, &pi))
    {
        std::println(stderr, "CreateProcess failed: {}", GetLastError());
        return 1;
    }
    std::println("[parent] child pid={}", pi.dwProcessId);
    std::this_thread::sleep_for(1s);

    EnableCtrlCInChild(pi.hProcess, pi.dwProcessId);

    std::println("[parent] resuming child");
    std::this_thread::sleep_for(1s);

    ResumeThread(pi.hThread);

    std::this_thread::sleep_for(3s);
    std::println("[parent] sending CTRL_BREAK to group {} (ping prints stats, survives)", pi.dwProcessId);
    GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pi.dwProcessId);

    std::this_thread::sleep_for(3s);
    std::println("[parent] sending CTRL_C to group {} (ping prints stats, terminates)", pi.dwProcessId);
    GenerateConsoleCtrlEvent(CTRL_C_EVENT, pi.dwProcessId);

    if (WaitForSingleObject(pi.hProcess, 3000) == WAIT_TIMEOUT)
    {
        std::println("[parent] child did not exit in time, terminating");
        TerminateProcess(pi.hProcess, 0);
    }

    DWORD ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    std::println("[parent] child exited with code 0x{:x}", ec);

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    std::println("[parent] done");
    return 0;
}
