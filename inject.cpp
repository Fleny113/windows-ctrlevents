#include <windows.h>
#include <tlhelp32.h>
#include <format>
#include <iostream>
#include <string>
#include <span>
#include <filesystem>
#include <fstream>
#include "rva.cpp"

static std::uint8_t asmRet[] = {
    0x31, 0xC0, // xor eax,eax
    0xC3        // ret
};

static std::uint8_t asmRetArm32[] = {
    0x00, 0x20, // movs r0,#0
    0x70, 0x47  // bx lr
};

static std::uint8_t asmRetArm64[] = {
    0x00, 0x00, 0x80, 0xD2, // mov x0,#0
    0xC0, 0x03, 0x5F, 0xD6  // ret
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

constexpr std::size_t PATCH_OFFSET_ARM32 = 12;
constexpr std::size_t PATCH_SIZE_ARM32 = 4;
static std::uint8_t asmStubArm32[] = {
    0x00, 0x20, // movs r0,#0
    0x00, 0x21, // movs r1,#0
    0x01, 0x4A, // ldr r2,[pc,#4]
    0x90, 0x47, // blx r2
    0x70, 0x47, // bx lr
    0x00, 0x00, // padding
    0, 0, 0, 0  // imm32 (patched)
};

constexpr std::size_t PATCH_OFFSET_ARM64 = 12;
static std::uint8_t asmStubArm64[] = {
    0xFD, 0x7B, 0xBF, 0xA9, // stp x29,x30,[sp,#-16]!
    0x00, 0x00, 0x80, 0xD2, // mov x0,#0
    0x01, 0x00, 0x80, 0xD2, // mov x1,#0
    0x02, 0x00, 0x80, 0xD2, // movz x2,#0
    0x02, 0x00, 0xA0, 0xF2, // movk x2,#0,lsl16
    0x02, 0x00, 0xC0, 0xF2, // movk x2,#0,lsl32
    0x02, 0x00, 0xE0, 0xF2, // movk x2,#0,lsl48
    0x40, 0x00, 0x3F, 0xD6, // blr x2
    0xFD, 0x7B, 0xC1, 0xA8, // ldp x29,x30,[sp],#16
    0xC0, 0x03, 0x5F, 0xD6  // ret
};

static void PatchArm64Address(std::uint8_t *stub, uintptr_t address)
{
    for (size_t i = 0; i < 4; ++i)
    {
        std::uint32_t instruction = 0;
        memcpy(&instruction, stub + PATCH_OFFSET_ARM64 + i * 4, sizeof(instruction));

        instruction &= ~(0xFFFFu << 5);
        const std::uint32_t imm16 = static_cast<std::uint32_t>((address >> (i * 16)) & 0xFFFFu);
        instruction |= imm16 << 5;

        memcpy(stub + PATCH_OFFSET_ARM64 + i * 4, &instruction, sizeof(instruction));
    }
}

static std::uintptr_t GetRemoteProcAddress(const std::wstring &moduleName, const std::string &procName, const DWORD dwPID, ExportVariant variant = ExportVariant::First)
{
    HANDLE hModuleSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, dwPID);
    if (hModuleSnap == INVALID_HANDLE_VALUE)
    {
        std::cout << std::format("CreateToolhelp32Snapshot (of modules) {}\n", GetLastError());
        return 0;
    }

    MODULEENTRY32 me32;
    me32.dwSize = sizeof(MODULEENTRY32);

    if (!Module32First(hModuleSnap, &me32))
    {
        std::cout << std::format("Module32First {}\n", GetLastError());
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
        std::cout << std::format(" - base address = 0x{:08X}\n", reinterpret_cast<std::uintptr_t>(me32.modBaseAddr));

        ExportResolveResult result;
        try
        {
            result = GetExportRva(me32.szExePath, procName, variant);
        }
        catch (const std::exception &e)
        {
            std::cout << std::format("Export lookup failed: {}\n", e.what());
            CloseHandle(hModuleSnap);
            return 0;
        }

        std::cout << std::format("Found {} in child process:\n", procName);
        std::cout << std::format(" - rva          = 0x{:08X}\n", result.rva);
        std::cout << std::format(" - isForwarder  = {}\n", result.isForwarder);
        if (result.isForwarder)
        {
            std::cout << std::format(" - fwdString    = {}\n", result.forwarderString);
        }

        std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(me32.modBaseAddr) + result.rva;
        std::cout << std::format(" - Result addr  = 0x{:08X}\n", addr);

        CloseHandle(hModuleSnap);
        return addr;
    } while (Module32Next(hModuleSnap, &me32));

    CloseHandle(hModuleSnap);
    return 0;
}

static USHORT GetExecutableMachine(const std::wstring &path)
{
    std::ifstream file(std::filesystem::path(path), std::ios::binary);
    if (!file)
    {
        return IMAGE_FILE_MACHINE_UNKNOWN;
    }

    IMAGE_DOS_HEADER dos{};
    if (!file.read(reinterpret_cast<char *>(&dos), sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        return IMAGE_FILE_MACHINE_UNKNOWN;
    }

    file.seekg(dos.e_lfanew, std::ios::beg);
    DWORD signature = 0;
    if (!file.read(reinterpret_cast<char *>(&signature), sizeof(signature)) ||
        signature != IMAGE_NT_SIGNATURE)
    {
        return IMAGE_FILE_MACHINE_UNKNOWN;
    }

    IMAGE_FILE_HEADER fileHeader{};
    if (!file.read(reinterpret_cast<char *>(&fileHeader), sizeof(fileHeader)))
    {
        return IMAGE_FILE_MACHINE_UNKNOWN;
    }

    return fileHeader.Machine;
}

static bool RunCodeInRemoteThread(HANDLE hProcess, const std::span<uint8_t> code, DWORD *exitCode, bool armThumb = false)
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

    auto startAddress = armThumb
                            ? reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<uintptr_t>(alloc) | 1)
                            : static_cast<LPTHREAD_START_ROUTINE>(alloc);

    HANDLE hThread = CreateRemoteThread(hProcess, nullptr, 0, startAddress, nullptr, 0, &threadId);
    if (!hThread)
    {
        VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);
        return false;
    }

    DWORD waitResult = WaitForSingleObject(hThread, 2000);
    if (waitResult == WAIT_TIMEOUT)
    {
        std::cout << std::format("RemoteCode: The thread {} did not exit in time.\n", threadId);
        TerminateThread(hThread, 0xFFFFFFFF);
        CloseHandle(hThread);
        VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);
        return false;
    }

    if (waitResult != WAIT_OBJECT_0)
    {
        std::cout << std::format("RemoteCode: WaitForSingleObject failed: {}\n", GetLastError());
        CloseHandle(hThread);
        VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);
        return false;
    }

    if (!GetExitCodeThread(hThread, exitCode))
    {
        std::cout << std::format("RemoteCode: GetExitCodeThread failed: {}\n", GetLastError());
        CloseHandle(hThread);
        VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);
        return false;
    }

    std::cout << std::format("RemoteCode: The thread {} exited with code 0x{:08X}\n", threadId, *exitCode);

    CloseHandle(hThread);
    VirtualFreeEx(hProcess, alloc, 0, MEM_RELEASE);
    return true;
}

static bool EnableCtrlCInChild(HANDLE hProcess, DWORD dwPID, const std::wstring &childPath)
{
    DWORD exitCode = 0;

    USHORT processMachine = 0;
    USHORT nativeMachine = 0;
    if (!IsWow64Process2(hProcess, &processMachine, &nativeMachine))
    {
        std::cout << std::format("IsWow64Process2 failed: {}\n", GetLastError());
        return false;
    }

    bool isRunningUnderWow64 = processMachine != IMAGE_FILE_MACHINE_UNKNOWN;
    std::cout << std::format("Child process is {}running under WOW64.\n", isRunningUnderWow64 ? "" : "not ");
    std::cout << std::format(" - processMachine = 0x{:04X}\n", processMachine);
    std::cout << std::format(" - nativeMachine  = 0x{:04X}\n", nativeMachine);

    processMachine = GetExecutableMachine(childPath);
    if (processMachine == IMAGE_FILE_MACHINE_UNKNOWN)
    {
        if (!isRunningUnderWow64)
        {
            processMachine = nativeMachine;
        }
    }

    std::span<std::uint8_t> stub;
    bool armThumb = processMachine == IMAGE_FILE_MACHINE_ARM ||
                    processMachine == IMAGE_FILE_MACHINE_ARMNT;

    if (processMachine == IMAGE_FILE_MACHINE_ARM ||
        processMachine == IMAGE_FILE_MACHINE_ARMNT)
    {
        stub = asmRetArm32;
    }
    else if (processMachine == IMAGE_FILE_MACHINE_ARM64)
    {
        stub = asmRetArm64;
    }
    else
    {
        stub = asmRet;
    }

    if (!RunCodeInRemoteThread(hProcess, stub, &exitCode, armThumb) || exitCode != 0)
    {
        std::cout << std::format("Failed to create empty thread to load dlls.\n");
        return false;
    }

    std::cout << std::format("Successfully created empty thread to load dlls.\n");

    // An x64 child on an ARM64 host must call the x64 entry point, not the native ARM64 one.
    const ExportVariant variant = (processMachine == IMAGE_FILE_MACHINE_AMD64 && nativeMachine == IMAGE_FILE_MACHINE_ARM64)
                                      ? ExportVariant::HybridX64
                                      : ExportVariant::First;

    uintptr_t addr = GetRemoteProcAddress(L"kernel32.dll", "SetConsoleCtrlHandler", dwPID, variant);

    if (addr == 0)
    {
        std::cout << std::format("Failed to find SetConsoleCtrlHandler in child process.\n");
        return false;
    }

    if (processMachine == IMAGE_FILE_MACHINE_I386)
    {
        std::cout << std::format("Child process is 32-bit x86_64.\n");

        memcpy(&asmStub32[PATCH_OFFSET_32], &addr, PATCH_SIZE_32);
        stub = asmStub32;
    }
    else if (processMachine == IMAGE_FILE_MACHINE_ARM ||
             processMachine == IMAGE_FILE_MACHINE_ARMNT)
    {
        std::cout << std::format("Child process is 32-bit ARM.\n");

        memcpy(&asmStubArm32[PATCH_OFFSET_ARM32], &addr, PATCH_SIZE_ARM32);
        stub = asmStubArm32;
    }
    else if (processMachine == IMAGE_FILE_MACHINE_AMD64)
    {
        std::cout << std::format("Child process is 64-bit x86_64.\n");

        memcpy(&asmStub[PATCH_OFFSET], &addr, PATCH_SIZE);
        stub = asmStub;
    }
    else if (processMachine == IMAGE_FILE_MACHINE_ARM64)
    {
        std::cout << std::format("Child process is 64-bit ARM64.\n");

        PatchArm64Address(asmStubArm64, addr);
        stub = asmStubArm64;
    }
    else
    {
        std::cout << std::format("Failed to determine which stub to use.\n");
        return false;
    }

    // SetConsoleCtrlHandler returns a BOOL, so success is exactly 1.
    // Any other value (e.g. an NTSTATUS such as 0xC000026F) means the stub failed.
    if (!RunCodeInRemoteThread(hProcess, stub, &exitCode, armThumb) || exitCode != 1)
    {
        std::cout << std::format("Failed to create thread to enable CTRL+C in child (exit 0x{:08X}).\n", exitCode);
        return false;
    }

    std::cout << std::format("Successfully enabled CTRL+C in child process.\n");
    return true;
}
