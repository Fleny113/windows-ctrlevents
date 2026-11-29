#include <windows.h>
#include <tlhelp32.h>
#include <format>
#include <iostream>
#include <string>
#include <span>
#include <filesystem>
#include <fstream>
#include <cstddef>
#include <cstring>
#include <vector>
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

static bool ReadRemote(HANDLE hProcess, std::uintptr_t address, void *buffer, std::size_t size)
{
    SIZE_T read = 0;
    return ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(address), buffer, size, &read) && read == size;
}

// Finds a module loaded in the child by name, filling in its entry (base address and path).
static bool FindRemoteModule(const DWORD dwPID, const std::wstring &moduleName, MODULEENTRY32W &found)
{
    HANDLE hModuleSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, dwPID);
    if (hModuleSnap == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    MODULEENTRY32W me32{};
    me32.dwSize = sizeof(MODULEENTRY32W);

    bool matched = false;
    if (Module32FirstW(hModuleSnap, &me32))
    {
        do
        {
            if (_wcsicmp(me32.szModule, moduleName.c_str()) == 0)
            {
                found = me32;
                matched = true;
                break;
            }
        } while (Module32NextW(hModuleSnap, &me32));
    }

    CloseHandle(hModuleSnap);
    return matched;
}

// Reads an export's RVA from the child's own, already-loaded copy of the module.
// The loader has applied the view-specific (x64 / ARM64EC / ARM64) relocations by now,
// so this gives the address the child actually uses, without reimplementing CHPE/ARM64X.
static bool ResolveExportFromMemory(HANDLE hProcess, std::uintptr_t moduleBase, const std::string &procName, std::uint32_t &rvaOut)
{
    IMAGE_DOS_HEADER dos{};
    if (!ReadRemote(hProcess, moduleBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        std::cout << "Child module has no valid DOS header.\n";
        return false;
    }

    const std::uintptr_t ntAddr = moduleBase + dos.e_lfanew;
    DWORD signature = 0;
    IMAGE_FILE_HEADER fileHeader{};
    if (!ReadRemote(hProcess, ntAddr, &signature, sizeof(signature)) || signature != IMAGE_NT_SIGNATURE ||
        !ReadRemote(hProcess, ntAddr + sizeof(DWORD), &fileHeader, sizeof(fileHeader)))
    {
        std::cout << "Child module has no valid NT header.\n";
        return false;
    }

    // PE32 (i386 WOW64 child) and PE32+ (x64 / ARM64 child) place DataDirectory at different offsets.
    const std::uintptr_t optAddr = ntAddr + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    WORD magic = 0;
    if (!ReadRemote(hProcess, optAddr, &magic, sizeof(magic)))
    {
        std::cout << "Could not read optional header magic.\n";
        return false;
    }
    const std::size_t ddOffset = (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
                                     ? offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory)
                                     : offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory);

    IMAGE_DATA_DIRECTORY exportDir{};
    const std::uintptr_t exportDirAddr = optAddr + ddOffset + IMAGE_DIRECTORY_ENTRY_EXPORT * sizeof(IMAGE_DATA_DIRECTORY);
    if (!ReadRemote(hProcess, exportDirAddr, &exportDir, sizeof(exportDir)) ||
        exportDir.VirtualAddress == 0 || exportDir.Size < sizeof(IMAGE_EXPORT_DIRECTORY))
    {
        std::cout << "Child module has no export directory.\n";
        return false;
    }

    // One read of the whole export directory. The export tables and name strings live inside it.
    std::vector<std::uint8_t> block(exportDir.Size);
    if (!ReadRemote(hProcess, moduleBase + exportDir.VirtualAddress, block.data(), block.size()))
    {
        std::cout << "Could not read child export directory.\n";
        return false;
    }

    const DWORD blockRva = exportDir.VirtualAddress;
    auto atRva = [&](DWORD rva, std::size_t size) -> const std::uint8_t *
    {
        if (rva < blockRva || rva - blockRva > block.size() || size > block.size() - (rva - blockRva))
        {
            return nullptr;
        }
        return block.data() + (rva - blockRva);
    };

    const auto *ed = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY *>(block.data());
    if (ed->NumberOfNames == 0)
    {
        std::cout << "Child module exports no names.\n";
        return false;
    }

    const auto *nameRvas = reinterpret_cast<const DWORD *>(atRva(ed->AddressOfNames, ed->NumberOfNames * sizeof(DWORD)));
    const auto *nameOrdinals = reinterpret_cast<const WORD *>(atRva(ed->AddressOfNameOrdinals, ed->NumberOfNames * sizeof(WORD)));
    const auto *functionRvas = reinterpret_cast<const DWORD *>(atRva(ed->AddressOfFunctions, ed->NumberOfFunctions * sizeof(DWORD)));
    if (!nameRvas || !nameOrdinals || !functionRvas)
    {
        std::cout << "Child export tables point outside the export directory.\n";
        return false;
    }

    for (DWORD i = 0; i < ed->NumberOfNames; i++)
    {
        const std::size_t nameOffset = nameRvas[i] - blockRva;
        const char *name = reinterpret_cast<const char *>(atRva(nameRvas[i], 1));
        if (!name)
        {
            continue;
        }

        // Make sure the name is NUL-terminated inside the block before comparing.
        const std::size_t avail = block.size() - nameOffset;
        const void *nul = memchr(name, 0, avail);
        if (!nul)
        {
            continue;
        }
        const std::size_t len = static_cast<const char *>(nul) - name;
        if (procName.size() != len || memcmp(name, procName.data(), len) != 0)
        {
            continue;
        }

        const WORD index = nameOrdinals[i];
        if (index >= ed->NumberOfFunctions)
        {
            std::cout << "Name ordinal out of range.\n";
            return false;
        }

        const DWORD functionRva = functionRvas[index];
        if (functionRva >= blockRva && functionRva - blockRva < block.size())
        {
            std::cout << "Export is a forwarder, which is not handled.\n";
            return false;
        }

        std::cout << std::format(" - ordinal      = {}\n", index + ed->Base);
        std::cout << std::format(" - eat slot raw = 0x{:08X} (read from child memory)\n", functionRva);
        rvaOut = functionRva;
        return true;
    }

    std::cout << std::format("{} not found in child module's export names.\n", procName);
    return false;
}

static std::uintptr_t GetRemoteProcAddress(HANDLE hProcess, const std::wstring &moduleName, const std::string &procName, const DWORD dwPID)
{
    // The module may not be visible in the snapshot the instant the child starts, so retry briefly.
    MODULEENTRY32W me32{};
    const ULONGLONG deadline = GetTickCount64() + 2000;
    while (!FindRemoteModule(dwPID, moduleName, me32))
    {
        if (GetTickCount64() >= deadline)
        {
            std::wcout << std::format(L"{} is not loaded in child process.\n", moduleName);
            return 0;
        }
        Sleep(10);
    }

    const auto moduleBase = reinterpret_cast<std::uintptr_t>(me32.modBaseAddr);
    std::wcout << std::format(L"Found {} in child process:\n", me32.szModule);
    std::wcout << std::format(L" - file path    = {}\n", me32.szExePath);
    std::cout << std::format(" - base address = 0x{:08X}\n", moduleBase);

    std::uint32_t rva = 0;
    if (!ResolveExportFromMemory(hProcess, moduleBase, procName, rva))
    {
        std::cout << std::format("Export lookup failed for {}.\n", procName);
        return 0;
    }

    std::cout << std::format("Found {} in child process:\n", procName);
    std::cout << std::format(" - rva          = 0x{:08X}\n", rva);

    const std::uintptr_t addr = moduleBase + rva;
    std::cout << std::format(" - Result addr  = 0x{:08X}\n", addr);
    return addr;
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
    uintptr_t addr = GetRemoteProcAddress(hProcess, L"kernel32.dll", "SetConsoleCtrlHandler", dwPID);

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
