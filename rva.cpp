#include <windows.h>
#include <vector>
#include <string>
#include <stdexcept>
#include <fstream>
#include <iostream>
#include <cstring>

// Reads a whole file into a buffer. Simple and fine for kernel32-sized DLLs.
static std::vector<BYTE> ReadFileToBuffer(const std::wstring &path)
{
    std::ifstream file(path.data(), std::ios::binary | std::ios::ate);
    if (!file)
        throw std::runtime_error("Failed to open file");

    std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg);

    std::vector<BYTE> buffer(static_cast<size_t>(size));
    if (!file.read(reinterpret_cast<char *>(buffer.data()), size))
        throw std::runtime_error("Failed to read file");

    return buffer;
}

// Translates an RVA to a file offset within the flat-file buffer,
// by walking the section headers. Needed because on-disk section
// layout (FileAlignment) differs from in-memory layout (SectionAlignment).
static DWORD RvaToFileOffset(const IMAGE_NT_HEADERS32 *ntGeneric, DWORD rva)
{
    WORD numSections = ntGeneric->FileHeader.NumberOfSections;

    // Section headers sit right after the optional header, whose size
    // differs between PE32 and PE32+, so we offset by SizeOfOptionalHeader
    // rather than hardcoding sizeof(IMAGE_OPTIONAL_HEADER32/64).
    auto *sectionHeaders = reinterpret_cast<const IMAGE_SECTION_HEADER *>(
        reinterpret_cast<const BYTE *>(&ntGeneric->OptionalHeader) +
        ntGeneric->FileHeader.SizeOfOptionalHeader);

    for (WORD i = 0; i < numSections; i++)
    {
        const auto &sec = sectionHeaders[i];
        DWORD sectionSize = sec.Misc.VirtualSize ? sec.Misc.VirtualSize : sec.SizeOfRawData;

        if (rva >= sec.VirtualAddress && rva < sec.VirtualAddress + sectionSize)
            return sec.PointerToRawData + (rva - sec.VirtualAddress);
    }

    throw std::runtime_error("RVA not found in any section");
}

struct ExportResolveResult
{
    DWORD rva = 0;
    bool isForwarder = false;
    std::string forwarderString; // e.g. "KERNELBASE.SetConsoleCtrlHandler"
};

// Finds the given export name in the given DLL file and returns its RVA.
// If the export is a forwarder, isForwarder is set and forwarderString
// holds the "TargetDll.TargetExport" string — caller decides how to
// resolve the chain (see note below).
static ExportResolveResult GetExportRva(const std::wstring &dllPath, const std::string &exportName)
{
    std::vector<BYTE> fileBuf = ReadFileToBuffer(dllPath);

    auto *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(fileBuf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        throw std::runtime_error("Not a valid DOS header");

    auto *ntGeneric = reinterpret_cast<const IMAGE_NT_HEADERS32 *>(fileBuf.data() + dos->e_lfanew);
    if (ntGeneric->Signature != IMAGE_NT_SIGNATURE)
        throw std::runtime_error("Not a valid PE signature");

    DWORD exportDirRva = 0;
    DWORD exportDirSize = 0;

    if (ntGeneric->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        auto *nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64 *>(ntGeneric);
        const auto &dir = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        exportDirRva = dir.VirtualAddress;
        exportDirSize = dir.Size;
    }
    else if (ntGeneric->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
    {
        const auto &dir = ntGeneric->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        exportDirRva = dir.VirtualAddress;
        exportDirSize = dir.Size;
    }
    else
    {
        throw std::runtime_error("Unrecognized optional header magic");
    }

    if (exportDirRva == 0)
        throw std::runtime_error("No export table in this DLL");

    DWORD exportDirOffset = RvaToFileOffset(ntGeneric, exportDirRva);
    auto *exportDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY *>(fileBuf.data() + exportDirOffset);

    DWORD numNames = exportDir->NumberOfNames;

    DWORD namesOffset = RvaToFileOffset(ntGeneric, exportDir->AddressOfNames);
    DWORD ordinalsOffset = RvaToFileOffset(ntGeneric, exportDir->AddressOfNameOrdinals);
    DWORD funcsOffset = RvaToFileOffset(ntGeneric, exportDir->AddressOfFunctions);

    auto *nameRvas = reinterpret_cast<const DWORD *>(fileBuf.data() + namesOffset);
    auto *nameOrdinals = reinterpret_cast<const WORD *>(fileBuf.data() + ordinalsOffset);
    auto *funcRvas = reinterpret_cast<const DWORD *>(fileBuf.data() + funcsOffset);

    // Diagnostic: raw export address table (EAT) slots for the two SetConsoleCtrlHandler ordinals.
    std::cout << "[eat] Base=" << exportDir->Base
              << " NumberOfFunctions=" << exportDir->NumberOfFunctions
              << " AddressOfFunctions=0x" << std::hex << exportDir->AddressOfFunctions << std::dec << "\n";
    for (DWORD ord : {1332u, 1599u})
    {
        if (ord < exportDir->Base || ord - exportDir->Base >= exportDir->NumberOfFunctions)
        {
            std::cout << "[eat] ordinal " << ord << " is out of range\n";
            continue;
        }
        const DWORD idx = ord - exportDir->Base;
        const DWORD slotRva = exportDir->AddressOfFunctions + idx * 4;
        const DWORD slotOff = RvaToFileOffset(ntGeneric, slotRva);
        DWORD raw = 0;
        std::memcpy(&raw, fileBuf.data() + slotOff, sizeof(raw));
        std::cout << "[eat] ordinal " << ord << " index " << idx
                  << std::hex << " slotRva=0x" << slotRva << " raw=0x" << raw << std::dec << "\n";
    }

    for (DWORD i = 0; i < numNames; i++)
    {
        DWORD nameOffset = RvaToFileOffset(ntGeneric, nameRvas[i]);
        const char *name = reinterpret_cast<const char *>(fileBuf.data() + nameOffset);

        if (strcmp(exportName.c_str(), name) == 0)
        {
            WORD ordinalIndex = nameOrdinals[i]; // index into AddressOfFunctions, NOT the public ordinal
            DWORD funcRva = funcRvas[ordinalIndex];

            ExportResolveResult result;
            result.rva = funcRva;

            // Forwarder detection: if the "function RVA" actually points
            // inside the export directory's own RVA range, it's not code,
            // it's an ASCII "TargetDll.TargetExport" string.
            if (funcRva >= exportDirRva && funcRva < exportDirRva + exportDirSize)
            {
                DWORD fwdOffset = RvaToFileOffset(ntGeneric, funcRva);
                result.isForwarder = true;
                result.forwarderString = reinterpret_cast<const char *>(fileBuf.data() + fwdOffset);
            }

            std::cout << "Export found: " << exportName << ", RVA: 0x" << std::hex << result.rva;
            if (result.isForwarder)
                std::cout << ", Forwarder: " << result.forwarderString;
            std::cout << std::endl;

            return result;
        }
    }

    throw std::runtime_error("Export not found: " + exportName);
}
