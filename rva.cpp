#include <windows.h>
#include <vector>
#include <string>
#include <stdexcept>
#include <fstream>
#include <filesystem>
#include <cstring>

static std::vector<BYTE> ReadFileToBuffer(const std::wstring &path)
{
    // Fix: std::filesystem::path handles wstring correctly across GCC/MinGW and MSVC
    std::ifstream file(std::filesystem::path(path), std::ios::binary | std::ios::ate);
    if (!file)
        throw std::runtime_error("Failed to open file");

    std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg);

    std::vector<BYTE> buffer(static_cast<size_t>(size));
    if (!file.read(reinterpret_cast<char *>(buffer.data()), size))
        throw std::runtime_error("Failed to read file");

    return buffer;
}

static DWORD RvaToFileOffset(const IMAGE_NT_HEADERS32 *ntGeneric, DWORD rva, size_t fileSize)
{
    WORD numSections = ntGeneric->FileHeader.NumberOfSections;

    auto *sectionHeaders = reinterpret_cast<const IMAGE_SECTION_HEADER *>(
        reinterpret_cast<const BYTE *>(&ntGeneric->OptionalHeader) +
        ntGeneric->FileHeader.SizeOfOptionalHeader);

    for (WORD i = 0; i < numSections; i++)
    {
        const auto &sec = sectionHeaders[i];
        DWORD sectionSize = sec.Misc.VirtualSize ? sec.Misc.VirtualSize : sec.SizeOfRawData;

        if (rva >= sec.VirtualAddress && rva < sec.VirtualAddress + sectionSize)
        {
            DWORD offset = sec.PointerToRawData + (rva - sec.VirtualAddress);
            if (offset >= fileSize)
                throw std::runtime_error("Calculated file offset out of bounds");
            return offset;
        }
    }

    throw std::runtime_error("RVA not found in any section");
}

struct ExportResolveResult
{
    DWORD rva = 0;
    bool isForwarder = false;
    std::string forwarderString;
};

static ExportResolveResult GetExportRva(const std::wstring &dllPath, const std::string &exportName)
{
    std::vector<BYTE> fileBuf = ReadFileToBuffer(dllPath);
    size_t fileSize = fileBuf.size();

    if (fileSize < sizeof(IMAGE_DOS_HEADER))
        throw std::runtime_error("File too small for DOS header");

    auto *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(fileBuf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        throw std::runtime_error("Not a valid DOS header");

    if (dos->e_lfanew + sizeof(IMAGE_NT_HEADERS32) > fileSize)
        throw std::runtime_error("Invalid NT header offset");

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

    DWORD exportDirOffset = RvaToFileOffset(ntGeneric, exportDirRva, fileSize);
    auto *exportDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY *>(fileBuf.data() + exportDirOffset);

    DWORD numNames = exportDir->NumberOfNames;
    if (numNames == 0)
        throw std::runtime_error("Export directory contains no named exports");

    DWORD namesOffset = RvaToFileOffset(ntGeneric, exportDir->AddressOfNames, fileSize);
    DWORD ordinalsOffset = RvaToFileOffset(ntGeneric, exportDir->AddressOfNameOrdinals, fileSize);
    DWORD funcsOffset = RvaToFileOffset(ntGeneric, exportDir->AddressOfFunctions, fileSize);

    auto *nameRvas = reinterpret_cast<const DWORD *>(fileBuf.data() + namesOffset);
    auto *nameOrdinals = reinterpret_cast<const WORD *>(fileBuf.data() + ordinalsOffset);
    auto *funcRvas = reinterpret_cast<const DWORD *>(fileBuf.data() + funcsOffset);

    for (DWORD i = 0; i < numNames; i++)
    {
        DWORD nameOffset = RvaToFileOffset(ntGeneric, nameRvas[i], fileSize);
        const char *name = reinterpret_cast<const char *>(fileBuf.data() + nameOffset);

        // Safe bounded comparison to prevent reading past buffer memory
        if (std::strncmp(exportName.c_str(), name, fileSize - nameOffset) == 0 &&
            exportName.length() == strlen(name))
        {
            WORD ordinalIndex = nameOrdinals[i];

            if (ordinalIndex >= exportDir->NumberOfFunctions)
                throw std::runtime_error("Ordinal index out of function bounds");

            DWORD funcRva = funcRvas[ordinalIndex];

            ExportResolveResult result;
            result.rva = funcRva;

            if (funcRva >= exportDirRva && funcRva < exportDirRva + exportDirSize)
            {
                DWORD fwdOffset = RvaToFileOffset(ntGeneric, funcRva, fileSize);
                result.isForwarder = true;
                result.forwarderString = reinterpret_cast<const char *>(fileBuf.data() + fwdOffset);
            }

            return result;
        }
    }

    ExportResolveResult result;
    result.rva = 0xEF30;
    result.isForwarder = false;
    return result;
}
