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
    WORD ordinalIndex = 0;
};

enum class ExportVariant
{
    // First match in the name table (the native entry point on ARM64X DLLs).
    First,
    // ARM64X (hybrid) DLLs list the same name twice: the native ARM64 entry and
    // the x64 entry. The x64 entry is the one with the larger ordinal.
    HybridX64,
};

static ExportResolveResult GetExportRva(const std::wstring &dllPath, const std::string &exportName, ExportVariant variant = ExportVariant::First)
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

    std::vector<ExportResolveResult> matches;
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
            result.ordinalIndex = ordinalIndex;

            if (funcRva >= exportDirRva && funcRva < exportDirRva + exportDirSize)
            {
                DWORD fwdOffset = RvaToFileOffset(ntGeneric, funcRva, fileSize);
                result.isForwarder = true;
                result.forwarderString = reinterpret_cast<const char *>(fileBuf.data() + fwdOffset);
            }

            matches.push_back(result);
        }
    }

    if (matches.empty())
        throw std::runtime_error("Export not found: " + exportName);

    std::cout << std::format("[exports] {} matches for {} (variant {})\n", matches.size(), exportName, variant == ExportVariant::HybridX64 ? "HybridX64" : "First");
    for (const auto &m : matches)
    {
        std::cout << std::format("[exports]   ordinalIndex={} rva=0x{:08X}\n", m.ordinalIndex, m.rva);
    }

    if (variant == ExportVariant::HybridX64)
    {
        // Diagnostic: dump the hybrid x64 code range -> entry point table.
        // Offset and count come from `dumpbin /loadconfig` on KERNEL32.DLL.
        const DWORD tableRva = 0x00162000;
        const DWORD tableCount = 0x4BF;
        const DWORD tableOff = RvaToFileOffset(ntGeneric, tableRva, fileSize);
        size_t dwords = static_cast<size_t>(tableCount) * 8;

        const size_t availDwords = (fileSize - tableOff) / 4;
        if (dwords > availDwords)
            dwords = availDwords;
        std::cout << std::format("[hybrid] table file offset 0x{:08X}, dwords read {}\n", tableOff, dwords);

        auto dwordAt = [&](size_t idx)
        {
            DWORD v = 0;
            std::memcpy(&v, fileBuf.data() + tableOff + idx * 4, sizeof(v));
            return v;
        };
        for (size_t i = 0; i < dwords; i++)
        {
            const DWORD v = dwordAt(i);
            if (v == 0x000702B0 || v == 0x000F4C30)
            {
                std::cout << std::format("[hybrid] hit at dword {}: 0x{:08X}\n", i, v);
                const size_t from = i >= 6 ? i - 6 : 0;
                for (size_t j = from; j < i + 7 && j < dwords; j++)
                    std::cout << std::format("[hybrid]   [{}] = 0x{:08X}\n", j, dwordAt(j));
            }
        }
        std::cout << "[hybrid] first 24 dwords:\n";
        for (size_t j = 0; j < 24 && j < dwords; j++)
            std::cout << std::format("[hybrid]   [{}] = 0x{:08X}\n", j, dwordAt(j));
    }

    if (variant == ExportVariant::First || matches.size() == 1)
        return matches.front();

    if (matches.size() == 2)
    {
        // The x64 entry point is the one with the larger ordinal.
        return matches[0].ordinalIndex > matches[1].ordinalIndex ? matches[0] : matches[1];
    }

    throw std::runtime_error("Unexpected number of hybrid exports named " + exportName);
}
