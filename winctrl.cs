#:package Microsoft.Windows.CsWin32@*
#:property CsWin32RunAsBuildTask=true

using System.Buffers.Binary;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Diagnostics.Debug;
using Windows.Win32.System.Diagnostics.ToolHelp;
using Windows.Win32.System.Memory;
using Windows.Win32.System.SystemInformation;
using Windows.Win32.System.SystemServices;
using Windows.Win32.System.Threading;

if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("This program is only supported on Windows.");
    return -1;
}

var utf8EncodingWithoutBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

var psi = new ProcessStartInfo
{
    FileName = args[0],
    // StartDetached = true,
    StartSuspended = true,
    CreateNewProcessGroup = true,
    // CreateNoWindow = true,
    RedirectStandardOutput = true,
    RedirectStandardError = true,
    RedirectStandardInput = true,
    StandardOutputEncoding = utf8EncodingWithoutBom,
    StandardErrorEncoding = utf8EncodingWithoutBom,
    StandardInputEncoding = utf8EncodingWithoutBom,
};

for (int i = 1; i < args.Length; i++)
{
    psi.ArgumentList.Add(args[i]);
}

using var process = Process.Start(psi);

if (process is null)
{
    Console.Error.WriteLine("Failed to start process.");
    return -1;
}

Console.WriteLine($"Started process with PID: {process.Id}");

process.EnableRaisingEvents = true;

process.BeginErrorReadLine();
process.BeginOutputReadLine();

process.Exited += (sender, e) =>
{
    Console.WriteLine($"Process exited with code: 0x{process.ExitCode:X}");
};
process.OutputDataReceived += (sender, e) =>
{
    if (e.Data is not null)
    {
        Console.WriteLine($"[stdout] {e.Data}");
    }
};
process.ErrorDataReceived += (sender, e) =>
{
    if (e.Data is not null)
    {
        Console.WriteLine($"[stderr] {e.Data}");
    }
};

if (!EnableCtrlCHandling(process))
{
    Console.WriteLine("Failed to enable Ctrl+C handling.");
    process.Kill();
    return -1;
}

process.SafeHandle.Resume();

await Task.Delay(3000);

if (!PInvoke.GenerateConsoleCtrlEvent(PInvoke.CTRL_BREAK_EVENT, (uint)process.Id))
{
    Console.WriteLine($"Failed to send CTRL_BREAK_EVENT: {Marshal.GetLastWin32Error()}");
}

await Task.Delay(3000);

if (!PInvoke.GenerateConsoleCtrlEvent(PInvoke.CTRL_C_EVENT, (uint)process.Id))
{
    Console.WriteLine($"Failed to send CTRL_C_EVENT: {Marshal.GetLastWin32Error()}");
}

var exit = process.SafeHandle.WaitForExitOrKillOnTimeout(TimeSpan.FromSeconds(3));
Console.WriteLine($"Process exited with code: 0x{exit.ExitCode:X} (Canceled: {exit.Canceled})");

return exit.Canceled || exit.ExitCode != NTSTATUS.STATUS_CONTROL_C_EXIT ? -1 : 0;

static bool EnableCtrlCHandling(Process process)
{
    Debug.Assert(OperatingSystem.IsWindowsVersionAtLeast(8));

    PROCESS_MACHINE_INFORMATION info = new();

    if (!PInvoke.GetProcessInformation(process.SafeHandle, PROCESS_INFORMATION_CLASS.ProcessMachineTypeInfo, MemoryMarshal.AsBytes(new Span<PROCESS_MACHINE_INFORMATION>(ref info))))
    {
        Console.WriteLine($"Failed to get process information: {Marshal.GetLastWin32Error()}");
        return false;
    }

    var processMachineType = info.ProcessMachine;
    Console.WriteLine($"Process machine type: 0x{processMachineType:04X}");

    Span<byte> returnStub = processMachineType switch
    {
        IMAGE_FILE_MACHINE.IMAGE_FILE_MACHINE_AMD64 => Stubs.x86_64Return,
        IMAGE_FILE_MACHINE.IMAGE_FILE_MACHINE_I386 => Stubs.x86_64Return,
        IMAGE_FILE_MACHINE.IMAGE_FILE_MACHINE_ARM64 => Stubs.arm64Return,
        _ => throw new NotSupportedException($"Unsupported process machine type: {processMachineType:X}"),
    };

    if (!RunCodeInRemoteThread(process, returnStub, out var exitCode) || exitCode != 0)
    {
        Console.WriteLine($"Failed to run code in remote thread: {Marshal.GetLastWin32Error()}");
        return false;
    }
    Console.WriteLine($"Successfully run the empty thread (exit code: 0x{exitCode:08X})");

    if (!GetRemoteProcedureAddress(process, "kernel32.dll", "SetConsoleCtrlHandler", out var procedureAddress))
    {
        Console.WriteLine($"Failed to get remote procedure address: {Marshal.GetLastWin32Error()}");
        return false;
    }

    PatchableStub stub = processMachineType switch
    {
        IMAGE_FILE_MACHINE.IMAGE_FILE_MACHINE_AMD64 => Stubs.x64Stub,
        IMAGE_FILE_MACHINE.IMAGE_FILE_MACHINE_I386 => Stubs.x86Stub,
        IMAGE_FILE_MACHINE.IMAGE_FILE_MACHINE_ARM64 => Stubs.arm64Stub,
        _ => throw new NotSupportedException($"Unsupported process machine type: {processMachineType:X}"),
    };
    Span<byte> patchedStub;
    unsafe
    {
        patchedStub = stub.Patch(procedureAddress.Value.ToPointer());
    }

    Console.WriteLine($"Patched stub: {BitConverter.ToString(patchedStub.ToArray())}");

    // SetConsoleCtrlHandler returns a BOOL, so success is exactly 1.
    if (!RunCodeInRemoteThread(process, patchedStub, out exitCode) || exitCode != 1)
    {
        Console.WriteLine($"Failed to run code in remote thread: {Marshal.GetLastWin32Error()}");
        return false;
    }
    Console.WriteLine($"Successfully run Ctrl-C thread (exit code: 0x{exitCode:08X})");

    return true;
}

static bool GetRemoteProcedureAddress(Process process, string moduleName, string procedureName, [NotNullWhen(true)] out UIntPtr? address)
{
    MODULEENTRY32W? moduleEntry;
    var start = Stopwatch.GetTimestamp();
    while (!TryFindRemoteModule((uint)process.Id, moduleName, out moduleEntry))
    {
        if (Stopwatch.GetElapsedTime(start) > TimeSpan.FromSeconds(1))
        {
            address = null;
            return false;
        }
        Thread.Sleep(10);
    }

    UIntPtr moduleBase;
    unsafe
    {
        moduleBase = new UIntPtr(moduleEntry.Value.modBaseAddr);
    }

    Console.WriteLine($"Found module {moduleName} at address 0x{moduleBase.ToUInt64():X} from {moduleEntry.Value.szModule} after {Stopwatch.GetElapsedTime(start).TotalSeconds:F2}s");

    if (!ResolveExportFromProcessMemory(process, moduleBase, procedureName, out var rva))
    {
        Console.WriteLine($"Failed to resolve export {procedureName} from module {moduleName}");
        address = null;
        return false;
    }

    address = moduleBase + rva;
    Console.WriteLine($"Resolved export {procedureName} from module {moduleName} at address 0x{address.Value.ToUInt64():X} with RVA 0x{rva:X}");
    return true;
}

static unsafe bool ResolveExportFromProcessMemory(Process process, nuint moduleBase, string procedureName, out uint rva)
{
    rva = 0;

    if (!ReadRemote(process.SafeHandle, moduleBase, out IMAGE_DOS_HEADER dos) || dos.e_magic != PInvoke.IMAGE_DOS_SIGNATURE)
        return false;

    nuint ntAddr = moduleBase + (nuint)dos.e_lfanew;

    if (!ReadRemote(process.SafeHandle, ntAddr, out uint signature) || signature != PInvoke.IMAGE_NT_SIGNATURE || !ReadRemote(process.SafeHandle, ntAddr + sizeof(uint), out IMAGE_FILE_HEADER fileHeader))
        return false;

    // PE32 (i386 WOW64 child) and PE32+ (x64 / ARM64 child) place DataDirectory at different offsets.
    nuint optAddr = ntAddr + sizeof(uint) + (nuint)sizeof(IMAGE_FILE_HEADER);
    if (!ReadRemote(process.SafeHandle, optAddr, out ushort magic))
        return false;

    int ddOffset = (IMAGE_OPTIONAL_HEADER_MAGIC)magic == IMAGE_OPTIONAL_HEADER_MAGIC.IMAGE_NT_OPTIONAL_HDR64_MAGIC
        ? (int)Marshal.OffsetOf<IMAGE_OPTIONAL_HEADER64>(nameof(IMAGE_OPTIONAL_HEADER64.DataDirectory))
        : (int)Marshal.OffsetOf<IMAGE_OPTIONAL_HEADER32>(nameof(IMAGE_OPTIONAL_HEADER32.DataDirectory));

    nuint exportDirAddr = optAddr
        + (nuint)ddOffset
        + (nuint)((int)IMAGE_DIRECTORY_ENTRY.IMAGE_DIRECTORY_ENTRY_EXPORT * sizeof(IMAGE_DATA_DIRECTORY));

    if (!ReadRemote(process.SafeHandle, exportDirAddr, out IMAGE_DATA_DIRECTORY exportDir) || exportDir.VirtualAddress == 0 || exportDir.Size < sizeof(IMAGE_EXPORT_DIRECTORY))
        return false;

    // One read of the whole export directory. The export tables and name strings live inside it.
    byte[] block = new byte[exportDir.Size];
    if (!ReadRemoteRaw(process.SafeHandle, moduleBase + exportDir.VirtualAddress, block))
    {
        Console.WriteLine("Could not read child export directory.");
        return false;
    }

    uint blockRva = exportDir.VirtualAddress;
    IMAGE_EXPORT_DIRECTORY ed = MemoryMarshal.Read<IMAGE_EXPORT_DIRECTORY>(block);
    if (ed.NumberOfNames == 0)
        return false;

    if (!TrySliceRva(block, blockRva, ed.AddressOfNames, checked((int)ed.NumberOfNames * sizeof(uint)), out var nameBytes) ||
        !TrySliceRva(block, blockRva, ed.AddressOfNameOrdinals, checked((int)ed.NumberOfNames * sizeof(ushort)), out var ordinalBytes) ||
        !TrySliceRva(block, blockRva, ed.AddressOfFunctions, checked((int)ed.NumberOfFunctions * sizeof(uint)), out var functionBytes))
    {
        return false;
    }

    ReadOnlySpan<uint> nameRvas = MemoryMarshal.Cast<byte, uint>(nameBytes);
    ReadOnlySpan<ushort> nameOrdinals = MemoryMarshal.Cast<byte, ushort>(ordinalBytes);
    ReadOnlySpan<uint> functionRvas = MemoryMarshal.Cast<byte, uint>(functionBytes);
    ReadOnlySpan<byte> targetName = Encoding.UTF8.GetBytes(procedureName);

    for (int i = 0; i < ed.NumberOfNames; i++)
    {
        uint nameRva = nameRvas[i];
        if (nameRva < blockRva || nameRva - blockRva >= (uint)block.Length)
            continue;

        ReadOnlySpan<byte> nameTail = block.AsSpan((int)(nameRva - blockRva));

        int nulIndex = nameTail.IndexOf((byte)0);
        if (nulIndex < 0)
            continue;

        if (!nameTail[..nulIndex].SequenceEqual(targetName))
            continue;

        ushort index = nameOrdinals[i];
        if (index >= ed.NumberOfFunctions)
            return false;

        uint functionRva = functionRvas[index];
        if (functionRva >= blockRva && functionRva - blockRva < (uint)block.Length)
            return false;

        rva = functionRva;
        return true;
    }

    return false;
}

static bool TrySliceRva(ReadOnlySpan<byte> block, uint blockRva, uint rva, int size, out ReadOnlySpan<byte> slice)
{
    slice = default;
    if (rva < blockRva)
    {
        return false;
    }

    uint offset = rva - blockRva;
    if (offset > (uint)block.Length || size < 0 || size > block.Length - (int)offset)
    {
        return false;
    }

    slice = block.Slice((int)offset, size);
    return true;
}

static bool ReadRemote<T>(SafeProcessHandle handle, nuint address, out T value) where T : unmanaged
{
    value = default;
    return ReadRemoteRaw(handle, address, MemoryMarshal.AsBytes(new Span<T>(ref value)));
}

static unsafe bool ReadRemoteRaw(SafeProcessHandle handle, nuint address, Span<byte> buffer)
{
    return PInvoke.ReadProcessMemory(handle, (void*)address, buffer, out var bytesRead) && bytesRead == (nuint)buffer.Length;
}

static unsafe bool RunCodeInRemoteThread(Process process, Span<byte> code, [NotNullWhen(true)] out uint? exitCode)
{
    Debug.Assert(OperatingSystem.IsWindowsVersionAtLeast(5, 1, 2600));

    var alloc = PInvoke.VirtualAllocEx(process.SafeHandle, null, (uint)code.Length, VIRTUAL_ALLOCATION_TYPE.MEM_COMMIT | VIRTUAL_ALLOCATION_TYPE.MEM_RESERVE, PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READWRITE);
    if (alloc is null)
    {
        exitCode = null;
        return false;
    }

    try
    {
        if (!PInvoke.WriteProcessMemory(process.SafeHandle, alloc, code, out var bytesWritten) || bytesWritten != (uint)code.Length)
        {
            exitCode = null;
            return false;
        }

        using var threadHandle = PInvoke.CreateRemoteThread(process.SafeHandle, null, 0, (delegate* unmanaged[Stdcall]<void*, uint>)alloc, null, 0, out var threadId);
        if (threadHandle.IsInvalid)
        {
            exitCode = null;
            return false;
        }

        var wait = PInvoke.WaitForSingleObject(threadHandle, 2000);
        if (wait == WAIT_EVENT.WAIT_TIMEOUT)
        {
            PInvoke.TerminateThread(threadHandle, 0xFFFFFFFF);
            exitCode = null;
            return false;
        }

        if (wait != WAIT_EVENT.WAIT_OBJECT_0)
        {
            exitCode = null;
            return false;
        }

        if (!PInvoke.GetExitCodeThread(threadHandle, out var exit))
        {
            exitCode = null;
            return false;
        }

        exitCode = exit;
    }
    finally
    {
        PInvoke.VirtualFreeEx(process.SafeHandle, alloc, 0, VIRTUAL_FREE_TYPE.MEM_RELEASE);
    }

    return true;
}

static bool TryFindRemoteModule(uint pid, string moduleName, [NotNullWhen(true)] out MODULEENTRY32W? moduleEntry)
{
    Debug.Assert(OperatingSystem.IsWindowsVersionAtLeast(5, 1, 2600));

    using var snapshot = PInvoke.CreateToolhelp32Snapshot_SafeHandle(CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPMODULE | CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPMODULE32, pid);

    if (snapshot.IsInvalid)
    {
        moduleEntry = null;
        return false;
    }

    MODULEENTRY32W entry = new();
    unsafe
    {
        entry.dwSize = (uint)sizeof(MODULEENTRY32W);
    }

    if (!PInvoke.Module32FirstW(snapshot, ref entry))
    {
        moduleEntry = null;
        return false;
    }

    do
    {
        if (entry.szModule.AsReadOnlySpan().SliceAtNull().Equals(moduleName, StringComparison.OrdinalIgnoreCase))
        {
            moduleEntry = entry;
            return true;
        }
    } while (PInvoke.Module32NextW(snapshot, ref entry));

    moduleEntry = null;
    return false;
}

static class Stubs
{
    public static readonly byte[] x86_64Return = [
        0x31, 0xC0, // xor eax, eax
        0xC3,       // ret
    ];

    public static readonly byte[] arm64Return = [
        0x00, 0x00, 0x80, 0xD2, // mov x0,#0
        0xC0, 0x03, 0x5F, 0xD6  // ret
    ];

    public static readonly PatchableStub x64Stub = new PatchableStubX86([
        0x48, 0x83, 0xEC, 0x28,             // sub rsp,0x28 (shadow space)
        0x31, 0xC9,                         // xor ecx,ecx (NULL)
        0x31, 0xD2,                         // xor edx,edx (FALSE)
        0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, // mov rax, imm64 (pached)
        0xFF, 0xD0,                         // call rax
        0x48, 0x83, 0xC4, 0x28,             // add rsp,0x28
        0xC3                                // ret
    ], offset: 10, size: 8);

    public static readonly PatchableStub x86Stub = new PatchableStubX86([
        0x6A, 0x00,       // push 0 (FALSE)
        0x6A, 0x00,       // push 0 (NULL)
        0xB8, 0, 0, 0, 0, // mov eax, imm32 (pached)
        0xFF, 0xD0,       // call eax
        0xC3              // ret
    ], offset: 5, size: 4);

    public static readonly PatchableStub arm64Stub = new PatchableStubArm64([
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
    ], offset: 12);
}

closed class PatchableStub
{
    public abstract unsafe Span<byte> Patch(void* address);
}

sealed class PatchableStubX86(byte[] stub, int offset, int size) : PatchableStub
{
    public override unsafe Span<byte> Patch(void* address)
    {
        Span<byte> patchedStub = new byte[stub.Length];

        stub.AsSpan().CopyTo(patchedStub);
        new Span<byte>(&address, size).CopyTo(patchedStub.Slice(offset, size));

        return patchedStub;
    }
}

sealed class PatchableStubArm64(byte[] stub, int offset) : PatchableStub
{
    public override unsafe Span<byte> Patch(void* address)
    {
        Span<byte> patchedStub = new byte[stub.Length];

        stub.AsSpan().CopyTo(patchedStub);

        for (int i = 0; i < 4; i++)
        {
            int istructionOffset = offset + i * 4;
            uint instruction = BinaryPrimitives.ReadUInt32LittleEndian(patchedStub[istructionOffset..]);

            instruction &= ~(0xFFFFu << 5);
            uint imm16 = (uint)(((ulong)address >> (i * 16)) & 0xFFFFu);
            instruction |= imm16 << 5;

            BinaryPrimitives.WriteUInt32LittleEndian(patchedStub[istructionOffset..], instruction);
        }

        return patchedStub;
    }
}
