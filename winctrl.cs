#:package Microsoft.Windows.CsWin32@*
#:property CsWin32RunAsBuildTask=true
#:property DisableRuntimeMarshalling=true
#:property LangVersion=preview

using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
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

using StartRoutineDeletegatePointer = delegate* unmanaged[Stdcall]<void*, uint>;

if (!OperatingSystem.IsWindowsVersionAtLeast(8))
{
    Console.Error.WriteLine("This program is only supported on Windows Version 8+.");
    return -1;
}

var utf8EncodingWithoutBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

var psi = new ProcessStartInfo
{
    FileName = args[0],
    StartSuspended = true,
    CreateNewProcessGroup = true,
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

process.BeginErrorReadLine();
process.BeginOutputReadLine();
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

using var cts = new CancellationTokenSource(1000);
if (!await EnableCtrlCHandlingAsync(process.SafeHandle, cts.Token))
{
    Console.WriteLine("Failed to enable Ctrl+C handling.");
    process.Kill();
    return -1;
}

Console.WriteLine($"Successfully enabled Ctrl-C");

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

[SupportedOSPlatform("Windows8.0")]
static unsafe async Task<bool> EnableCtrlCHandlingAsync(SafeProcessHandle handle, CancellationToken ct)
{
    PROCESS_MACHINE_INFORMATION info = default;

    if (!PInvoke.GetProcessInformation(handle, PROCESS_INFORMATION_CLASS.ProcessMachineTypeInfo, AsBytes(ref info)))
        return false;

    var processMachineType = info.ProcessMachine;
    Console.WriteLine($"Process machine type: 0x{processMachineType:X}");

    var (ret, stub) = processMachineType switch
    {
        IMAGE_FILE_MACHINE.IMAGE_FILE_MACHINE_AMD64 => (Stubs.x86_64Return, Stubs.x64Stub),
        IMAGE_FILE_MACHINE.IMAGE_FILE_MACHINE_I386 => (Stubs.x86_64Return, Stubs.x86Stub),
        IMAGE_FILE_MACHINE.IMAGE_FILE_MACHINE_ARM64 => (Stubs.arm64Return, Stubs.arm64Stub),
        _ => throw new NotSupportedException($"Unsupported process machine type: {processMachineType:X}"),
    };

    var maxLength = Math.Max(ret.Length, stub.StubSize);

    var stubAllocation = PInvoke.VirtualAllocEx(handle, null, (uint)maxLength, VIRTUAL_ALLOCATION_TYPE.MEM_COMMIT | VIRTUAL_ALLOCATION_TYPE.MEM_RESERVE, PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READWRITE);
    if (stubAllocation is null)
        return false;

    Console.WriteLine($"Allocated {maxLength} at 0x{(nuint)stubAllocation:X} in the remote process");

    try
    {
        if (!RunCodeInRemoteThread(handle, stubAllocation, ret, out var exitCode) || exitCode != 0)
            return false;

        Console.WriteLine($"Successfully run the empty thread");

        if (await GetRemoteModuleRetryAsync((uint)handle.ProcessId, "kernel32.dll", ct) is not nuint moduleBase) 
            return false;

        Console.WriteLine($"Found module at address 0x{moduleBase.ToUInt64():X}");

        if (!ResolveExportFromProcessMemory(handle, moduleBase, "SetConsoleCtrlHandler"u8, out var rva))
            return false;

        var procedureAddress = moduleBase + rva;

        Console.WriteLine($"Resolved export from module at address 0x{(nuint)procedureAddress:X} with RVA 0x{(nuint)rva:X}");

        Span<byte> patchedStub = stackalloc byte[stub.StubSize];
        stub.Patch(procedureAddress.Value, patchedStub);

        // SetConsoleCtrlHandler returns a BOOL, so success is exactly 1.
        if (!RunCodeInRemoteThread(handle, stubAllocation, patchedStub, out exitCode) || exitCode != 1)
            return false;

        return true;
    }
    finally
    {
        PInvoke.VirtualFreeEx(handle, stubAllocation, 0, VIRTUAL_FREE_TYPE.MEM_RELEASE);
    }
}

static Span<byte> AsBytes<T>(ref T structure) where T : struct => MemoryMarshal.AsBytes(new Span<T>(ref structure));

[SupportedOSPlatform("Windows5.1.2600")]
static async Task<nuint?> GetRemoteModuleRetryAsync(uint pid, string moduleName, CancellationToken ct)
{
    if (TryFindRemoteModule(pid, moduleName, out var moduleBase))
        return moduleBase;           

    using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(10));

    try
    {
        while (await timer.WaitForNextTickAsync(ct))
        {
            if (TryFindRemoteModule(pid, moduleName, out moduleBase))
                return moduleBase;
        }
    } 
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
    } 

    return null;
}

static nuint GetDataDirectoryOffset64()
{
    IMAGE_OPTIONAL_HEADER64 header = default;
    return (nuint)((byte*)&header.DataDirectory - (byte*)&header);
}

static nuint GetDataDirectoryOffset32()
{
    IMAGE_OPTIONAL_HEADER32 header = default;
    return (nuint)((byte*)&header.DataDirectory - (byte*)&header);
}

static bool ResolveExportFromProcessMemory(SafeProcessHandle handle, nuint moduleBase, ReadOnlySpan<byte> procedureName, [NotNullWhen(true)] out uint? rva)
{
    rva = null;

    if (!ReadRemote(handle, moduleBase, out IMAGE_DOS_HEADER dos) || dos.e_magic != PInvoke.IMAGE_DOS_SIGNATURE)
        return false;

    var ntAddr = moduleBase + (nuint)dos.e_lfanew;

    if (!ReadRemote(handle, ntAddr, out uint signature) || signature != PInvoke.IMAGE_NT_SIGNATURE)
        return false;

    // PE32 (i386 WOW64 child) and PE32+ (x64 / ARM64 child) place DataDirectory at different offsets.
    var optAddr = ntAddr + sizeof(uint) + (nuint)sizeof(IMAGE_FILE_HEADER);
    if (!ReadRemote(handle, optAddr, out IMAGE_OPTIONAL_HEADER_MAGIC magic))
        return false;

    var ddOffset = magic == IMAGE_OPTIONAL_HEADER_MAGIC.IMAGE_NT_OPTIONAL_HDR64_MAGIC ? GetDataDirectoryOffset64() : GetDataDirectoryOffset32();

    var exportDirAddr = optAddr + ddOffset + (nuint)((int)IMAGE_DIRECTORY_ENTRY.IMAGE_DIRECTORY_ENTRY_EXPORT * sizeof(IMAGE_DATA_DIRECTORY));

    if (!ReadRemote(handle, exportDirAddr, out IMAGE_DATA_DIRECTORY exportDir) || exportDir.VirtualAddress == 0 || exportDir.Size < sizeof(IMAGE_EXPORT_DIRECTORY))
        return false;

    var blockRva = exportDir.VirtualAddress;

    // One read of the whole export directory. The export tables and name strings live inside it.
    var rented = ArrayPool<byte>.Shared.Rent((int)exportDir.Size);

    try
    {
        var block = rented.AsSpan(0, (int)exportDir.Size);

        if (!ReadRemoteRaw(handle, moduleBase + blockRva, block))
            return false;

        var ed = MemoryMarshal.Read<IMAGE_EXPORT_DIRECTORY>(block);
        if (ed.NumberOfNames == 0)
            return false;

        if (!TrySliceRva(block, blockRva, ed.AddressOfNames, checked((int)ed.NumberOfNames * sizeof(uint)), out var nameBytes) ||
            !TrySliceRva(block, blockRva, ed.AddressOfNameOrdinals, checked((int)ed.NumberOfNames * sizeof(ushort)), out var ordinalBytes) ||
            !TrySliceRva(block, blockRva, ed.AddressOfFunctions, checked((int)ed.NumberOfFunctions * sizeof(uint)), out var functionBytes))
        {
            return false;
        }

        var nameRvas = MemoryMarshal.Cast<byte, uint>(nameBytes);
        var nameOrdinals = MemoryMarshal.Cast<byte, ushort>(ordinalBytes);
        var functionRvas = MemoryMarshal.Cast<byte, uint>(functionBytes);

        for (int i = 0; i < ed.NumberOfNames; i++)
        {
            uint nameRva = nameRvas[i];
            if (nameRva < blockRva || nameRva - blockRva >= exportDir.Size)
                continue;

            var nameTail = block[(int)(nameRva - blockRva)..];

            int nulIndex = nameTail.IndexOf((byte)0);
            if (nulIndex < 0)
                continue;

            if (!nameTail[..nulIndex].SequenceEqual(procedureName))
                continue;

            ushort index = nameOrdinals[i];
            if (index >= ed.NumberOfFunctions)
                return false;

            uint functionRva = functionRvas[index];
            if (functionRva >= blockRva && functionRva - blockRva < exportDir.Size)
                return false;

            rva = functionRva;
            return true;
        }

        return false;
    }
    finally
    {
        ArrayPool<byte>.Shared.Return(rented);
    }
}

static bool TrySliceRva(ReadOnlySpan<byte> block, uint blockRva, uint rva, int size, out ReadOnlySpan<byte> slice)
{
    slice = default;
    if (rva < blockRva)
        return false;

    uint offset = rva - blockRva;
    if (offset > (uint)block.Length || size < 0 || size > block.Length - (int)offset)
        return false;

    slice = block.Slice((int)offset, size);
    return true;
}

static bool ReadRemote<T>(SafeProcessHandle handle, nuint address, out T value) where T : unmanaged
{
    value = default;
    return ReadRemoteRaw(handle, address, AsBytes(ref value));
}

static unsafe bool ReadRemoteRaw(SafeProcessHandle handle, nuint address, Span<byte> buffer) => PInvoke.ReadProcessMemory(handle, (void*)address, buffer, out var bytesRead) && bytesRead == (nuint)buffer.Length;

[SupportedOSPlatform("Windows5.1.2600")]
static unsafe bool RunCodeInRemoteThread(SafeProcessHandle handle, void* stubAllocation, Span<byte> code, [NotNullWhen(true)] out uint? exitCode)
{
    exitCode = null;

    if (!PInvoke.WriteProcessMemory(handle, stubAllocation, code, out var bytesWritten) || bytesWritten != (uint)code.Length)
        return false;
    
    // Span over the child's allocation, used only for its address and length
    if (!PInvoke.FlushInstructionCache(handle, new Span<byte>(stubAllocation, code.Length)))
        return false;

    using var threadHandle = PInvoke.CreateRemoteThread(handle, null, 0, (StartRoutineDeletegatePointer)stubAllocation, null, 0, out _);
    if (threadHandle.IsInvalid)
        return false;

    if (PInvoke.WaitForSingleObject(threadHandle, 1000) != WAIT_EVENT.WAIT_OBJECT_0)
    {
        // If the thread doesn't exit in a reasonable time, kill it. This is a last resort, and should never happen if the stub is correct.
        // This is to prevent infinite hangs, and because if the code is running for longer than a second then something is very wrong.
        handle.Kill();
        return false;
    }

    if (!PInvoke.GetExitCodeThread(threadHandle, out var exit))
        return false;

    exitCode = exit;

    return true;
}

[SupportedOSPlatform("Windows5.1.2600")]
static unsafe bool TryFindRemoteModule(uint pid, string moduleName, [NotNullWhen(true)] out nuint? moduleEntry)
{
    moduleEntry = null;
    using var snapshot = PInvoke.CreateToolhelp32Snapshot_SafeHandle(CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPMODULE | CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPMODULE32, pid);

    if (snapshot.IsInvalid)
        return false;

    MODULEENTRY32W entry = new()
    {
        dwSize = (uint)sizeof(MODULEENTRY32W)
    };

    if (!PInvoke.Module32FirstW(snapshot, ref entry))
        return false;

    do
    {
        if (entry.szModule.AsReadOnlySpan().SliceAtNull().Equals(moduleName, StringComparison.OrdinalIgnoreCase))
        {
            moduleEntry = (nuint)entry.modBaseAddr;
            return true;
        }
    } while (PInvoke.Module32NextW(snapshot, ref entry));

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

closed class PatchableStub(int stubSize)
{
    public readonly int StubSize = stubSize;

    public abstract void Patch(nuint address, Span<byte> destination);
}

sealed class PatchableStubX86(byte[] stub, int offset, int size) : PatchableStub(stub.Length)
{
    public override void Patch(nuint address, Span<byte> destination)
    {
        stub.CopyTo(destination);
        new Span<byte>(&address, size).CopyTo(destination.Slice(offset, size));
    }
}

sealed class PatchableStubArm64(byte[] stub, int offset) : PatchableStub(stub.Length)
{
    public override void Patch(nuint address, Span<byte> destination)
    {
        stub.CopyTo(destination);

        for (int i = 0; i < 4; i++)
        {
            int instructionOffset = offset + i * 4;
            uint instruction = BinaryPrimitives.ReadUInt32LittleEndian(destination[instructionOffset..]);

            instruction &= ~(0xFFFFu << 5);
            uint imm16 = (uint)(((ulong)address >> (i * 16)) & 0xFFFFu);
            instruction |= imm16 << 5;

            BinaryPrimitives.WriteUInt32LittleEndian(destination[instructionOffset..], instruction);
        }
    }
}
