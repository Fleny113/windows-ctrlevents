#:package Microsoft.Windows.CsWin32@*
#:property CsWin32RunAsBuildTask=true
#:property DisableRuntimeMarshalling=true

using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Windows.Win32;
using Windows.Win32.Foundation;

if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("This program only runs on Windows.");
    return -1;
}

if (args.Length < 1)
{
    PrintUsage();
    return -1;
}

if (args is ["--send-ctrl", string eventStr, string pidStr]) return RunSendCtrl(eventStr, pidStr);

var utf8EncodingWithoutBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

var psi = new ProcessStartInfo
{
    FileName = args[0],
    CreateNoWindow = true,
    KillOnParentExit = true,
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
process.BeginErrorReadLine();
process.BeginOutputReadLine();


await Task.Delay(3000);

var helperBreak = await RunHelper(PInvoke.CTRL_BREAK_EVENT, (uint)process.Id);
Console.WriteLine($"Sent CTRL_BREAK_EVENT to process. Result: {helperBreak}");

try {
    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(.5));
    var exitStatus = await process.WaitForExitStatusAsync(cts.Token);

    Console.WriteLine($"FAIL: Process exited with code {exitStatus.ExitCode} after sending CTRL_BREAK_EVENT.");
    return 1;
} catch (OperationCanceledException)
{
    // This is good
}

await Task.Delay(3000);

var helperC = await RunHelper(PInvoke.CTRL_C_EVENT, (uint)process.Id);
Console.WriteLine($"Sent CTRL_C_EVENT to process. Result: {helperC}");

var exitCode = process.SafeHandle.WaitForExitOrKillOnTimeout(TimeSpan.FromSeconds(3));

if (exitCode.Canceled)
{
    Console.WriteLine($"FAIL: Process did not exit after sending CTRL_C_EVENT.");
    return 1;
}
else
{
    Console.WriteLine($"Process exited with code 0x{exitCode.ExitCode:X8} after sending CTRL_C_EVENT.");

    if (exitCode.ExitCode != NTSTATUS.STATUS_CONTROL_C_EXIT) return 1;
}

return 0;

static async Task<int> RunHelper(uint ev, uint pid)
{
    var self = Environment.ProcessPath;
    Debug.Assert(self is not null);

    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));

    try
    {
        var run = await Process.RunAndCaptureTextAsync(new ProcessStartInfo()
        {
            FileName = self,
            ArgumentList = { "--send-ctrl", ev.ToString(), pid.ToString() },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            StartDetached = true,
            KillOnParentExit = true,
        }, cts.Token);

        if (run.ExitStatus.ExitCode != 0)
        {
            Console.WriteLine($"Helper process failed with exit code {run.ExitStatus.ExitCode}.");
            Console.WriteLine($"Helper stdout:\n{run.StandardOutput}");
            Console.WriteLine($"Helper stderr:\n{run.StandardError}");
        }

        return run.ExitStatus.ExitCode;
    }
    catch (OperationCanceledException)
    {
        Console.WriteLine("Helper process timed out.");
        return -1;
    }
}

[UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
static BOOL Handler(uint ctrlType) => true;

static unsafe int RunSendCtrl(string eventStr, string pidStr)
{
    var ev = uint.Parse(eventStr);
    var pid = uint.Parse(pidStr);

    if (!PInvoke.FreeConsole())
    {
        Console.Error.WriteLine($"FreeConsole failed: {Marshal.GetLastPInvokeError()}");
        return 1;
    }

    if (!PInvoke.AttachConsole(pid))
    {
        Console.Error.WriteLine($"AttachConsole failed: {Marshal.GetLastPInvokeError()}");
        return 1;
    }

    if (!PInvoke.SetConsoleCtrlHandler(&Handler, true))
    {
        Console.Error.WriteLine($"SetConsoleCtrlHandler failed: {Marshal.GetLastPInvokeError()}");
        return 1;
    }

    if (!PInvoke.GenerateConsoleCtrlEvent(ev, 0))
    {
        Console.Error.WriteLine($"GenerateConsoleCtrlEvent failed: {Marshal.GetLastPInvokeError()}");
        return 1;
    }

    return 0;
}

static void PrintUsage()
{
    Console.WriteLine("Usage:");
    Console.WriteLine("  winctrl <command> [args...]");
    Console.WriteLine("  winctrl --send-ctrl <event> <pid>");
}
