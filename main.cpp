#include <windows.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <iostream>
#include <print>
#include <chrono>

using namespace std::chrono_literals;

// helper code
static int SendCtrl(int event, DWORD pid)
{
    std::println("send {} to console of pid {}", event == CTRL_C_EVENT ? "CTRL_C" : "CTRL_BREAK", pid);

    if (!AttachConsole(pid))
    {
        std::println("AttachConsole failed ({})", GetLastError());
        return -1;
    }

    std::println("Attached to console of pid {}", pid);

    SetConsoleCtrlHandler([](DWORD) -> BOOL { return TRUE; }, TRUE);

    if (!GenerateConsoleCtrlEvent(event, 0))
    {
        std::println("GenerateConsoleCtrlEvent failed ({})", GetLastError());
        return -1;
    }

    std::println("GenerateConsoleCtrlEvent ok");
    return 0;
}


// Reads a pipe until EOF and prints it line by line with a prefix.
static void Drain(HANDLE read, std::string label)
{
    char buf[512];
    std::string line;
    DWORD n = 0;
    while (ReadFile(read, buf, sizeof(buf), &n, nullptr) && n > 0)
    {
        for (DWORD i = 0; i < n; ++i)
        {
            if (buf[i] == '\n')
            {
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                std::println("[{}] {}", label, line);
                line.clear();
            }
            else
                line += buf[i];
        }
    }
    if (!line.empty())
        std::println("[{}] {}", label, line);
    CloseHandle(read);
}

struct Proc
{
    PROCESS_INFORMATION pi{};
    std::thread reader;

    void Close()
    {
        if (reader.joinable())
            reader.join();
        if (pi.hProcess)
            CloseHandle(pi.hProcess);
        pi = {};
    }
};

// Starts a process with stdin=NUL and stdout/stderr piped back to us.
static bool Spawn(const char* label, std::string cmd, DWORD flags, HANDLE nul, Proc& out)
{
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE read = nullptr, write = nullptr;
    
    if (!CreatePipe(&read, &write, &sa, 0))
    {
        return false;
    }

    SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0); // our end must not leak into children

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul;
    si.hStdOutput = write;
    si.hStdError = write;

    const BOOL ok = CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, TRUE, flags, nullptr, nullptr, &si, &out.pi);
    const DWORD err = GetLastError();
    CloseHandle(write); // so the reader sees EOF when the process exits
    if (!ok)
    {
        CloseHandle(read);
        SetLastError(err);
        return false;
    }

    CloseHandle(out.pi.hThread);
    out.pi.hThread = nullptr;
    out.reader = std::thread(Drain, read, std::string(label));
    return true;
}

static int RunHelper(int event, DWORD pid, HANDLE nul)
{
    char self[MAX_PATH];
    GetModuleFileNameA(nullptr, self, MAX_PATH);
    std::string cmd = std::string("\"") + self + "\" --send-ctrl " + std::to_string(event) + " " + std::to_string(pid);

    Proc helper;
    if (!Spawn("helper", cmd, DETACHED_PROCESS, nul, helper))
    {
        std::println("[manager] helper: CreateProcess failed ({})", GetLastError());
        return -1;
    }

    if (WaitForSingleObject(helper.pi.hProcess, 3000) == WAIT_TIMEOUT) {
        std::println("[manager] helper timed out, killing");
        TerminateProcess(helper.pi.hProcess, 99);
    }
    
    DWORD code;
    GetExitCodeProcess(helper.pi.hProcess, &code);

    helper.Close();

    return static_cast<int>(code);
}

int main(int argc, char** argv)
{
    std::cout.setf(std::ios::unitbuf);

    if (argc == 4 && std::strcmp(argv[1], "--send-ctrl") == 0) {
        return SendCtrl(std::stoi(argv[2]), std::strtoul(argv[3], nullptr, 10));
    }

    if (argc <= 1)
    {
        std::println("usage: {} <child.exe>", argv[0]);
        return 2;
    }

    // stdin for child and helper: NUL, so they don't touch our console input.
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};

    HANDLE nul = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    if (nul == INVALID_HANDLE_VALUE)
    {
        std::println("failed to open NUL ({})", GetLastError());
        return 2;
    }

    Proc proc;
    if (!Spawn("child", argv[1], CREATE_NO_WINDOW, nul, proc))
    {
        std::println("[manager] CreateProcess({}) failed ({})", argv[1], GetLastError());
        return 2;
    }

    std::println("[manager] child pid={}", proc.pi.dwProcessId);

    std::this_thread::sleep_for(3s);

    int rc = RunHelper(CTRL_BREAK_EVENT, proc.pi.dwProcessId, nul);
    std::println("[manager] sent CTRL_BREAK: helper exit={}", rc);

    std::this_thread::sleep_for(500ms);

    if (!WaitForSingleObject(proc.pi.hProcess, 0) == WAIT_TIMEOUT)
    {
        std::println("[manager] FAIL: child died on CTRL_BREAK");

        proc.Close();
        CloseHandle(nul);
        return 1;
    }

    std::this_thread::sleep_for(3s);

    rc = RunHelper(CTRL_C_EVENT, proc.pi.dwProcessId, nul);
    std::println("[manager] sent CTRL_C: helper exit={}", rc);

    if (WaitForSingleObject(proc.pi.hProcess, 3000) == WAIT_TIMEOUT)
    {
        std::println("[manager] FAIL: child still running 3s after CTRL_C");
        TerminateProcess(proc.pi.hProcess, 1);
    }
    else
    {
        DWORD code = 0;
        GetExitCodeProcess(proc.pi.hProcess, &code);
        std::println("[manager] child exit code = 0x{:08X} (expected 0xC000013A)", code);

        if (code != 0xC000013A) {
            std::println("[manager] FAIL: child exit code != 0xC000013A");
            proc.Close();
            CloseHandle(nul);
            return 1;
        }
    }

    proc.Close();
    CloseHandle(nul);

    return 0;
}