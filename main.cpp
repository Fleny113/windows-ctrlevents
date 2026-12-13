#define UNICODE
#define _UNICODE
#include <print>
#include <windows.h>
#include <iostream>
#include <string>
#include <thread>
#include "inject.cpp"

using namespace std::chrono_literals;

std::wstring get_tail_command_line()
{
    const wchar_t *raw = GetCommandLineW();
    bool in_quotes = false;

    // Skip argv[0] (the wrapper executable itself)
    while (*raw)
    {
        if (*raw == L'"')
        {
            in_quotes = !in_quotes;
        }
        else if (!in_quotes && (*raw == L' ' || *raw == L'\t'))
        {
            break;
        }
        ++raw;
    }

    // Skip separating whitespace
    while (*raw == L' ' || *raw == L'\t')
    {
        ++raw;
    }

    return std::wstring(raw);
}

int main()
{
    std::cout.setf(std::ios::unitbuf);
    std::wcout.setf(std::ios::unitbuf);

    std::wstring cmd = get_tail_command_line();
    std::wcout << std::format(L"[parent] running: {}\n", cmd);

    PROCESS_INFORMATION pi{};

    STARTUPINFO si{};
    si.cb = sizeof(STARTUPINFO);

    if (!CreateProcess(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                       CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED,
                       nullptr, nullptr, &si, &pi))
    {
        std::cout << std::format("CreateProcess failed: {}\n", GetLastError());
        return 1;
    }
    std::cout << std::format("[parent] child pid={}\n", pi.dwProcessId);
    std::this_thread::sleep_for(1s);

    /*if (!EnableCtrlCInChild(pi.hProcess, pi.dwProcessId))
    {
        std::cout << "[parent] injection failed, not resuming child\n";
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return 2;
    }*/

    std::cout << std::format("[parent] resuming child\n");
    std::this_thread::sleep_for(1s);

    ResumeThread(pi.hThread);

    std::this_thread::sleep_for(3s);
    std::cout << std::format("[parent] sending CTRL_BREAK to group {}\n", pi.dwProcessId);
    GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pi.dwProcessId);

    std::this_thread::sleep_for(3s);
    std::cout << std::format("[parent] sending CTRL_C to group {}\n", pi.dwProcessId);
    GenerateConsoleCtrlEvent(CTRL_C_EVENT, pi.dwProcessId);

    const bool timedOut = WaitForSingleObject(pi.hProcess, 3000) == WAIT_TIMEOUT;
    if (timedOut)
    {
        std::cout << std::format("[parent] child did not exit in time, terminating\n");
        TerminateProcess(pi.hProcess, 0);
    }

    DWORD ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    std::cout << std::format("[parent] child exited with code 0x{:x}\n", ec);

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    std::cout << std::format("[parent] done\n");

    if (timedOut || ec != STATUS_CONTROL_C_EXIT)
    {
        return 3;
    }
    return 0;
}
