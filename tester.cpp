#include <iostream>
#include <windows.h>
#include <chrono>
#include <thread>

using namespace std::chrono_literals;

WINAPI WINBOOL handler(DWORD ctrl_type)
{
    if (ctrl_type == CTRL_C_EVENT)
    {
        std::cout << "CTRL-C" << std::endl;
        return FALSE;
    }
    else if (ctrl_type == CTRL_BREAK_EVENT)
    {
        std::cout << "CTRL-Break" << std::endl;
        return TRUE;
    }
    else
    {
        std::cout << "Other event: " << ctrl_type << std::endl;
        return FALSE;
    }
}

int main()
{
    SetConsoleCtrlHandler(handler, TRUE);

    std::cout << "Starting the program..." << std::endl;

    while (true)
    {
        std::cout << "Hello, World!" << std::endl;
        std::this_thread::sleep_for(1s);
    }
}
