#define UNICODE
#define _UNICODE
#include <windows.h>
#include <iostream>
#include <iomanip>
#include <cstdint>

int main() {
    std::cout << "SetConsoleCtrlHandler is at 0x" 
              << std::hex << std::uppercase 
              << std::setfill('0') << std::setw(8) 
              << reinterpret_cast<uintptr_t>(&SetConsoleCtrlHandler) 
              << std::endl;
}