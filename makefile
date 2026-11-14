inject.exe: inject.cpp
	clang++ --std=c++26 -Wall -Wpedantic .\inject.cpp -o inject.exe

rva_t.exe: rva_t.cpp
	clang++ --std=c++26 -Wall -Wpedantic .\rva_t.cpp -o rva_t.exe
