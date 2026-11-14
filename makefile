main.exe: inject.cpp rva.cpp main.cpp
	clang++ --std=c++26 -Wall -Wpedantic .\main.cpp -o main.exe

rva_t.exe: rva_t.cpp
	clang++ --std=c++26 -Wall -Wpedantic .\rva_t.cpp -o rva_t.exe

cmd: main.exe
	./main.exe cmd /K \"echo starting ping && ping -t localhost || echo stopped ping && exit\"

ping: main.exe
	./main.exe C:\\Windows\\system32\\PING.EXE -n 1000 localhost

ping-wow: main.exe
	./main.exe C:\\Windows\\syswow64\\PING.EXE -n 1000 localhost
