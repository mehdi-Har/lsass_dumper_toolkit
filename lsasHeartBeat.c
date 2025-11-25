#include <windows.h>
#include <stdio.h>
#include <pdh.h>
#include <pdhmsg.h>
#include <tlhelp32.h>

#pragma comment(lib, "pdh.lib")

// --- Get LSASS PID ---
DWORD GetLsassPid() {
    PROCESSENTRY32 pe = { sizeof(PROCESSENTRY32) };
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    
    if (Process32First(snapshot, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"lsass.exe") == 0) {
                CloseHandle(snapshot);
                return pe.th32ProcessID;
            }
        } while (Process32Next(snapshot, &pe));
    }
    CloseHandle(snapshot);
    return 0;
}

// --- Monitor LSASS Memory Usage ---
void MonitorMemoryUsage(DWORD pid) {
    PDH_HQUERY query;
    PDH_HCOUNTER counter;
    PDH_FMT_COUNTERVALUE value;
    CHAR counterPath[256];

    sprintf_s(counterPath, "\\Process(lsass)\\Working Set");
    
    PdhOpenQueryA(NULL, 0, &query);
    PdhAddCounterA(query, counterPath, 0, &counter);
    
    while (1) {
        PdhCollectQueryData(query);
        PdhGetFormattedCounterValue(counter, PDH_FMT_LONG, NULL, &value);
        printf("[MEMORY] LSASS Working Set: %d KB\n", value.longValue / 1024);
        Sleep(3000); // Update every 3 seconds
    }
    PdhCloseQuery(query);
}

// --- Monitor Authentication Events (Security Log) ---
void MonitorAuthEvents() {
    HANDLE hEventLog = OpenEventLogW(NULL, L"Security");
    if (!hEventLog) {
        printf("[ERROR] Could not open Security log (Admin needed?)\n");
        return;
    }

    EVENTLOGRECORD *pevlr;
    DWORD dwRead, dwNeeded;
    BYTE buffer[8192];

    printf("[AUTH] Monitoring login events (Success=4624, Failure=4625)...\n");

    while (ReadEventLog(hEventLog, EVENTLOG_BACKWARDS_READ | EVENTLOG_SEQUENTIAL_READ, 0, buffer, sizeof(buffer), &dwRead, &dwNeeded)) {
        pevlr = (EVENTLOGRECORD *)buffer;
        while (dwRead > 0) {
            if (pevlr->EventID == 4624 || pevlr->EventID == 4625) {
                LPWSTR user = (LPWSTR)((BYTE *)pevlr + pevlr->UserSidOffset);
                LPWSTR domain = (LPWSTR)((BYTE *)pevlr + pevlr->ComputerNameOffset);
                printf("[AUTH] EventID: %d | User: %S\\%S\n", pevlr->EventID, domain, user);
            }
            dwRead -= pevlr->Length;
            pevlr = (EVENTLOGRECORD *)((BYTE *)pevlr + pevlr->Length);
        }
    }
    CloseEventLog(hEventLog);
}

// --- Main Function ---
int main() {
    DWORD pid = GetLsassPid();
    if (!pid) {
        printf("[ERROR] Could not find LSASS!\n");
        return 1;
    }
    printf("[INFO] LSASS PID: %d\n", pid);

    // Start monitoring
    HANDLE hThread1 = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)MonitorMemoryUsage, (LPVOID)pid, 0, NULL);
    HANDLE hThread2 = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)MonitorAuthEvents, NULL, 0, NULL);

    WaitForSingleObject(hThread1, INFINITE);
    WaitForSingleObject(hThread2, INFINITE);

    return 0;
}