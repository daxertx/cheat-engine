#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <stdint.h>

#include <windows.h>
#include <tlhelp32.h>

struct heapList {
    uintptr_t* addresses;
    int* pid;
    size_t count;
    size_t capacity;
};

struct Node {
    int value;
    struct Node* next;
};

struct process {
    char Name[MAX_PATH];
    int Threads;
    struct Node* PID;
};

struct NodeProcess {
    struct process* value;
    struct NodeProcess* next;
};

struct manager {
    struct NodeProcess* processes;
};

struct Node* createNode(int v) {
    struct Node* node = malloc(sizeof(struct Node));
    if (node != NULL) {
        node->value = v;
        node->next = NULL;
    }
    return node;
}

struct Node* createNodeWithNext(int v, struct Node* next) {
    struct Node* node = malloc(sizeof(struct Node));
    if (node != NULL) {
        node->value = v;
        node->next = next;
    }
    return node;
}

struct process* createProcess(const char* name, int threads, int pid) {
    struct process* p = malloc(sizeof(struct process));
    if (p != NULL) {
        strncpy(p->Name, name, MAX_PATH - 1);
        p->Name[MAX_PATH - 1] = '\0';
        p->Threads = threads;
        p->PID = createNode(pid);
        if (p->PID == NULL) {
            free(p);
            return NULL;
        }
    }
    return p;
}

struct NodeProcess* createNodeProcess(struct process* p) {
    if (p == NULL) return NULL;
    struct NodeProcess* np = malloc(sizeof(struct NodeProcess));
    if (np != NULL) {
        np->value = p;
        np->next = NULL;
    }
    return np;
}

struct manager* managerReport = NULL;
struct heapList found_heap_node = {0};
struct Node* foundPIDs = NULL;

void saveProcess(PROCESSENTRY32* pe32) {
    if (managerReport == NULL) {
        managerReport = malloc(sizeof(struct manager));
        if (managerReport == NULL) return;
        managerReport->processes = NULL;
    }

    struct NodeProcess* temp = managerReport->processes;
    while (temp != NULL) {
        if (_stricmp(pe32->szExeFile, temp->value->Name) == 0) {
            temp->value->Threads += pe32->cntThreads;
            struct Node* newPidNode = createNodeWithNext(pe32->th32ProcessID, temp->value->PID);
            if (newPidNode != NULL) {
                temp->value->PID = newPidNode;
            }
            return;
        }
        temp = temp->next;
    }

    struct process* p = createProcess(pe32->szExeFile, pe32->cntThreads, pe32->th32ProcessID);
    if (p == NULL) return;

    struct NodeProcess* newNode = createNodeProcess(p);
    if (newNode != NULL) {
        newNode->next = managerReport->processes;
        managerReport->processes = newNode;
    } else {
        free(p->PID);
        free(p);
    }
}

void saveHeap(uintptr_t addr, int pid) {
    if (found_heap_node.count == found_heap_node.capacity) {
        size_t newCap = (found_heap_node.capacity == 0) ? 256 : found_heap_node.capacity * 2;

        uintptr_t* tempaddr = realloc(found_heap_node.addresses, sizeof(uintptr_t) * newCap);
        if (tempaddr == NULL) return;
        found_heap_node.addresses = tempaddr;

        int* temppid = realloc(found_heap_node.pid, sizeof(int) * newCap);
        if (temppid == NULL) return;
        found_heap_node.pid = temppid;

        found_heap_node.capacity = newCap;
    }

    found_heap_node.pid[found_heap_node.count] = pid;
    found_heap_node.addresses[found_heap_node.count] = addr;
    found_heap_node.count += 1;
}

void printProcessCombined() {
    if (managerReport == NULL) return;

    struct NodeProcess* temp = managerReport->processes;
    while (temp != NULL) {
        struct process* value = temp->value;

        printf("Threads: %-4d | Exe: %-30s | PIDs: ", value->Threads, value->Name);
        struct Node* temp2 = value->PID;
        while (temp2 != NULL) {
            printf("%d", temp2->value);
            if (temp2->next != NULL) {
                printf(", ");
            }
            temp2 = temp2->next;
        }
        printf("\n");

        temp = temp->next;
    }
}

void freeManager() {
    if (managerReport != NULL) {
        struct NodeProcess* currentProcNode = managerReport->processes;
        while (currentProcNode != NULL) {
            struct NodeProcess* nextProcNode = currentProcNode->next;
            struct process* proc = currentProcNode->value;

            if (proc != NULL) {
                struct Node* currentPid = proc->PID;
                while (currentPid != NULL) {
                    struct Node* nextPid = currentPid->next;
                    free(currentPid);
                    currentPid = nextPid;
                }
                free(proc);
            }

            free(currentProcNode);
            currentProcNode = nextProcNode;
        }

        free(managerReport);
        managerReport = NULL;
    }

    foundPIDs = NULL;
    free(found_heap_node.addresses);
    free(found_heap_node.pid);
    found_heap_node = (struct heapList){0};
}

void printHeapsForPID(int pid, int32_t target) {
    HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (hProcess == NULL) {
        printf("Failed to open PID %d (Error %lu - try running as Admin)\n", pid, GetLastError());
        return;
    }

    BYTE* addr = NULL;
    MEMORY_BASIC_INFORMATION mbi;

    while (VirtualQueryEx(hProcess, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        bool isWritable = (mbi.State == MEM_COMMIT) &&
                          (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) &&
                          !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS));

        if (isWritable && mbi.RegionSize >= sizeof(int32_t)) {
            BYTE* buffer = malloc(mbi.RegionSize);
            if (buffer != NULL) {
                SIZE_T bytesRead = 0;

                if (ReadProcessMemory(hProcess, mbi.BaseAddress, buffer, mbi.RegionSize, &bytesRead) &&
                    bytesRead >= sizeof(int32_t)) {
                    for (SIZE_T i = 0; i <= bytesRead - sizeof(int32_t); i++) {
                        int32_t val;
                        memcpy(&val, buffer + i, sizeof(int32_t));
                        if (val == target) {
                            uintptr_t matchAddr = (uintptr_t)((BYTE*)mbi.BaseAddress + i);
                            saveHeap(matchAddr, pid);
                            printf("FOUND: %d at 0x%p (PID %d)\n", val, (void*)matchAddr, pid);
                        }
                    }
                }
                free(buffer);
            }
        }

        BYTE* nextAddr = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
        if (nextAddr <= addr) break;
        addr = nextAddr;
    }

    CloseHandle(hProcess);
}

void target_Heap(const char* targetName, int32_t target) {
    if (managerReport == NULL) return;

    struct NodeProcess* temp = managerReport->processes;
    bool foundApp = false;

    while (temp != NULL) {
        if (_stricmp(temp->value->Name, targetName) == 0) {
            foundApp = true;
            foundPIDs = temp->value->PID;
            printf("SCANNING %s\n", temp->value->Name);
            struct Node* tempPID = temp->value->PID;
            while (tempPID != NULL) {
                printHeapsForPID(tempPID->value, target);
                tempPID = tempPID->next;
            }
        }
        temp = temp->next;
    }

    if (!foundApp) {
        printf("Process '%s' not found in running processes.\n", targetName);
    }
}

void reCheckHeaps(int32_t target) {
    struct Node* temp = foundPIDs;

    struct heapList newHeapList = {0};
    newHeapList.addresses = malloc(128 * sizeof(uintptr_t));
    newHeapList.pid       = malloc(128 * sizeof(int));
    if (newHeapList.addresses == NULL || newHeapList.pid == NULL) {
        free(newHeapList.addresses);
        free(newHeapList.pid);
        return;
    }
    newHeapList.count = 0;
    newHeapList.capacity = 128;

    while (temp != NULL) {
        int currentPid = temp->value;

        uintptr_t* addr = malloc(256 * sizeof(uintptr_t));
        size_t count = 0;
        size_t capacity = 256;

        if (addr == NULL) {
            temp = temp->next;
            continue;
        }

        for (size_t i = 0; i < found_heap_node.count; i++) {
            if (currentPid == found_heap_node.pid[i]) {
                if (capacity == count) {
                    size_t newCap = capacity * 2;
                    uintptr_t* tempaddr = realloc(addr, sizeof(uintptr_t) * newCap);
                    if (tempaddr == NULL) break;
                    addr = tempaddr;
                    capacity = newCap;
                }
                addr[count] = found_heap_node.addresses[i];
                count += 1;
            }
        }

        if (count > 0) {
            HANDLE hProcess = OpenProcess(PROCESS_VM_READ, FALSE, currentPid);
            if (hProcess == NULL) {
                printf("error opening PID %d: %lu\n", currentPid, GetLastError());
                free(addr);
                temp = temp->next;
                continue;
            }

            for (size_t i = 0; i < count; i++) {
                uintptr_t address = addr[i];
                int32_t value = 0;
                SIZE_T bytes_read = 0;

                BOOL ok = ReadProcessMemory(
                    hProcess,
                    (LPCVOID)address,
                    &value,
                    sizeof(value),
                    &bytes_read
                );

                if (!ok || bytes_read != sizeof(value)) {
                    continue;
                }

                if (value == target) {
                    printf("MATCH: %d at 0x%p (PID %d)\n", value, (void*)address, currentPid);
                    if (newHeapList.count == newHeapList.capacity) {
                        size_t newCap = newHeapList.capacity * 2;
                        uintptr_t* tempaddr = realloc(newHeapList.addresses, sizeof(uintptr_t) * newCap);
                        int* temppid = realloc(newHeapList.pid, sizeof(int) * newCap);
                        if (temppid == NULL || tempaddr == NULL) break;
                        newHeapList.addresses = tempaddr;
                        newHeapList.pid = temppid;
                        newHeapList.capacity = newCap;
                    }
                    newHeapList.addresses[newHeapList.count] = address;
                    newHeapList.pid[newHeapList.count] = currentPid;
                    newHeapList.count += 1;
                }
            }
            CloseHandle(hProcess);
        }

        free(addr);
        temp = temp->next;
    }

    free(found_heap_node.addresses);
    free(found_heap_node.pid);
    found_heap_node = newHeapList;
}

void setHeapMemoryValue(uintptr_t addr, int value, int pid) {
    HANDLE hProcess = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    if (hProcess == NULL) {
        printf("error opening PID %d for write: %lu\n", pid, GetLastError());
        return;
    }

    SIZE_T writeSize = 0;
    int32_t data = (int32_t)value;

    BOOL success = WriteProcessMemory(hProcess, (LPVOID)addr, &data, sizeof(data), &writeSize);
    if (!success) {
        printf("FAILED WRITING at 0x%p. Error: %lu\n", (void*)addr, GetLastError());
    } else {
        printf("WROTE %d to 0x%p (PID %d)\n", value, (void*)addr, pid);
    }

    CloseHandle(hProcess);
}

int main() {
    int stillrunning = 0;
    while (stillrunning != 1) {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            printf("error: %lu\n", GetLastError());
            return 1;
        }

        PROCESSENTRY32 processEntry;
        processEntry.dwSize = sizeof(PROCESSENTRY32);

        if (!Process32First(hSnapshot, &processEntry)) {
            printf("Process32First failed: %lu\n", GetLastError());
            CloseHandle(hSnapshot);
            return 1;
        }

        do {
            saveProcess(&processEntry);
        } while (Process32Next(hSnapshot, &processEntry));

        CloseHandle(hSnapshot);
        printProcessCombined();

        char targetName[MAX_PATH];
        printf("enter target app(with .exe): \n");
        scanf("%259s", targetName);

        int target;
        printf("type the target number: \n");
        scanf("%d", &target);

        target_Heap(targetName, (int32_t)target);
        printf("FOUND %zu HEAPS\n", found_heap_node.count);

        while (found_heap_node.count > 1) {
            printf("type the new target number (-1 to stop narrowing and write to all remaining): \n");
            scanf("%d", &target);
            if (target == -1) break;
            reCheckHeaps((int32_t)target);
            printf("REMAINING HEAPS: %zu\n", found_heap_node.count);
        }

        if (found_heap_node.count >= 1) {
            for (size_t i = 0; i < found_heap_node.count; i++) {
                printf("TARGETED MEMORY [%zu]: 0x%p (PID %d)\n",
                       i,
                       (void*)found_heap_node.addresses[i],
                       found_heap_node.pid[i]);
            }
            int newvalue = 0;
            printf("would u like to change the heap to what value (-1 to stop): \n");
            scanf("%d", &newvalue);
            while (newvalue!=-1) {
                for (size_t i = 0; i < found_heap_node.count; i++) 
                {
                    setHeapMemoryValue(found_heap_node.addresses[i], newvalue, found_heap_node.pid[i]);
                }
                printf("would u like to change the heap to what value (-1 to stop): \n");
                scanf("%d", &newvalue);
                
            }
        }
         else {
            printf("FAILED TO FIND TARGETED MEMORY\n");
        }

        freeManager();

        printf("to close the program press 1 (or any other number to scan again): \n");
        scanf("%d", &stillrunning);
    }

    return 0;
}
