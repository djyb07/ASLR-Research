/**
 * @file
 * @brief Cross-platform virtual memory address probe.
 *
 * Samples and prints runtime virtual addresses from four distinct process
 * memory regions:
 *   - STACK: Address of a local variable.
 *   - LIB:   Address within a loaded system library (ntdll.dll base on Windows,
 *            or the resolved printf symbol in libc on POSIX/Linux).
 *   - HEAP:  Address of a dynamically allocated buffer.
 *   - CODE:  Address of the main() function in the executable's text segment.
 *
 * Useful for inspecting process memory layout and evaluating ASLR behavior
 * across executions.
 */

/* Platform-specific headers for dynamic library address resolution
   (Windows: GetModuleHandleA; POSIX/Linux: _GNU_SOURCE for RTLD_NEXT, dlsym) */
#ifdef _WIN32
    #include <windows.h>
#else
    #define _GNU_SOURCE
    #include <dlfcn.h>
#endif

/* Standard C headers (malloc/free, uintptr_t, printf) */
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>

/**
 * @brief Entry point. Resolves sample addresses for each memory region and
 *        prints them in hexadecimal format.
 *
 * @return 0 on success; 1 if heap allocation or library address resolution fails.
 */
int main()
{
    /* Stack-allocated variable used to sample the stack address */
    int local_var = 5;

    /* Holds the resolved runtime address inside a loaded system library */
    void *libc_address;

    /* 4-byte dynamic allocation used to sample the heap address */
    void *heap_var = malloc(4);

    /* Resolve a runtime system library address based on the target OS */
#ifdef _WIN32
    /* Retrieves the base address (HMODULE) of ntdll.dll, mapped in all user-mode processes */
    libc_address = GetModuleHandleA("ntdll.dll");
#else
    /* Resolves the actual runtime address of printf in the next loaded shared object (libc),
       bypassing the executable's local PLT stub */
    libc_address = dlsym(RTLD_NEXT, "printf");
#endif

    /* Abort if either heap allocation or library lookup failed */
    if (!heap_var || !libc_address)
        return 1;

    /*
     * Print each sampled virtual address in hexadecimal.
     * Pointers are cast to uintptr_t for safe pointer-to-integer conversion,
     * then widened to unsigned long long to match %llx portably across
     * 32-bit and 64-bit data models.
     */
    printf("STACK: 0x%llx\n", (unsigned long long)(uintptr_t)&local_var);
    printf("LIB: 0x%llx\n", (unsigned long long)(uintptr_t)libc_address);
    printf("HEAP: 0x%llx\n", (unsigned long long)(uintptr_t)heap_var);
    printf("CODE: 0x%llx\n", (unsigned long long)(uintptr_t)&main);

    /* Release the allocated heap memory */
    free(heap_var);
    return 0;
}