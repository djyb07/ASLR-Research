/**
 * @file
 * @brief PIE/ASLR bypass demonstration target (ret2win with address leak).
 *
 * Intentionally vulnerable program demonstrating how an information leak
 * defeats PIE/ASLR randomization. At runtime, the program leaks the address
 * of main(), allowing an external exploit script to calculate the executable's
 * base address and the runtime address of win(), then overwrite the saved
 * return address via a stack-based buffer overflow in vuln().
 */

/* Standard C and POSIX headers (exit, read, printf/fflush) */
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>

/**
 * @brief Reads user input into a fixed-size stack buffer without bounds checking.
 *
 * Reads up to 200 bytes from standard input (fd 0) into a 64-byte stack
 * buffer, intentionally enabling a stack-based buffer overflow capable of
 * overwriting the saved frame pointer and return address.
 *
 * @warning Intentionally vulnerable to stack buffer overflow for demonstration purposes.
 */
void vuln()
{
    /* 64-byte stack buffer */
    char buf[64];

    /* Intentional overflow: reads up to 200 bytes from stdin (fd 0) into a 64-byte buffer */
    read(0, buf, 200);
}

/**
 * @brief Target function representing a successful PIE/ASLR bypass.
 *
 * Never called during normal execution. Intended to be reached by hijacking
 * control flow from vuln(). Terminates the process directly via exit(0) to
 * avoid crashing on return through a corrupted stack frame.
 */
void win()
{
    printf("ASLR bypassed\n");
    /* Flush stdout immediately in case output is redirected to a pipe (block-buffered) */
    fflush(stdout);   
    exit(0);
}

/**
 * @brief Entry point. Leaks the runtime address of main() and triggers vuln().
 *
 * Prints the runtime pointer to main() so an exploit can compute the PIE base
 * offset, flushes stdout before blocking on read(), and invokes vuln(). If
 * control flow returns normally without redirecting to win(), reports failure.
 *
 * @return 0 if execution returns normally from vuln().
 */
int main()
{
    /* Leak the runtime address of main() to allow calculating the PIE base and win() offset */
    printf("LEAK: %p\n", &main);
    /* Ensure the leaked address is transmitted before vuln() blocks on stdin */
    fflush(stdout);
    vuln();
    /* Reached only if vuln() returns normally without hijacking the return address */
    printf("ASLR bypassing failed\n");
    fflush(stdout);   
    return 0;
}