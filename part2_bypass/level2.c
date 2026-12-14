/**
 * @file
 * @brief PIE/ASLR bypass demonstration target (format string leak + ret2win).
 *
 * Intentionally vulnerable program demonstrating how a format string
 * vulnerability can be chained with a stack-based buffer overflow to defeat
 * PIE/ASLR without an explicit pointer leak. The first input triggers an
 * uncontrolled format string in printf() to leak runtime addresses from the
 * stack, and the second input overflows the stack buffer to overwrite the
 * saved return address and jump to win().
 */

/* Standard C and POSIX headers (exit, read, fgets/printf/fflush, strcspn) */
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

/**
 * @brief Contains both a format string vulnerability and a stack buffer overflow.
 *
 * First reads a line from stdin into a 64-byte stack buffer and passes it
 * directly as the format string to printf(), allowing stack memory (such as
 * runtime code/PIE pointers) to be leaked. Then reads up to 200 bytes from
 * file descriptor 0 into the same 64-byte buffer, enabling a stack buffer
 * overflow to hijack control flow.
 *
 * @warning Intentionally vulnerable to format string and stack buffer overflow
 *          attacks for demonstration purposes.
 */
void vuln()
{
    /* 64-byte stack buffer reused for both the leak stage and the overflow stage */
    char buf[64];

    /* Stage 1: Read user input safely bounded to buf size for the format string stage */
    if (fgets(buf, sizeof(buf), stdin) != NULL)
    {
        /* Strip the trailing newline character, if present */
        buf[strcspn(buf, "\n")] = '\0';

        /* Intentional format string vulnerability: user-controlled input passed directly to printf() */
        printf(buf);
        printf("\n");

        /* Flush stdout immediately so leaked data is transmitted over pipes before blocking on read() */
        fflush(stdout);
    }

    /* Stage 2: Intentional overflow reading up to 200 bytes from stdin (fd 0) into a 64-byte buffer */
    read(0, buf, 200);
}

/**
 * @brief Target function representing a successful PIE/ASLR bypass.
 *
 * Never called during normal execution. Intended to be reached by overwriting
 * the saved return address of vuln(). Terminates via exit(0) to avoid crashing
 * on return through a corrupted stack frame.
 */
void win()
{
    printf("ASLR bypassed\n");
    /* Flush stdout immediately in case output is redirected to a pipe */
    fflush(stdout);
    exit(0);
}

/**
 * @brief Entry point. Invokes vuln() and reports failure if control returns normally.
 *
 * @return 0 if execution returns normally from vuln() without redirecting to win().
 */
int main()
{
    vuln();
    /* Reached only if vuln() returns normally without hijacking the return address */
    printf("ASLR bypassing failed\n");
    fflush(stdout);
    return 0;
}