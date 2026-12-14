/**
 * @file
 * @brief Forking TCP server target demonstrating ASLR and stack canary brute-forcing.
 *
 * Intentionally vulnerable network server that listens on TCP port 8080 and
 * spawns a child process via fork() for each incoming client connection.
 * Because fork() duplicates the parent's virtual memory space without
 * re-randomizing it, every child inherits the exact same PIE/ASLR memory layout
 * and stack canary. Combined with the stack buffer overflow in vuln() and the
 * "OK\n" survival oracle, a remote exploit can brute-force the stack canary
 * and saved return address byte-by-byte across connections to redirect
 * execution to win().
 */

/* Standard C, POSIX, and Berkeley sockets headers */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

/** @brief TCP port on which the server listens for incoming connections. */
#define PORT 8080

/** @brief Active client socket file descriptor shared with vuln() and win(). */
int client_fd;

/**
 * @brief Reads data from the connected client socket into an undersized stack buffer.
 *
 * Reads up to 200 bytes from client_fd into a 64-byte local buffer, enabling a
 * stack-based buffer overflow. When a child process crashes due to a corrupted
 * stack canary or invalid return address, the parent server remains alive and
 * the client observes a closed connection without receiving "OK\n".
 *
 * @return Number of bytes read on success, 0 on EOF, or -1 on error.
 * @warning Intentionally vulnerable to stack buffer overflow for demonstration purposes.
 */
ssize_t vuln()
{
    /* 64-byte stack buffer */
    char buf[64];

    /* Intentional overflow: reads up to 200 bytes from the client socket into a 64-byte buffer */
    return read(client_fd, buf, 200);
}

/**
 * @brief Target function representing a successful PIE/ASLR bypass.
 *
 * Never called during normal execution. Intended to be reached by overwriting
 * the saved return address of vuln() after recovering the stack canary and
 * runtime code pointer. Writes the success message back over client_fd and
 * terminates the child process cleanly.
 */
void win()
{
    write(client_fd, "ASLR bypassed\n", 14);
    exit(0);
}

/**
 * @brief Entry point. Initializes the TCP listening socket and forks per client connection.
 *
 * Binds to all interfaces on PORT, ignores SIGCHLD to prevent zombie child
 * processes, and enters an accept-fork loop. Each child handles one client via
 * vuln() and replies "OK\n" if vuln() returns cleanly with data read—serving
 * as a crash/no-crash oracle for byte-by-byte brute-forcing.
 *
 * @return 0 on normal termination (not reached under normal loop operation).
 */
int main()
{
    /* Create an IPv4 TCP socket */
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0)
    {
        perror("socket");
        exit(1);
    }

    /* Allow immediate port reuse across restarts (bypasses TIME_WAIT bind errors) */
    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    /* Configure server address structure: IPv4, 0.0.0.0 (INADDR_ANY), port 8080 */
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(PORT);

    /* Bind the socket to the configured interface and port */
    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
    {
        perror("bind");
        exit(1);
    }

    /* Mark the socket as passive with a pending connection backlog of 128 */
    if (listen(server_fd, 128) < 0)
    {
        perror("listen");
        exit(1);
    }

    /* Automatically reap terminated child processes so crashing exploit attempts do not leave zombies */
    signal(SIGCHLD, SIG_IGN);
    printf("Server listening on port %d...\n", PORT);
    fflush(stdout);

    /* Main connection accept loop */
    while (1)
    {
        client_fd = accept(server_fd, NULL, NULL);
        if (client_fd < 0)
        {
            perror("accept");
            continue;
        }

        /* Fork a child per connection; child inherits identical ASLR layout and stack canary */
        pid_t pid = fork();
        if (pid < 0)
        {
            perror("fork");
            close(client_fd);
        }
        else if (pid == 0)
        {
            /* Child process: close unused listening socket and service the client */
            close(server_fd);
            /* Send "OK\n" only if vuln() returns normally without triggering a crash or SSP abort */
            if (vuln() > 0)
                write(client_fd, "OK\n", 3);
            close(client_fd);
            exit(0);
        }
        else
            /* Parent process: close client socket handle and continue accepting connections */
            close(client_fd);
    }

    close(server_fd);
    return 0;
}