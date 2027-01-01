/* A small TCP server standing in for a daemon, for the end-to-end checks of
 * `abyss run --for/--while` and `abyss prof record --pid`. It has deliberate defects.
 *
 *   srvd PORT [--no-handler | --ignore-term | --background]    serve on 127.0.0.1:PORT
 *   srvd --send PORT REQUEST...                                send requests, print replies
 *
 * Requests, one per line: "work N" (burn processor time), "name TEXT", "shift N",
 * "quit" (the server exits by itself).
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t stop_requested;
static void on_stop(int sig) { (void)sig; stop_requested = 1; }

__attribute__((noinline)) static double burn(long rounds)
{
    double sum = 0;
    for (long i = 1; i <= rounds * 1000000L; i++)
        sum += 1.0 / (double)i;
    return sum;
}

__attribute__((noinline)) static void greet(const char *name, char *reply, size_t size)
{
    char *copy = malloc(8);                 /* defect: the name may be longer than 8 bytes */
    strcpy(copy, name);
    snprintf(reply, size, "hello %s\n", copy);
    free(copy);
}

/* Returns 0 when the server should exit. */
static int handle(const char *request, char *reply, size_t size, long *served)
{
    (*served)++;
    if (strncmp(request, "work ", 5) == 0)
        snprintf(reply, size, "sum %.3f\n", burn(atol(request + 5)));
    else if (strncmp(request, "name ", 5) == 0)
        greet(request + 5, reply, size);
    else if (strncmp(request, "shift ", 6) == 0)
        snprintf(reply, size, "shifted %d\n", 1 << atoi(request + 6));   /* defect: count from input */
    else if (strcmp(request, "quit") == 0) {
        snprintf(reply, size, "bye\n");
        return 0;
    } else
        snprintf(reply, size, "unknown request\n");
    return 1;
}

static int connect_to(int port)
{
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        perror("connect");
        exit(1);
    }
    return fd;
}

static int send_requests(int port, int count, char **requests)
{
    int fd = connect_to(port);
    FILE *stream = fdopen(fd, "r+");
    char line[256];
    for (int i = 0; i < count; i++) {
        fprintf(stream, "%s\n", requests[i]);
        fflush(stream);
        if (!fgets(line, sizeof line, stream)) {
            fprintf(stderr, "no reply to `%s`\n", requests[i]);
            return 1;
        }
        fputs(line, stdout);
    }
    fclose(stream);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--send") == 0)
        return send_requests(atoi(argv[2]), argc - 3, argv + 3);
    if (argc < 2) {
        fprintf(stderr, "usage: srvd PORT [--no-handler|--ignore-term|--background] | srvd --send PORT REQUEST...\n");
        return 2;
    }
    const char *mode = argc > 2 ? argv[2] : "";
    if (strcmp(mode, "--background") == 0) {
        if (fork() > 0)
            return 0;                        /* the parent returns to whoever started it */
        setsid();
    }
    if (strcmp(mode, "--ignore-term") == 0)
        signal(SIGTERM, SIG_IGN);
    else if (strcmp(mode, "--no-handler") != 0) {
        struct sigaction sa = {0};
        sa.sa_handler = on_stop;             /* no SA_RESTART: accept() returns when asked to stop */
        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGINT, &sa, NULL);
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)atoi(argv[1]));
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(listener, 8) != 0) {
        perror("listen");
        return 1;
    }
    printf("listening on %s\n", argv[1]);
    fflush(stdout);

    long served = 0;
    int running = 1;
    while (running && !stop_requested) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0)
            continue;                        /* interrupted by a signal: look at the flag */
        FILE *stream = fdopen(fd, "r+");
        char line[256], reply[256];
        while (running && !stop_requested && fgets(line, sizeof line, stream)) {
            line[strcspn(line, "\n")] = 0;
            running = handle(line, reply, sizeof reply, &served);
            fputs(reply, stream);
            fflush(stream);
        }
        fclose(stream);
    }
    printf("stopping after %ld requests\n", served);
    return 0;
}
