// What a probe of system calls has to show, for tests/e2e.sh: a file that is not there,
// one that is, and what was written to it. With the argument `threads`, two threads do
// the same at once.
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void *use_files(void *unused)
{
    int missing = open("/nonexistent/abyss-e2e", O_RDONLY);
    int fd = open("/dev/null", O_WRONLY);
    long written = fd < 0 ? -1 : write(fd, "four", 4);
    if (fd >= 0)
        close(fd);
    return (void *)(missing < 0 && written == 4 ? unused : (void *)1);
}

int main(int argc, char **argv)
{
    void *failed = 0;
    if (argc > 1 && !strcmp(argv[1], "threads")) {
        pthread_t threads[2];
        for (int i = 0; i < 2; i++)
            pthread_create(&threads[i], 0, use_files, 0);
        for (int i = 0; i < 2; i++) {
            void *result;
            pthread_join(threads[i], &result);
            if (result)
                failed = result;
        }
    } else {
        failed = use_files(0);
    }
    printf("files %s\n", failed ? "failed" : "done");
    return failed != 0;
}
