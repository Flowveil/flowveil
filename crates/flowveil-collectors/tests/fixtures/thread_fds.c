// Licensed under the Apache License, Version 2.0.
// Harmless Linux fixture: reads only a caller-provided temporary file.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static pthread_t leader;
static const char *input;
static int leader_exits;
static int wait_for_cutoff;

static void *read_file(void *unused) {
    (void)unused;
    if (leader_exits && pthread_join(leader, NULL)) _exit(81);
    if (leader_exits) {
        // The join wake can precede the kernel's final file-table release.
        // Wait for the leader's previously valid descriptor to disappear.
        char path[64], destination[128];
        snprintf(path, sizeof(path), "/proc/%ld/fd/1", (long)getpid());
        int attempts = 0;
        while (readlink(path, destination, sizeof(destination)) >= 0) {
            if (++attempts > 1000) _exit(86);
            usleep(1000);
        }
        if (errno != ENOENT) _exit(87);
    }
    if (!leader_exits && unshare(CLONE_FILES)) _exit(82);
    for (int i = 0; i < 10; i++) {
        int fd = open(input, O_RDONLY);
        if (fd < 0) _exit(83);
        if (!leader_exits) {
            if (dup2(fd, STDOUT_FILENO) != STDOUT_FILENO) _exit(84);
            if (fd != STDOUT_FILENO) close(fd);
            fd = STDOUT_FILENO;
        }
        char byte;
        if (read(fd, &byte, 1) != 1) _exit(85);
        close(fd);
    }
    if (wait_for_cutoff) sleep(10);
    if (leader_exits) _exit(7);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    input = argv[2];
    leader_exits = strcmp(argv[1], "private-fds") != 0;
    wait_for_cutoff = strcmp(argv[1], "leader-wait") == 0;
    leader = pthread_self();
    struct stat before, after;
    if (fstat(STDOUT_FILENO, &before)) return 3;
    pthread_t worker;
    if (pthread_create(&worker, NULL, read_file, NULL)) return 4;
    if (leader_exits) pthread_exit(NULL);
    if (pthread_join(worker, NULL)) return 5;
    if (fstat(STDOUT_FILENO, &after)) return 6;
    if (before.st_dev != after.st_dev || before.st_ino != after.st_ino) return 8;
    return 0;
}
