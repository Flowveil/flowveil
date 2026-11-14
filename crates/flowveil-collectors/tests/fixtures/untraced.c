// Licensed under the Apache License, Version 2.0.
// A regression fixture: a mistakenly allowed child writes one temporary marker
// and exits immediately; its parent reaps it. No persistent helper is created.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    alarm(3);
    long child;
    if (strcmp(argv[1], "clone3") == 0) {
        uint64_t args[11] = {0};
        args[0] = CLONE_UNTRACED;
        args[4] = SIGCHLD;
        child = syscall(SYS_clone3, args, sizeof(args));
    } else {
        child = syscall(SYS_clone, CLONE_UNTRACED | SIGCHLD, 0, 0, 0, 0);
    }
    if (child < 0) return 3;
    if (child == 0) {
        alarm(2);
        int fd = open(argv[2], O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) close(fd);
        _exit(0);
    }
    return waitpid((int)child, 0, 0) < 0 ? 4 : 0;
}
