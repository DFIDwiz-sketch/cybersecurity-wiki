#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int passed;

static void require(int condition, const char *operation)
{
    if (!condition) {
        fprintf(stderr, "FAIL %s: errno=%d (%s)\n",
                operation, errno, strerror(errno));
        exit(EXIT_FAILURE);
    }
}

static void pass(const char *description)
{
    printf("PASS %s\n", description);
    ++passed;
}

int main(void)
{
    int plain = memfd_create("seal-lab-default", MFD_CLOEXEC);
    require(plain >= 0, "create default memfd");
    int mask = fcntl(plain, F_GET_SEALS);
    require(mask >= 0 && (mask & F_SEAL_SEAL), "read default F_SEAL_SEAL");
    require(fcntl(plain, F_ADD_SEALS, F_SEAL_GROW) == -1 && errno == EPERM,
            "default memfd rejects seal additions");
    require(write(plain, "A", 1) == 1, "default seal permits a data write");
    require(close(plain) == 0, "close default memfd");
    pass("default seal blocks new seals, not data writes");

    int fd = memfd_create("seal-lab-report", MFD_ALLOW_SEALING | MFD_CLOEXEC);
    require(fd >= 0, "create sealing-capable memfd");
    require(write(fd, "ABCD", 4) == 4, "write synthetic report");
    char *writer = mmap(NULL, 4, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    require(writer != MAP_FAILED, "create original shared writable mapping");
    require(fcntl(fd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE) == 0,
            "add future-write seal");

    writer[0] = 'Z';
    char report[4];
    require(pread(fd, report, sizeof(report), 0) == (ssize_t)sizeof(report) &&
            memcmp(report, "ZBCD", sizeof(report)) == 0,
            "observe change through original shared mapping");
    pass("an existing shared writer still updates the object");

    require(pwrite(fd, "Q", 1, 0) == -1 && errno == EPERM,
            "future-write seal rejects pwrite");
    pass("future-write seal blocks a new pwrite");

    void *new_writer = mmap(NULL, 4, PROT_WRITE, MAP_SHARED, fd, 0);
    require(new_writer == MAP_FAILED && errno == EPERM,
            "future-write seal rejects a new shared writable mapping");
    pass("future-write seal blocks a new writable shared mapping");

    require(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EBUSY,
            "write seal is busy while the original mapping exists");
    pass("write seal reports EBUSY with the existing shared writer");

    require(munmap(writer, 4) == 0, "release original shared writable mapping");
    const int stable = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK;
    require(fcntl(fd, F_ADD_SEALS, stable) == 0, "add write, grow and shrink seals");
    require(pwrite(fd, "Q", 1, 0) == -1 && errno == EPERM, "sealed data write is blocked");
    require(ftruncate(fd, 3) == -1 && errno == EPERM, "shrink is blocked");
    require(ftruncate(fd, 5) == -1 && errno == EPERM, "growth is blocked");
    require(pread(fd, report, sizeof(report), 0) == (ssize_t)sizeof(report) &&
            memcmp(report, "ZBCD", sizeof(report)) == 0,
            "read the stable report");
    pass("write and size seals are added after unmapping; report remains ZBCD");

    require(fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL) == 0, "freeze the seal set");
    require(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW) == -1 && errno == EPERM,
            "freeze rejects subsequent seal calls");
    pass("F_SEAL_SEAL freezes the existing seal set");

    int duplicate = dup(fd);
    require(duplicate >= 0, "duplicate memfd descriptor");
    mask = fcntl(fd, F_GET_SEALS);
    const int expected = stable | F_SEAL_FUTURE_WRITE | F_SEAL_SEAL;
    require(mask >= 0 && (mask & expected) == expected &&
            fcntl(duplicate, F_GET_SEALS) == mask, "compare seals across descriptors");
    require(close(duplicate) == 0, "close duplicated descriptor");
    require(close(fd) == 0, "close sealed object");
    pass("duplicated descriptor sees the same final seal mask");

    printf("%d kernel checks passed.\n", passed);
    return EXIT_SUCCESS;
}
