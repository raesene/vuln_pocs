/*
 * probe_vdso.c - standalone probe for the vDSO relocation primitives described in
 * Phrack #73 "Escaping from a Docker container through vDSO".
 *
 * Subcommands (each runs in a child so a crash is contained):
 *   maps                 dump [vvar]/[vdso] VMAs and their pagemap PFNs
 *   mprotect             can mprotect(2) make the vDSO writable? (expected: no)
 *   arch [addr]           relocate via arch_prctl(ARCH_MAP_VDSO_64)  (needs CHECKPOINT_RESTORE)
 *   mremap [addr]         relocate via mremap(MREMAP_FIXED)
 *   into [addr]           relocate the vDSO into 2 pages of a larger live mapping
 *                         (the shape a page-table exploit actually needs)
 *
 * Build static: gcc -O2 -static -o probe_vdso probe_vdso.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_arch_prctl
#define __NR_arch_prctl 158
#endif
#define ARCH_MAP_VDSO_64 0x2003
#define VDSO_TEXT_PAGES  2
#define AT_SYSINFO_EHDR  33

struct vma {
    unsigned long start, end;
    char name[32];
    char perms[8];
};

static int read_maps(struct vma *out, int max)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int n = 0;
    if (!f)
        return -1;
    while (fgets(line, sizeof line, f) && n < max) {
        unsigned long s, e;
        char perms[8], rest[400];
        if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %399[^\n]", &s, &e, perms, rest) < 3)
            continue;
        const char *nm = "";
        if (strstr(rest, "[vvar_vclock]"))
            nm = "[vvar_vclock]";
        else if (strstr(rest, "[vvar]"))
            nm = "[vvar]";
        else if (strstr(rest, "[vdso]"))
            nm = "[vdso]";
        if (!*nm)
            continue;
        out[n].start = s;
        out[n].end = e;
        snprintf(out[n].name, sizeof out[n].name, "%s", nm);
        snprintf(out[n].perms, sizeof out[n].perms, "%s", perms);
        n++;
    }
    fclose(f);
    return n;
}

static unsigned long pagemap_pfn(void *addr)
{
    int fd = open("/proc/self/pagemap", O_RDONLY);
    uint64_t ent = 0;
    off_t off = ((unsigned long)addr / 4096) * 8;
    if (fd < 0)
        return 0;
    if (pread(fd, &ent, 8, off) != 8) {
        close(fd);
        return 0;
    }
    close(fd);
    if (!(ent & (1ULL << 63)))
        return 0;
    return ent & ((1ULL << 55) - 1);
}

static unsigned long aux_vdso(void)
{
    FILE *f = fopen("/proc/self/auxv", "rb");
    unsigned long type, val;
    if (!f)
        return 0;
    while (fread(&type, sizeof type, 1, f) == 1 && fread(&val, sizeof val, 1, f) == 1) {
        if (type == AT_SYSINFO_EHDR) {
            fclose(f);
            return val;
        }
        if (type == 0)
            break;
    }
    fclose(f);
    return 0;
}

static void dump(const char *tag)
{
    struct vma v[16];
    int n = read_maps(v, 16);
    printf("-- %s: %d system VMAs\n", tag, n);
    for (int i = 0; i < n; i++)
        printf("   %-14s %016lx-%016lx %s pfn=%#lx\n", v[i].name, v[i].start,
               v[i].end, v[i].perms, pagemap_pfn((void *)v[i].start));
}

static int mode_maps(void)
{
    unsigned long a = aux_vdso();
    printf("AT_SYSINFO_EHDR=%#lx pfn=%#lx\n", a, pagemap_pfn((void *)a));
    dump("maps");
    return 0;
}

static int mode_mprotect(void)
{
    unsigned long vdso = aux_vdso();
    long pg = sysconf(_SC_PAGESIZE);
    int rc;
    printf("vdso=%#lx page=%ld\n", vdso, pg);
    if (!vdso)
        return 1;
    errno = 0;
    rc = mprotect((void *)vdso, pg, PROT_READ | PROT_WRITE);
    printf("mprotect(RW) -> %d errno=%d (%s)\n", rc, errno, strerror(errno));
    if (rc == 0) {
        volatile unsigned char *p = (unsigned char *)vdso;
        unsigned char old = p[0];
        printf("writing to vdso page (old=%02x)\n", old);
        p[0] = old;
        printf("write survived (value=%02x)\n", p[0]);
    }
    return 0;
}

static unsigned long find_vdso_vma(void)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long s, e;
        if (sscanf(line, "%lx-%lx", &s, &e) == 2 && strstr(line, "[vdso]")) {
            fclose(f);
            return s;
        }
    }
    fclose(f);
    return 0;
}

static int relocate(unsigned long target, int method)
{
    unsigned long vdso = aux_vdso();
    struct vma v[16];
    int n = read_maps(v, 16);
    unsigned long vstart = ~0UL, vend = 0;
    for (int i = 0; i < n; i++) {
        if (v[i].start < vstart)
            vstart = v[i].start;
        if (v[i].end > vend)
            vend = v[i].end;
    }
    if (!vdso) {
        dprintf(1, "no vdso found\n");
        return 1;
    }
    unsigned long old_pfn = pagemap_pfn((void *)vdso);
    printf("original vdso=%#lx pfn=%#lx\n", vdso, old_pfn);

    if (method == 1) { /* arch_prctl */
        /* arch_prctl refuses while any system mapping still exists */
        if (munmap((void *)vstart, vend - vstart) != 0) {
            printf("munmap system range failed: %s\n", strerror(errno));
            return 1;
        }
        errno = 0;
        long rc = syscall(__NR_arch_prctl, ARCH_MAP_VDSO_64, target);
        printf("arch_prctl(ARCH_MAP_VDSO_64, %#lx) = %ld errno=%d (%s)\n",
               target, rc, errno, strerror(errno));
        if (rc < 0)
            return 1;
        /* arch_prctl installs vvar+vvar_vclock+vdso; locate the real text VMA */
        unsigned long txt = find_vdso_vma();
        if (!txt) {
            printf("no [vdso] VMA after arch_prctl\n");
            return 1;
        }
        volatile unsigned char b = *(volatile unsigned char *)txt;
        printf("relocated text @%#lx = %02x %02x %02x %02x\n", txt,
               ((unsigned char *)txt)[0], ((unsigned char *)txt)[1],
               ((unsigned char *)txt)[2], ((unsigned char *)txt)[3]);
        (void)b;
        dump("after-arch");
        return 0;
    }

    /* mremap: move only the 2-page [vdso] text image */
    errno = 0;
    void *r = mremap((void *)vdso, VDSO_TEXT_PAGES * 4096, VDSO_TEXT_PAGES * 4096,
                     MREMAP_MAYMOVE | MREMAP_FIXED, (void *)target);
    printf("mremap(vdso=%#lx -> %#lx) = %p errno=%d (%s)\n", vdso, target, r, errno,
           strerror(errno));
    if (r == MAP_FAILED)
        return 1;
    printf("before fault: target pfn=%#lx\n", pagemap_pfn((void *)target));
    volatile unsigned char b = *(volatile unsigned char *)target; /* fault the PTE in */
    (void)b;
    printf("after  fault: target pfn=%#lx text=%02x %02x %02x %02x\n", pagemap_pfn((void *)target),
           ((unsigned char *)target)[0], ((unsigned char *)target)[1],
           ((unsigned char *)target)[2], ((unsigned char *)target)[3]);
    dump("after-mremap");
    return 0;
}

/* Reserve a 2 MiB region, touch all of it (so the leaf PTE page exists and is full),
 * then mremap the vDSO over two pages in the middle. This is the integration shape: the
 * destination sits inside a larger live mapping, so the leaf PTE page is not freed. */
static int mode_into(unsigned long base_hint)
{
    unsigned long vdso = aux_vdso();
    size_t region = 2UL << 20;
    unsigned char *base = mmap((void *)base_hint, region, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (base == MAP_FAILED) {
        printf("mmap region failed: %s\n", strerror(errno));
        return 1;
    }
    for (size_t i = 0; i < region; i += 4096)
        base[i] = 0x41;
    unsigned long target = (unsigned long)base + 8 * 4096;
    printf("region=%p-%p target=%#lx vdso=%#lx vdso_pfn=%#lx\n", base, base + region,
           target, vdso, pagemap_pfn((void *)vdso));
    printf("target pfn before=%#lx (anon page)\n", pagemap_pfn((void *)target));
    errno = 0;
    void *r = mremap((void *)vdso, VDSO_TEXT_PAGES * 4096, VDSO_TEXT_PAGES * 4096,
                     MREMAP_MAYMOVE | MREMAP_FIXED, (void *)target);
    printf("mremap -> %p errno=%d (%s)\n", r, errno, strerror(errno));
    if (r == MAP_FAILED)
        return 1;
    volatile unsigned char b = *(volatile unsigned char *)target;
    printf("after fault: target pfn=%#lx text=%02x %02x %02x %02x\n",
           pagemap_pfn((void *)target), ((unsigned char *)target)[0],
           ((unsigned char *)target)[1], ((unsigned char *)target)[2],
           ((unsigned char *)target)[3]);
    (void)b;
    /* the surrounding pages must still be our mapping */
    printf("neighbour before=%02x after=%02x (expect 41 41)\n", base[7 * 4096],
           base[10 * 4096]);
    dump("into");
    return 0;
}

static int mode_dump(unsigned long unused)
{
    (void)unused;
    unsigned long base = aux_vdso();
    int fd = open("/tmp/vdso.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (!base || fd < 0)
        return 1;
    ssize_t n = write(fd, (void *)base, 2 * 4096);
    close(fd);
    printf("dumped %zd bytes from %#lx to /tmp/vdso.bin\n", n, base);
    return n == 2 * 4096 ? 0 : 1;
}

static int fn_dump(unsigned long a) { return mode_dump(a); }

static int run_child(int (*fn)(unsigned long), unsigned long arg)
{
    pid_t pid = fork();
    if (pid == 0)
        _exit(fn(arg));
    int st = 0;
    waitpid(pid, &st, 0);
    printf("child status: %s %d\n", WIFSIGNALED(st) ? "signal" : "exit",
           WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
    return 0;
}

static int fn_maps(unsigned long a) { (void)a; return mode_maps(); }
static int fn_mprotect(unsigned long a) { (void)a; return mode_mprotect(); }
static int fn_arch(unsigned long a) { return relocate(a, 1); }
static int fn_mremap(unsigned long a) { return relocate(a, 0); }
static int fn_into(unsigned long a) { return mode_into(a); }

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) {
        fprintf(stderr, "usage: %s maps|mprotect|arch|mremap|into [addr]\n", argv[0]);
        return 2;
    }
    unsigned long addr = (argc > 2) ? strtoul(argv[2], NULL, 0) : 0x7f0000000000UL;
    if (!strcmp(argv[1], "maps"))
        return run_child(fn_maps, 0);
    if (!strcmp(argv[1], "mprotect"))
        return run_child(fn_mprotect, 0);
    if (!strcmp(argv[1], "arch"))
        return run_child(fn_arch, addr);
    if (!strcmp(argv[1], "mremap"))
        return run_child(fn_mremap, addr);
    if (!strcmp(argv[1], "into"))
        return run_child(fn_into, addr);
    if (!strcmp(argv[1], "dump"))
        return run_child(fn_dump, 0);
    return 2;
}
