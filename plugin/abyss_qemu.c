/*
 * abyss QEMU plugin: sampling profiler for programs running under qemu user-mode.
 *
 * The host's performance counters say nothing about an emulated program, and qemu's
 * gdbstub cannot interrupt a running one, so sampling happens inside the emulator:
 * every `period` executed guest instructions the plugin records the program counter and
 * walks the frame-pointer chain. Time is therefore measured in instructions, exactly and
 * reproducibly, not in seconds.
 *
 *   qemu-riscv64 -plugin abyss_qemu.so,out=samples.txt,period=1000000 ./program
 *
 * Output, one record per line, addresses in hex:
 *   S <vcpu> <pc> <ra> <return address>...   one sample; <ra> is the link register
 *   M <start> <end> <file offset> <path>     files the program has mapped
 *   X <start_code> <end_code> <path>         the program's own text range
 *   T <samples> <period>                     totals
 *
 * M and X records are written as soon as a sample needs them, not at the end, and the
 * file is flushed regularly: a program that is ended by a signal takes the emulator
 * with it, and no exit callback runs then. Only the T record needs a normal exit.
 *
 * Built on demand by `abyss prof record` against the qemu-plugin.h of the emulator in use.
 */

#include <glib.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define MAX_DEPTH 64
#define MAX_VCPUS 1024
#define MAX_MAPS 4096
/* Samples between flushes of the output, and between looks at the process map for a
 * program counter that no known mapping explains. */
#define FLUSH_EVERY 256

typedef struct {
    uint64_t count; /* instructions executed since the last sample */
} VcpuCount;

typedef struct {
    size_t n;
    uint64_t pcs[];
} TbInfo;

typedef struct {
    struct qemu_plugin_register *fp;
    struct qemu_plugin_register *ra;
} VcpuRegs;

static struct qemu_plugin_scoreboard *counts;
static qemu_plugin_u64 count_entry;
static uint64_t period = 1000000;
static uint64_t n_samples;
static FILE *out;
static GMutex lock;
static VcpuRegs regs[MAX_VCPUS];

/* Mappings already written as M records. */
static struct {
    uint64_t start, end;
} known[MAX_MAPS];
static size_t n_known;
static bool program_written;
static uint64_t last_map_scan; /* value of n_samples at the last look at the map */

static bool is_known(uint64_t addr)
{
    for (size_t i = 0; i < n_known; i++) {
        if (addr >= known[i].start && addr < known[i].end) {
            return true;
        }
    }
    return false;
}

/* Write an M record for every file mapping not written yet. Call with the lock held.
 *
 * With the default guest base of 0, guest addresses are host addresses and the process's
 * own map lists every file the program loaded. The emulator never runs guest pages
 * directly, so guest files are the mappings that are not executable on the host;
 * executable ones are the emulator's own code. */
static void write_new_mappings(void)
{
    if (!program_written) {
        const char *binary = qemu_plugin_path_to_binary();
        fprintf(out, "X %" PRIx64 " %" PRIx64 " %s\n", qemu_plugin_start_code(), qemu_plugin_end_code(),
                binary ? binary : "");
        program_written = true;
    }
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) {
        return;
    }
    char line[4096];
    while (fgets(line, sizeof(line), maps)) {
        unsigned long long start, end, offset;
        char perms[8], path[3072];
        path[0] = '\0';
        if (sscanf(line, "%llx-%llx %7s %llx %*s %*s %3071[^\n]", &start, &end, perms, &offset, path) < 4 ||
            strchr(perms, 'x') || path[0] != '/') {
            continue;
        }
        bool seen = false;
        for (size_t i = 0; i < n_known && !seen; i++) {
            seen = known[i].start == start && known[i].end == end;
        }
        if (seen || n_known == MAX_MAPS) {
            continue;
        }
        known[n_known].start = start;
        known[n_known].end = end;
        n_known++;
        fprintf(out, "M %llx %llx %llx %s\n", start, end, offset, path);
    }
    fclose(maps);
    fflush(out);
}

static bool read_reg(struct qemu_plugin_register *handle, GByteArray *buf, uint64_t *value)
{
    if (!handle) {
        return false;
    }
    g_byte_array_set_size(buf, 0);
    qemu_plugin_read_register(handle, buf);
    if (buf->len < 8) {
        return false;
    }
    memcpy(value, buf->data, 8);
    return true;
}

static void on_sample(unsigned int vcpu, void *userdata)
{
    TbInfo *tb = userdata;
    VcpuCount *c = qemu_plugin_scoreboard_find(counts, vcpu);
    /* The counter already includes this block; find the instruction that crossed. */
    uint64_t over = c->count >= period ? c->count - period : 0;
    size_t idx = over < tb->n ? tb->n - 1 - (size_t)over : 0;
    c->count = 0;

    uint64_t frames[MAX_DEPTH];
    size_t depth = 0;
    uint64_t fp = 0, ra = 0;
    g_autoptr(GByteArray) buf = g_byte_array_new();
    if (vcpu < MAX_VCPUS) {
        read_reg(regs[vcpu].fp, buf, &fp);
        read_reg(regs[vcpu].ra, buf, &ra);
    }
    /* RISC-V frame record: return address at fp-8, caller's frame pointer at fp-16. */
    while (depth < MAX_DEPTH && fp >= 16 && (fp & 7) == 0) {
        uint64_t saved[2];
        g_byte_array_set_size(buf, 0);
        if (!qemu_plugin_read_memory_vaddr(fp - 16, buf, 16) || buf->len < 16) {
            break;
        }
        memcpy(saved, buf->data, 16);
        if (saved[1] == 0) {
            break;
        }
        frames[depth++] = saved[1];
        if (saved[0] <= fp) {
            break; /* frames must move toward the stack base */
        }
        fp = saved[0];
    }

    g_mutex_lock(&lock);
    /* A program counter outside every mapping written so far: the program has loaded
     * something since. Look again, but not for every such sample: code that lives in no
     * file at all would make that a look per sample. */
    if (!is_known(tb->pcs[idx]) && (n_known == 0 || n_samples - last_map_scan >= FLUSH_EVERY)) {
        last_map_scan = n_samples;
        write_new_mappings();
    }
    fprintf(out, "S %u %" PRIx64 " %" PRIx64, vcpu, tb->pcs[idx], ra);
    for (size_t i = 0; i < depth; i++) {
        fprintf(out, " %" PRIx64, frames[i]);
    }
    fputc('\n', out);
    n_samples++;
    if (n_samples % FLUSH_EVERY == 0) {
        fflush(out);
    }
    g_mutex_unlock(&lock);
}

static void on_translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    /* Kept for the life of the process: a flushed block may still be running. */
    TbInfo *info = g_malloc(sizeof(TbInfo) + n * sizeof(uint64_t));
    info->n = n;
    for (size_t i = 0; i < n; i++) {
        info->pcs[i] = qemu_plugin_insn_vaddr(qemu_plugin_tb_get_insn(tb, i));
    }
    qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_ADD_U64, count_entry, n);
    qemu_plugin_register_vcpu_tb_exec_cond_cb(tb, on_sample, QEMU_PLUGIN_CB_R_REGS, QEMU_PLUGIN_COND_GE,
                                              count_entry, period, info);
}

static void on_vcpu_init(qemu_plugin_id_t id, unsigned int vcpu)
{
    if (vcpu >= MAX_VCPUS) {
        return;
    }
    g_autoptr(GArray) list = qemu_plugin_get_registers();
    for (guint i = 0; i < list->len; i++) {
        qemu_plugin_reg_descriptor *d = &g_array_index(list, qemu_plugin_reg_descriptor, i);
        if (!strcmp(d->name, "fp") || !strcmp(d->name, "s0") || !strcmp(d->name, "x8")) {
            regs[vcpu].fp = d->handle;
        } else if (!strcmp(d->name, "ra") || !strcmp(d->name, "x1")) {
            regs[vcpu].ra = d->handle;
        }
    }
}

static void on_plugin_exit(qemu_plugin_id_t id, void *userdata)
{
    g_mutex_lock(&lock);
    /* Whatever was loaded without ever being sampled as a leaf: callers up the stack. */
    write_new_mappings();
    fprintf(out, "T %" PRIu64 " %" PRIu64 "\n", n_samples, period);
    fclose(out);
    g_mutex_unlock(&lock);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv)
{
    const char *path = NULL;
    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) kv = g_strsplit(argv[i], "=", 2);
        if (!kv[0] || !kv[1]) {
            continue;
        }
        if (!strcmp(kv[0], "out")) {
            path = g_strdup(kv[1]);
        } else if (!strcmp(kv[0], "period")) {
            period = g_ascii_strtoull(kv[1], NULL, 10);
        }
    }
    if (!path || period == 0) {
        fprintf(stderr, "abyss_qemu: usage: -plugin abyss_qemu.so,out=<file>[,period=<instructions>]\n");
        return -1;
    }
    out = fopen(path, "w");
    if (!out) {
        fprintf(stderr, "abyss_qemu: cannot write %s\n", path);
        return -1;
    }
    counts = qemu_plugin_scoreboard_new(sizeof(VcpuCount));
    count_entry = qemu_plugin_scoreboard_u64_in_struct(counts, VcpuCount, count);
    qemu_plugin_register_vcpu_init_cb(id, on_vcpu_init);
    qemu_plugin_register_vcpu_tb_trans_cb(id, on_translate);
    qemu_plugin_register_atexit_cb(id, on_plugin_exit, NULL);
    return 0;
}
