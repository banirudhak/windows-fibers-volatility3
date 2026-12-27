#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* At capture time the original thread is current, four workers are paused and three have never run. */
enum {
    SUSPENDED_COUNT = 4,
    UNSTARTED_COUNT = 3,
    DELETED_COUNT = 2,
    LIVE_COUNT = 8,
    SLOT_COUNT = 3
};

typedef struct {
    PVOID address;
    unsigned id;
    unsigned runs;
    int ready;
    int markers[SLOT_COUNT];
} FiberRecord;

static FiberRecord fibers[LIVE_COUNT];
static uintptr_t deleted_addresses[DELETED_COUNT];
static DWORD slots[SLOT_COUNT];
static unsigned cleanup_counts[SLOT_COUNT];

static VOID WINAPI cleanup0(PVOID value)
{
    if (value != NULL)
        ++cleanup_counts[0];
}

static VOID WINAPI cleanup1(PVOID value)
{
    if (value != NULL)
        ++cleanup_counts[1];
}

static VOID WINAPI cleanup2(PVOID value)
{
    if (value != NULL)
        ++cleanup_counts[2];
}

static PFLS_CALLBACK_FUNCTION callbacks[SLOT_COUNT] = {
    cleanup0, cleanup1, cleanup2
};

static int populate(FiberRecord *record, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        record->markers[i] =
            (int)(1000 + record->id * 10 + i);

        if (!FlsSetValue(slots[i], &record->markers[i]))
            return 0;

        if (FlsGetValue(slots[i]) != &record->markers[i])
            return 0;
    }

    return 1;
}

/* Each worker yields back to the original fiber with its own FLS values still set. */
static VOID WINAPI worker(PVOID parameter)
{
    FiberRecord *record = parameter;

    ++record->runs;

    record->ready =
        GetCurrentFiber() == record->address &&
        populate(record, record->id == 4 ? 3 : 2);

    for (;;)
        SwitchToFiber(fibers[0].address);
}

static VOID WINAPI unused_worker(PVOID parameter)
{
    (void)parameter;

    /* These fibers must never execute during the experiment. */
    abort();
}

/* Report expectations from the live program before taking the memory sample. */
static int write_truth(const char *path, int control)
{
    FILE *fp = fopen(path, "w");

    if (!fp)
        return 0;

    fprintf(fp, "{\n");
    fprintf(fp, "  \"pid\": %lu,\n",
            (unsigned long)GetCurrentProcessId());
    fprintf(fp, "  \"tid\": %lu,\n",
            (unsigned long)GetCurrentThreadId());
    fprintf(fp, "  \"pointer_width\": %zu,\n",
            sizeof(void *) * 8);
    fprintf(fp, "  \"mode\": \"%s\",\n", control ? "control" : "fibers");
    if (control) {
        fprintf(fp, "  \"live_fibers\": 0, \"fibers\": [], \"callbacks\": [],\n");
        fprintf(fp, "  \"deleted_fibers\": [], \"harness_populated_slots\": 0\n}\n");
        int ok = !ferror(fp);
        return fclose(fp) == 0 && ok;
    }
    fprintf(fp, "  \"worker_address\": \"0x%" PRIxPTR "\",\n", (uintptr_t)worker);
    fprintf(fp, "  \"unused_worker_address\": \"0x%" PRIxPTR "\",\n", (uintptr_t)unused_worker);
    fprintf(fp, "  \"live_fibers\": %d,\n", LIVE_COUNT);
    fprintf(fp, "  \"fibers\": [\n");

    for (unsigned i = 0; i < LIVE_COUNT; ++i) {
        FiberRecord *r = &fibers[i];

        const char *state =
            i == 0 ? "active" :
            i <= SUSPENDED_COUNT ? "suspended" :
            "never_executed";

        unsigned populated =
            i == 0 ? 3 :
            i <= 3 ? 2 :
            i == 4 ? 3 : 0;

        fprintf(fp,
            "    {\"id\": %u, \"address\": \"0x%" PRIxPTR
            "\", \"state\": \"%s\", \"runs\": %u, "
            "\"slots\": [",
            i, (uintptr_t)r->address, state, r->runs);

        for (unsigned j = 0; j < populated; ++j) {
            fprintf(fp,
                "%s{\"index\": %lu, "
                "\"value_address\": \"0x%" PRIxPTR
                "\", \"marker\": %d}",
                j ? ", " : "",
                (unsigned long)slots[j],
                (uintptr_t)&r->markers[j],
                r->markers[j]);
        }

        fprintf(fp, "]}%s\n",
                i + 1 == LIVE_COUNT ? "" : ",");
    }

    fprintf(fp, "  ],\n");
    fprintf(fp, "  \"callbacks\": [\n");

    for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        fprintf(fp,
            "    {\"index\": %lu, "
            "\"address\": \"0x%" PRIxPTR "\"}%s\n",
            (unsigned long)slots[i],
            (uintptr_t)callbacks[i],
            i + 1 == SLOT_COUNT ? "" : ",");
    }

    fprintf(fp, "  ],\n");
    fprintf(fp, "  \"deleted_fibers\": [");

    for (unsigned i = 0; i < DELETED_COUNT; ++i) {
        fprintf(fp, "%s\"0x%" PRIxPTR "\"",
                i ? ", " : "", deleted_addresses[i]);
    }

    fprintf(fp, "],\n");
    fprintf(fp, "  \"harness_populated_slots\": 12\n");
    fprintf(fp, "}\n");

    int ok = !ferror(fp);

    if (fclose(fp) != 0)
        ok = 0;

    return ok;
}

int main(int argc, char **argv)
{
    unsigned allocated = 0;
    int result = EXIT_FAILURE;
    PVOID temporary[DELETED_COUNT] = {NULL};

    const char *report =
        argc > 1 ? argv[1] : "ground_truth.json";

    if (sizeof(void *) != 8) {
        fprintf(stderr, "Expected a 64-bit executable.\n");
        return EXIT_FAILURE;
    }

    if (argc > 3 || (argc == 3 && strcmp(argv[2], "--control") != 0)) {
        fprintf(stderr, "Usage: fiber_contest_demo.exe [report.json [--control]]\n");
        return EXIT_FAILURE;
    }
    /* The control must reach READY without converting this thread or allocating any slots. */
    if (argc == 3) {
        if (IsThreadAFiber() || !write_truth(report, 1))
            return EXIT_FAILURE;
        puts("READY: no harness fibers or callbacks. Acquire memory before pressing Enter.");
        fflush(stdout);
        return getchar() == EOF ? EXIT_FAILURE : EXIT_SUCCESS;
    }

    fibers[0].address = ConvertThreadToFiber(NULL);

    if (!fibers[0].address) {
        fprintf(stderr, "ConvertThreadToFiber failed.\n");
        return EXIT_FAILURE;
    }

    for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        slots[i] = FlsAlloc(callbacks[i]);

        if (slots[i] == FLS_OUT_OF_INDEXES)
            goto cleanup;

        ++allocated;
    }

    if (!populate(&fibers[0], SLOT_COUNT))
        goto cleanup;

    fibers[0].ready = 1;

    for (unsigned i = 1; i < LIVE_COUNT; ++i) {
        fibers[i].id = i;

        fibers[i].address = CreateFiber(
            0,
            i <= SUSPENDED_COUNT ? worker : unused_worker,
            &fibers[i]);

        if (!fibers[i].address)
            goto cleanup;

        if (i <= SUSPENDED_COUNT) {
            SwitchToFiber(fibers[i].address);

            if (!fibers[i].ready ||
                fibers[i].runs != 1 ||
                GetCurrentFiber() != fibers[0].address)
                goto cleanup;
        }
    }

    /* Allocate both controls before freeing either one so their addresses stay distinct. */
    for (unsigned i = 0; i < DELETED_COUNT; ++i) {
        temporary[i] = CreateFiber(0, unused_worker, NULL);

        if (!temporary[i])
            goto cleanup;

        deleted_addresses[i] = (uintptr_t)temporary[i];
    }

    for (unsigned i = 0; i < DELETED_COUNT; ++i) {
        DeleteFiber(temporary[i]);
        temporary[i] = NULL;
    }

    for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        if (FlsGetValue(slots[i]) != &fibers[0].markers[i])
            goto cleanup;
    }

    if (!write_truth(report, 0)) {
        fprintf(stderr, "Ground-truth report failed.\n");
        goto cleanup;
    }

    puts("========== FIBER GROUND TRUTH ==========");
    printf("PID=%lu\n", (unsigned long)GetCurrentProcessId());
    printf("TID=%lu\n", (unsigned long)GetCurrentThreadId());

    for (unsigned i = 0; i < LIVE_COUNT; ++i) {
        printf("FIBER[%u]=%p STATE=%s RUNS=%u\n",
            i, fibers[i].address,
            i == 0 ? "ACTIVE" :
            i <= SUSPENDED_COUNT ? "SUSPENDED" :
            "NEVER_EXECUTED",
            fibers[i].runs);
    }

    for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        printf("FLS[%u] INDEX=%lu CALLBACK=0x%" PRIxPTR "\n",
            i, (unsigned long)slots[i],
            (uintptr_t)callbacks[i]);
    }

    puts("LIVE_FIBERS=8");
    puts("DELETED_FIBERS=2");
    puts("HARNESS_FLS_CALLBACKS=3");
    puts("HARNESS_POPULATED_SLOTS=12");

    printf("GROUND_TRUTH_FILE=%s\n", report);
    /* Do not release the fibers until the operator finishes acquiring memory. */
    puts("READY: acquire memory before pressing Enter.");
    fflush(stdout);

    if (getchar() != EOF)
        result = EXIT_SUCCESS;

cleanup:

    if (result != EXIT_SUCCESS)
        fprintf(stderr, "Experiment failed or was interrupted.\n");

    for (unsigned i = 0; i < DELETED_COUNT; ++i) {
        if (temporary[i])
            DeleteFiber(temporary[i]);
    }

    for (unsigned i = 1; i < LIVE_COUNT; ++i) {
        if (fibers[i].address)
            DeleteFiber(fibers[i].address);
    }

    while (allocated > 0) {
        --allocated;

        if (!FlsFree(slots[allocated]))
            result = EXIT_FAILURE;
    }

    if (!ConvertFiberToThread())
        result = EXIT_FAILURE;

    printf("CLEANUP_COUNTS=%u,%u,%u\n",
        cleanup_counts[0],
        cleanup_counts[1],
        cleanup_counts[2]);

    if (cleanup_counts[0] != 5 ||
        cleanup_counts[1] != 5 ||
        cleanup_counts[2] != 2)
        result = EXIT_FAILURE;

    printf("EXIT_STATUS=%d\n", result);

    return result;
}
