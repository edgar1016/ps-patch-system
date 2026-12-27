#include "server_120hz_patch.hpp"
#include "../shared/memory.h"
#include "../shared/proc_rw.h"
#include "../shared/notify.h"
#include "../shared/evlog.h"
#include "../shared/app_info.h"

#include <time.h>

extern "C" int sceKernelUsleep(int);

#if defined(__PROSPERO__)
bool patch_120hz::patch_120hz_context::isUCC(const uint32_t name)
{
    switch (name)
    {
        case sid("CUSA01399"):
        case sid("CUSA02320"):
        case sid("CUSA02343"):
        case sid("CUSA02344"):
        case sid("CUSA02826"):
        // PSN
        case sid("CUSA03280"):
        case sid("CUSA03281"):
        case sid("CUSA03282"):
        {
            return true;
        }
        default:
        {
            break;
        }
    }
    return false;
}

namespace
{
// One imported function we want to redirect to our shellcode.
struct hook_target
{
    const char* name;
    uintptr_t real_addr;  // what the game's import slots currently point at
    uintptr_t hook_addr;  // our replacement inside the uploaded shellcode
    uint32_t patched;     // number of import slots redirected
};

constexpr size_t kScanChunk = 256 * 1024;
constexpr size_t kScanPage = 0x1000;
constexpr size_t kScanYieldEvery = 4 * 1024 * 1024;

// Redirect every 8-byte aligned slot in [addr, addr + len) that holds a target's
// real address. `len` must be a multiple of 8 and fit in `buf`.
static void redirect_slots_in_block(const int pid, const uintptr_t addr, const size_t len, uint8_t* buf, hook_target* targets, const size_t target_n)
{
    if (userland_copyout(pid, addr, buf, len) != 0)
    {
        // Part of the block may be unmapped: retry it page by page.
        if (len <= kScanPage)
        {
            return;
        }
        uintptr_t p = addr;
        const uintptr_t end = addr + len;
        while (p < end)
        {
            uintptr_t next = (p & ~(uintptr_t)(kScanPage - 1)) + kScanPage;
            if (next > end)
            {
                next = end;
            }
            redirect_slots_in_block(pid, p, next - p, buf, targets, target_n);
            p = next;
        }
        return;
    }
    const uint64_t* slots = (const uint64_t*)buf;
    const size_t slot_n = len / sizeof(uint64_t);
    for (size_t i = 0; i < slot_n; i++)
    {
        for (size_t t = 0; t < target_n; t++)
        {
            if (slots[i] == targets[t].real_addr)
            {
                const uintptr_t slot_addr = addr + i * sizeof(uint64_t);
                if (userland_copyin(pid, &targets[t].hook_addr, slot_addr, sizeof(targets[t].hook_addr)) == 0)
                {
                    targets[t].patched++;
                }
                printf("redirected %s slot 0x%lx\n", targets[t].name, slot_addr);
                break;
            }
        }
    }
}

// Single pass over a memory range, checking all targets at once.
static void redirect_slots_in_range(const int pid, const uintptr_t start, const size_t size, uint8_t* buf, hook_target* targets, const size_t target_n)
{
    // import slots are 8-byte aligned
    uintptr_t p = (start + 7) & ~(uintptr_t)7;
    const uintptr_t end = (start + size) & ~(uintptr_t)7;
    size_t since_yield = 0;
    while (p < end)
    {
        size_t len = end - p;
        if (len > kScanChunk)
        {
            len = kScanChunk;
        }
        redirect_slots_in_block(pid, p, len, buf, targets, target_n);
        p += len;
        since_yield += len;
        if (since_yield >= kScanYieldEvery)
        {
            since_yield = 0;
            sceKernelUsleep(1);
        }
    }
}

static bool data_segment_valid(const dynlib_info& info)
{
    const uintptr_t map_start = info.obj.mapbase;
    const uintptr_t map_end = info.obj.mapbase + info.obj.mapsize;
    const uintptr_t data_start = info.obj.database;
    const uintptr_t data_end = info.obj.database + info.obj.datasize;
    return info.obj.datasize > 0 && data_start >= map_start && data_end <= map_end && data_end > data_start;
}

// Title ID of pid for log lines, "?" if unknown.
static const char* title_of(const int pid, char (&out)[16])
{
    app_info_t info = {};
    if (sceKernelGetAppInfo(pid, &info) == 0 && info.title_id[0])
    {
        snprintf(out, sizeof(out), "%.9s", info.title_id);
    }
    else
    {
        snprintf(out, sizeof(out), "?");
    }
    return out;
}

static uint64_t monotonic_ms()
{
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
}  // namespace

void patch_120hz::patch_120hz_context::apply_videoout_hooks()
{
    notify(__FUNCSIG__ ": searching for functions...");
    const uint64_t t_start = monotonic_ms();

    // Resolve the real function addresses once, instead of once per module.
    hook_target targets[4] = {};
    size_t target_n = 0;
    const auto add_target = [&](const char* name, const uint32_t lib_handle, const uintptr_t hook_addr)
    {
        const uintptr_t real_addr = kernel_dynlib_dlsym(m_pid, lib_handle, name);
        if (!real_addr)
        {
            printf("can't find symbol %s with handle 0x%08x\n", name, lib_handle);
            return;
        }
        targets[target_n++] = {name, real_addr, hook_addr, 0};
    };
    add_target("sceVideoOutOpen", m_vo_handle, codebase + sym_hook(sceVideoOutOpen));
    add_target("sceVideoOutRegisterBuffers", m_vo_handle, codebase + sym_hook(sceVideoOutRegisterBuffers));
    if (m_vdec2)
    {
        add_target("sceVideodec2CreateDecoder", m_vdec2_handle, codebase + sym_hook(sceVideodec2CreateDecoder));
        add_target("sceVideodec2DeleteDecoder", m_vdec2_handle, codebase + sym_hook(sceVideodec2DeleteDecoder));
    }
    if (target_n == 0)
    {
        char title[16];
        notify(__FUNCSIG__ ": no VideoOut symbols found, skipping");
        evlog("120hz pid %d %s: no VideoOut symbols found, not hooked", m_pid, title_of(m_pid, title));
        return;
    }

    uint8_t* buf = (uint8_t*)malloc(kScanChunk);
    if (!buf)
    {
        char title[16];
        notify(__FUNCSIG__ ": out of memory");
        evlog("120hz pid %d %s: out of memory, not hooked", m_pid, title_of(m_pid, title));
        return;
    }

    uint32_t modules[256] = {};
    const ssize_t module_count = (ssize_t)kernel_dynlib_handle_list(m_pid, modules, _countof(modules));
    // Pass 1: import slots live in each module's data segment, which is far
    // smaller than the whole module. Modules without valid data segment info
    // are scanned in full.
    for (ssize_t i = 0; i < module_count; i++)
    {
        if (modules[i] == m_vo_handle)
        {
            continue;
        }
        dynlib_info info = {};
        if (kernel_dynlib_info2(m_pid, modules[i], &info) != 0)
        {
            continue;
        }
        if (data_segment_valid(info))
        {
            redirect_slots_in_range(m_pid, info.obj.database, info.obj.datasize, buf, targets, target_n);
        }
        else
        {
            redirect_slots_in_range(m_pid, info.obj.mapbase, info.obj.mapsize, buf, targets, target_n);
        }
    }

    // Pass 2 (safety net): if the data segment scan hooked neither VideoOut
    // function, scan every module in full, like the original code did.
    bool fallback = false;
    if (targets[0].patched == 0 && (target_n < 2 || targets[1].patched == 0))
    {
        fallback = true;
        for (ssize_t i = 0; i < module_count; i++)
        {
            if (modules[i] == m_vo_handle)
            {
                continue;
            }
            dynlib_info info = {};
            if (kernel_dynlib_info2(m_pid, modules[i], &info) == 0)
            {
                redirect_slots_in_range(m_pid, info.obj.mapbase, info.obj.mapsize, buf, targets, target_n);
            }
        }
    }
    free(buf);

    const unsigned long took_ms = (unsigned long)(monotonic_ms() - t_start);
    const uint32_t n_open = targets[0].patched;
    const uint32_t n_regbuf = target_n > 1 ? targets[1].patched : 0;
    const char* fallback_s = fallback ? " (full scan fallback)" : "";
    const char* verdict = (n_open || n_regbuf) ? "" : " - NOT HOOKED";
    notify(__FUNCSIG__ ": done in %lu ms%s\n"
           "Open %u RegisterBuffers %u",
           took_ms,
           fallback_s,
           n_open,
           n_regbuf);
    char title[16];
    title_of(m_pid, title);
    if (m_vdec2)
    {
        evlog("120hz pid %d %s: %lu ms%s, Open %u RegisterBuffers %u, vdec2 Create %u Delete %u%s",
              m_pid, title, took_ms, fallback_s, n_open, n_regbuf,
              target_n > 2 ? targets[2].patched : 0, target_n > 3 ? targets[3].patched : 0, verdict);
    }
    else
    {
        evlog("120hz pid %d %s: %lu ms%s, Open %u RegisterBuffers %u%s",
              m_pid, title, took_ms, fallback_s, n_open, n_regbuf, verdict);
    }
}

void patch_120hz::patch_120hz_context::apply_vdec2_hooks()
{
    notify(__FUNCSIG__ ": searching for functions, this will take sometime...");
    notify(__FUNCSIG__ ": finalize");
}

bool patch_120hz::patch_120hz_context::upload_symbols()
{
    codebase = m_videoout->obj.eh_frame;
    uint8_t code_copy[sizeof(shellcode)];
    memcpy(code_copy, shellcode, sizeof(shellcode));

    static struct sym_entry usual_symlist[] = {
        sym(sceVideoOutOpen, 0),
        sym(sceVideoOutSetFlipRate, 0),
        sym(sceVideoOutConfigureOutput, 0),
        sym(sceVideoOutIsOutputSupported, 0),
        sym(sceVideoOutRegisterBuffers, 0),
        sym(memset, 0x2),
        sym(vsnprintf, 0x2),
        sym(strlen, 0x2),
        sym(printf, 0x2),
        sym(sceKernelSendNotificationRequest, 0x2001),
        sym(strerror, 0x2),
        sym(strncpy, 0x2),
    };

    for (size_t i = 0; i < _countof(usual_symlist); i++)
    {
        switch (sid(usual_symlist[i].name))
        {
            case sid("sceVideoOutOpen"):
            case sid("sceVideoOutSetFlipRate"):
            case sid("sceVideoOutConfigureOutput"):
            case sid("sceVideoOutIsOutputSupported"):
            case sid("sceVideoOutRegisterBuffers"):
            {
                usual_symlist[i].handle = (uint32_t)m_videoout->obj.handle;
                break;
            }
            default:
            {
                break;
            }
        }
    }
    int sym_r = 0;
    sym_r = write_syms(m_pid, code_copy, usual_symlist, _countof(usual_symlist));
    if (sym_r == 0)
    {
        printf("upload %ld usual_symlist okay!\n", _countof(usual_symlist));
    }
    else
    {
        char title[16];
        printf("failed to upload %d usual_symlist\n", sym_r);
        evlog("120hz pid %d %s: resolving VideoOut symbols failed (%d), not hooked", m_pid, title_of(m_pid, title), sym_r);
        return false;
    }
    if (m_vdec2)
    {
        static struct sym_entry vdec2_symlist[] = {
            sym(sceVideodec2CreateDecoder, 0),
            sym(sceVideodec2DeleteDecoder, 0),
        };
        for (size_t i = 0; i < _countof(vdec2_symlist); i++)
        {
            switch (sid(vdec2_symlist[i].name))
            {
                case sid("sceVideodec2CreateDecoder"):
                case sid("sceVideodec2DeleteDecoder"):
                {
                    const uint32_t h = (uint32_t)m_vdec2->obj.handle;
                    vdec2_symlist[i].handle = h;
                    break;
                }
                default:
                {
                    break;
                }
            }
        }
        sym_r = write_syms(m_pid, code_copy, vdec2_symlist, _countof(vdec2_symlist));
        if (sym_r == 0)
        {
            printf("upload %ld vdec2_symlist okay!\n", _countof(vdec2_symlist));
        }
        else
        {
            char title[16];
            printf("failed to upload %d vdec2_symlist\n", sym_r);
            evlog("120hz pid %d %s: resolving Videodec2 symbols failed (%d), not hooked", m_pid, title_of(m_pid, title), sym_r);
            return false;
        }
    }
    debugf("codebase: %lx\n", codebase);
    const int copy_r = userland_copyin(m_pid, code_copy, codebase, sizeof(code_copy));
    if (copy_r != 0)
    {
        char title[16];
        evlog("120hz pid %d %s: writing hook code at 0x%lx failed (%d), not hooked", m_pid, title_of(m_pid, title), codebase, copy_r);
        return false;
    }
    return true;
}

void patch_120hz::patch_120hz_context::run_120hz_videoout_patch()
{
    const int pid = m_pid;
    const int kMaxProt = (PROT_EXEC | PROT_READ | PROT_WRITE);
    char title[16];
    const int vo_prot = kernel_mprotect(pid, m_videoout->obj.mapbase, m_videoout->obj.mapsize, kMaxProt);
    if (vo_prot != 0)
    {
        // the hook code lives in libSceVideoOut: without exec rights the game would crash on its first call
        evlog("120hz pid %d %s: mprotect libSceVideoOut failed (%d), not hooked", pid, title_of(pid, title), vo_prot);
        return;
    }
    if (m_vdec2)
    {
        const int vdec_prot = kernel_mprotect(pid, m_vdec2->obj.mapbase, m_vdec2->obj.mapsize, kMaxProt);
        if (vdec_prot != 0)
        {
            evlog("120hz pid %d %s: mprotect libSceVideodec2 failed (%d)", pid, title_of(pid, title), vdec_prot);
        }
    }
    // never point the game at hook code that isn't fully in place
    if (!upload_symbols())
    {
        return;
    }
    apply_videoout_hooks();
    if (ucc.isUCC_TitleID && m_vdec2)
    {
        apply_vdec2_hooks();
    }
}
#endif
