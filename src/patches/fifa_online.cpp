// FIFA 13 Wii U online on the Protarium server (EA BlazeSDK 3.19.06, fifazf.rpx).
//
// The redirector connect (fn 0x030e1d28 -> 0x030dc738 host, port, secure) passes `secure` in r6 (`li r6, 1`);
// `li r6, 0` makes it plain TCP, and the main connection then follows the redirector's SECU field (the server sends 0).
// Same change as nfs_online.cpp. Only the RPX of the update (the code a console runs) was analysed; the site is
// verified word by word first and the patch is skipped as a whole on any other build.
#include "fifa_online.h"

#include <coreinit/title.h>
#include <string_view>

#include "Notification.h"
#include "config.h"
#include "utils/logger.h"
#include "utils/replace_mem.h"
#include "utils/rpl_info.h"
#include <coreinit/exception.h>
#include <coreinit/memorymap.h>
#include <coreinit/fastmutex.h>
#include <coreinit/debug.h>
#include <cstdio>

using namespace std::string_view_literals;

const uint64_t FIFA_TITLE_IDS[] = {0x00050000'1010ee00ull, 0x00050000'1010d900ull};

// FIFA 13 EUR base = 0x1010ee00 (the only one seen); other regions are caught by the instruction check below.
static const uint32_t SECURE_SITE   = 0x030e1e24;
static const uint32_t SECURE_ORIG   = 0x38c00001; // li r6, 1
static const uint32_t SECURE_NEW    = 0x38c00000; // li r6, 0
static const uint32_t SECURE_BEFORE = 0x7fa9eb78; // mr r9, r29
static const uint32_t SECURE_AFTER  = 0x38e10018; // addi r7, r1, 24
static const uint32_t SECURE_CALL   = 0x4bffa909; // bl 0x030dc738 (2 words after the site)

// Crash reporter (debug): on a DSI/ISI/program exception show the faulting PC/LR + a short back-trace (runtime addresses =
// the RPX virtual addresses used by the RE tools, .text starts at 0x02000020) via OSFatal, so the console screen tells us
// where FIFA 13 dies after its Blaze data phase. ponytail: debug-only (off in release builds), remove once online is stable.
#ifdef INKAY_DEBUG_CRASH_REPORTER
BOOL fifaCrash(OSContext *ctx, const char *what) {
    static char buf[768];
    int n = snprintf(buf, sizeof buf, "FIFA13 %s\nPC %08X LR %08X CTR %08X\nDAR %08X DSISR %08X\nr3 %08X r4 %08X r31 %08X\nstack:",
                     what, ctx->srr0, ctx->lr, ctx->ctr, ctx->dar, ctx->dsisr, ctx->gpr[3], ctx->gpr[4], ctx->gpr[31]);
    uint32_t sp = ctx->gpr[1];
    for (int i = 0; i < 14 && n < (int) sizeof buf - 12; i++) {
        if (!sp || (sp & 3) || !OSIsAddressValid(sp) || !OSIsAddressValid(sp + 4)) break;
        uint32_t next = *(uint32_t *) sp;
        if (!next || (next & 3) || !OSIsAddressValid(next + 4)) break;
        n += snprintf(buf + n, sizeof buf - n, "%s%08X", i % 5 ? " " : "\n", *(uint32_t *) (next + 4));
        sp = next;
    }
    OSFatal(buf);
    return FALSE;
}
BOOL fifaDsi(OSContext *c) { return fifaCrash(c, "DSI"); }
BOOL fifaIsi(OSContext *c) { return fifaCrash(c, "ISI"); }
BOOL fifaProg(OSContext *c) { return fifaCrash(c, "PROGRAM"); }
#endif

void patch_fifa_online() {
    const uint64_t title_id = OSGetTitleID();
    bool known = false;
    // no 'already applied' guard: the plugin outlives game launches, every launch has fresh (unpatched) memory
    for (const uint64_t id : FIFA_TITLE_IDS) known |= (title_id == id);
    if (!known) return;

    if (!Config::connect_to_network) return;

    // the loader lists the RPX by its internal name (fifazf.rpx), not the file name on disk
    const auto rpx = search_for_rpl("fifazf.rpx"sv);
    if (!rpx) {
        DEBUG_FUNCTION_LINE("FIFA 13 patch skipped: fifazf.rpx not found or not loaded");
        ShowNotification("FIFA 13: fifazf.rpx not found or not loaded, patch skipped");
        return;
    }
#ifdef INKAY_DEBUG_CRASH_REPORTER
    OSSetExceptionCallbackEx(OS_EXCEPTION_MODE_GLOBAL_ALL_CORES, OS_EXCEPTION_TYPE_DSI, fifaDsi);
    OSSetExceptionCallbackEx(OS_EXCEPTION_MODE_GLOBAL_ALL_CORES, OS_EXCEPTION_TYPE_ISI, fifaIsi);
    OSSetExceptionCallbackEx(OS_EXCEPTION_MODE_GLOBAL_ALL_CORES, OS_EXCEPTION_TYPE_PROGRAM, fifaProg);
#endif
    auto *site = static_cast<uint32_t *>(rpl_addr(*rpx, SECURE_SITE));
    if (site[-1] != SECURE_BEFORE || site[1] != SECURE_AFTER || site[3] != SECURE_CALL ||
        (*site != SECURE_ORIG && *site != SECURE_NEW)) {
        DEBUG_FUNCTION_LINE("FIFA 13: code differs from the analysed update (%08x %08x %08x), patch skipped", site[-1], *site, site[1]);
        ShowNotification("FIFA 13: game code differs from the analysed update, patch skipped");
        return;
    }
    if (*site != SECURE_NEW && !replace_instruction(site, SECURE_ORIG, SECURE_NEW)) {
        DEBUG_FUNCTION_LINE("FIFA 13: failed to patch the redirector secure flag");
        return;
    }
    DEBUG_FUNCTION_LINE("FIFA 13: plain-TCP redirector flag @%08x patched", (uint32_t) site);

    // Online squad (roster) check: it fails inside the game, without any request to the server, and blocks every season
    // match. The failure path reports result 1 to the listener (`li r4, 1`); report 0 (success) instead.
    auto *roster = static_cast<uint32_t *>(rpl_addr(*rpx, 0x041f5404));
    if (roster[-2] == 0x81490014 && roster[-1] == 0x7d4903a6 && roster[1] == 0x4e800421 && *roster == 0x38800001) {
        replace_instruction(roster, 0x38800001, 0x38800000);
    } else if (*roster != 0x38800000) {
        ShowNotification("FIFA 13: roster check code differs, not patched");
    }

    // Same failure branch in the delayed "CheckSpecificRoster" job (the one season matches use).
    auto *roster2 = static_cast<uint32_t *>(rpl_addr(*rpx, 0x041f5244));
    if (roster2[-2] == 0x800c0014 && roster2[-1] == 0x7c0903a6 && roster2[1] == 0x4e800421 && *roster2 == 0x38800001) {
        replace_instruction(roster2, 0x38800001, 0x38800000);
        ShowNotification("FIFA 13: roster check patch v2");
    }
    ShowNotification("FIFA 13: online plain TCP patch applied");
}
