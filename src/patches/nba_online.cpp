#include "nba_online.h"

#include <coreinit/title.h>
#include <string_view>
#include <function_patcher/function_patching.h>

#include "Notification.h"
#include "config.h"
#include "utils/logger.h"
#include "utils/replace_mem.h"
#include "utils/rpl_info.h"

using namespace std::string_view_literals;

const uint64_t NBA2K13_TITLE_IDS[] = {0x00050000'10112F00ull, 0x00050000'1010DA00ull};

// On Aroma, ACIsApplicationConnected() already reports "connected" at boot. The game's connect
// thread only moves to its "connected" state on the OTHER branch (bne), so on Aroma it loops
// forever and the game shows error 103-9999 before ever opening a socket - confirmed by this
// build's server never seeing a single TCP connection. Found and fixed upstream in the
// NBA-2K13-Online-Server repo's client/inkay/inkay-nba2k13.patch (GPL-3.0, same licence as
// Inkay); ported here since that fix was never carried into the patch merged into this fork.
//   addi r3,r1,8 ; bl ACIsApplicationConnected ; lwz r0,8(r1) ; cmpwi r0,0 ; bne +0xa4
// with `addi r3,r31,0x14` (the ACGetAssignedAddress call) exactly 0x58 bytes after the bne.
static OSDynLoad_NotifyData g_nba2k13_game{};
static bool g_nba2k13_game_known = false;
static bool g_nba2k13_connect_patch_done = false;

static uint32_t *find_nba2k13_connect_check(const OSDynLoad_NotifyData &game) {
    const auto *words = reinterpret_cast<const uint32_t *>(game.textAddr);
    const uint32_t count = game.textSize / 4;
    for (uint32_t i = 2; i + 0x60 / 4 < count; i++) {
        if (words[i - 2] != 0x38610008) continue;                           // addi r3,r1,8
        if ((words[i - 1] >> 26) != 18 || (words[i - 1] & 3) != 1) continue; // bl
        if (words[i] != 0x80010008 || words[i + 1] != 0x2c000000) continue;  // lwz r0,8(r1) ; cmpwi r0,0
        if (words[i + 2] != 0x408200a4) continue;                           // bne +0xa4
        if (words[i + 2 + 0x58 / 4] == 0x387f0014)                          // addi r3,r31,0x14
            return const_cast<uint32_t *>(&words[i + 2]);
    }
    return nullptr;
}

static void nba2k13_apply_connect_patch() {
    if (g_nba2k13_connect_patch_done || !g_nba2k13_game_known) return;
    g_nba2k13_connect_patch_done = true;

    uint32_t *site = find_nba2k13_connect_check(g_nba2k13_game);
    if (site && replace_instruction(site, 0x408200a4, 0x40820058)) {
        DEBUG_FUNCTION_LINE("NBA 2K13: Aroma connect-state patch @%08x", reinterpret_cast<uint32_t>(site));
    } else {
        DEBUG_FUNCTION_LINE("NBA 2K13: Aroma connect-state patch site not found, 103-9999 may persist");
    }
}

DECL_FUNCTION(int32_t, ACIsApplicationConnected_nba2k13, int32_t *connected) {
    nba2k13_apply_connect_patch(); // from the game's own thread: doing it at module start-up crashed Aroma
    return real_ACIsApplicationConnected_nba2k13(connected);
}

static void install_nba2k13_connect_hook() {
    static bool installed = false;
    if (installed) return;
    installed = true;
    function_replacement_data_t repl = REPLACE_FUNCTION_FOR_PROCESS(
        ACIsApplicationConnected_nba2k13, LIBRARY_NN_AC, ACIsApplicationConnected, FP_TARGET_PROCESS_GAME);
    PatchedFunctionHandle handle = 0;
    if (FunctionPatcher_AddFunctionPatch(&repl, &handle, nullptr) != FUNCTION_PATCHER_RESULT_SUCCESS)
        DEBUG_FUNCTION_LINE("NBA 2K13: failed to hook ACIsApplicationConnected");
}

// TODO - Check whether these addresses also exist for the USA version,
// if they are offset, search for the correct ones. Also, I need to test this NBA2K13 patch at some point
static const uint32_t SECURE_SITE   = 0x024d4f78;
static const uint32_t SECURE_ORIG   = 0x38c00001; // li r6, 1
static const uint32_t SECURE_NEW    = 0x38c00000; // li r6, 0
static const uint32_t SECURE_BEFORE = 0x38e10018; // addi r7, r1, 24
static const uint32_t SECURE_AFTER  = 0xd1a10010; // stfs f13, 16(r1)
static const uint32_t SECURE_CALL   = 0x4bb396e1; // bl 0x0200e668 (4 words after the site)

void patch_nba_online() {
    const uint64_t title_id = OSGetTitleID();
    bool known = false;
    for (const uint64_t id : NBA2K13_TITLE_IDS) known |= (id != 0 && title_id == id);
    if (!known) return;

    if (!Config::connect_to_network) return;

    // the loader lists the RPX by its internal name, not the file name on disk
    const auto rpx = search_for_rpl("nba_clean_opt.rpx"sv);
    if (!rpx) {
        DEBUG_FUNCTION_LINE("NBA 2K13 patch skipped: nba_clean_opt.rpx not found or not loaded");
        ShowNotification("NBA 2K13: nba_clean_opt.rpx not found or not loaded, patch skipped");
        return;
    }
    g_nba2k13_game = *rpx;
    g_nba2k13_game_known = true;
    g_nba2k13_connect_patch_done = false;
    install_nba2k13_connect_hook();

    auto *site = static_cast<uint32_t *>(rpl_addr(*rpx, SECURE_SITE));
    if (site[-1] != SECURE_BEFORE || site[1] != SECURE_AFTER || site[4] != SECURE_CALL ||
        (*site != SECURE_ORIG && *site != SECURE_NEW)) {
        DEBUG_FUNCTION_LINE("NBA 2K13: code differs from the analysed update (%08x %08x %08x), patch skipped", site[-1], *site, site[1]);
        ShowNotification("NBA 2K13: game code differs from the analysed update, patch skipped");
        return;
    }
    if (*site != SECURE_NEW && !replace_instruction(site, SECURE_ORIG, SECURE_NEW)) {
        DEBUG_FUNCTION_LINE("NBA 2K13: failed to patch the redirector secure flag");
        return;
    }
    DEBUG_FUNCTION_LINE("NBA 2K13: plain-TCP redirector flag @%08x patched", (uint32_t) site);
    ShowNotification("NBA 2K13: online plain TCP patch applied");
}
