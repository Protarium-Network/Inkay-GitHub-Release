/*  Copyright 2023 Pretendo Network contributors <pretendo.network>
    Copyright 2023 Ash Logan <ash@heyquark.com>
    Copyright 2019 Maschell

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "config.h"
#include "olv_urls.h"
#include "utils/codec.h"
#include "utils/logger.h"
#include "utils/replace_mem.h"

#include <coreinit/dynload.h>
#include <coreinit/memory.h>
#include <coreinit/memorymap.h>
#include <coreinit/title.h>
#include <cstdio>
#include "Notification.h"
#include <function_patcher/function_patching.h>

#include <nn/act.h>
#include <cstring>
#include <cstdint>
#include <string>

#define SERVICETOKEN_MAX_SIZE 513
#define OLV_CLIENT_ID "87cd32617f1985439ea608c2746e4610"
#define MII_SECURE_HOST "https://mii-secure.account.nintendo.net/"

static char cached_slot_base64[SERVICETOKEN_MAX_SIZE];
static int cached_slot = -1;
static bool notify_callback_registered = false;

nn::Result nnactGetCountry(char *country) asm("GetCountry__Q2_2nn3actFPc");
uint8_t nnactGetGender() asm("GetGender__Q2_2nn3actFv");
nn::Result nnactGetMiiImageUrlEx(char out_url[257], int slot) asm("GetMiiImageUrlEx__Q2_2nn3actFPcUc");

static bool is_module_loaded(const char *name) {
    OSDynLoad_Module handle = 0;
    return OSDynLoad_IsModuleLoaded(name, &handle) == OS_DYNLOAD_OK && handle != 0;
}

bool check_olv_libs() {
    return is_module_loaded("nn_olv") || is_module_loaded("nn_olv2");
}

static bool check_act_libs() {
    return is_module_loaded("nn_act");
}

bool path_is_olv(const char *path) {
    if (!path) return false;
    const char *names[] = {"nn_olv.rpl", "nn_olv2.rpl"};
    const size_t path_len = strlen(path);
    for (const char *name : names) {
        const size_t len = strlen(name);
        if (path_len >= len && strcmp(path + path_len - len, name) == 0) return true;
    }
    return false;
}

static bool memory_contains(uint32_t start, uint32_t size, const char *value, size_t value_size) {
    if (!value || value_size == 0 || value_size > size) return false;
    for (uint32_t addr = start; addr <= start + size - value_size; addr++) {
        if (memcmp(value, reinterpret_cast<const void *>(addr), value_size) == 0) return true;
    }
    return false;
}

void new_rpl_loaded(OSDynLoad_Module module, void *ctx, OSDynLoad_NotifyReason reason, OSDynLoad_NotifyData *rpl) {
    if (!Config::connect_to_network) {
        DEBUG_FUNCTION_LINE_VERBOSE("Inkay: Miiverse patches skipped.");
        return;
    }

    if (reason != OS_DYNLOAD_NOTIFY_LOADED || !rpl || !path_is_olv(rpl->name)) return;

    replace(rpl->dataAddr, rpl->dataSize, original_url, sizeof(original_url), new_url, sizeof(new_url));
}

static bool isRunningApplet() {
    const uint64_t title_id = OSGetTitleID();
    return title_id != 0 && (title_id & 0xFFFFFFFF00000000ULL) == 0x0005003000000000ULL;
}

static bool doesAppletNeedOlivePatch() {
    const uint64_t title_id = OSGetTitleID();
    return title_id == 0x000500301001620A || title_id == 0x000500301001610A || title_id == 0x000500301001600A;
}

static void generate_deterministic_password(char *out, size_t out_len, uint32_t pid, const char *country,
                                       uint8_t gender, int is_nn_act, uint16_t year, uint8_t month, uint8_t day) {
    if (!out || out_len == 0) return;

    char seed[256];
    int n = snprintf(seed, sizeof(seed), SECRET_KEY ":%u:%s:%u:%d:%u/%u/%u",
                     pid, country ? country : "", (unsigned) gender, is_nn_act,
                     (unsigned) year, (unsigned) month, (unsigned) day);
    if (n <= 0) {
        out[0] = '\0';
        return;
    }

    const size_t len = (size_t) n < sizeof(seed) ? (size_t) n : sizeof(seed) - 1;
    const uint64_t prime = 1099511628211ULL;
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t h2 = 109951162821100001ULL;

    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = (uint8_t) seed[i];
        h1 = (h1 ^ b) * prime;
        h2 = (h2 ^ (uint8_t) (b ^ ((i * 31u) & 0xFFu))) * prime;
    }

    uint8_t digest[16];
    for (int i = 0; i < 8; ++i) {
        digest[i] = (uint8_t) (h1 >> (i * 8));
        digest[i + 8] = (uint8_t) (h2 >> (i * 8));
    }

    snprintf(out, out_len, "%s", base64_encode(digest, sizeof(digest)).c_str());
}

static void token_failed_notification(const char *message) {
    ShowNotification(message);
    cached_slot = -1;
    cached_slot_base64[0] = '\0';
}

void init_olive_token() {
    const int slot_no = nn::act::GetSlotNo();

    if (slot_no == cached_slot) {
        DEBUG_FUNCTION_LINE("Slot number is the same than last! %i", slot_no);
        return;
    }
    if (slot_no == 0) {
        DEBUG_FUNCTION_LINE("Your account is not loaded or doesn't exist!");
        return;
    }

    DEBUG_FUNCTION_LINE("New slot number is %i", slot_no);

    const uint32_t pid = nn::act::GetPrincipalId();
    if (pid == 0) {
        DEBUG_FUNCTION_LINE("PID at slot no %i is invalid!", slot_no);
        token_failed_notification("Could not get your account PID for Protaverse.");
        return;
    }

    char country[3] = {0};
    uint16_t year = 0;
    uint8_t month = 0, day = 0;
    nnactGetCountry(country);
    const uint8_t gender = nnactGetGender();
    nn::act::GetBirthday(&year, &month, &day);

    char mii_url[257] = {0};
    nnactGetMiiImageUrlEx(mii_url, slot_no);
    const int is_nn_act = strstr(mii_url, MII_SECURE_HOST) != NULL;

    char password[64] = {0};
    generate_deterministic_password(password, sizeof(password), pid, country, gender, is_nn_act, year, month, day);
    if (password[0] == '\0') {
        DEBUG_FUNCTION_LINE("Failed to generate deterministic password");
        token_failed_notification("Could not generate access key for Protaverse.");
        return;
    }

    char combined[SERVICETOKEN_MAX_SIZE];
    const size_t len = snprintf(combined, sizeof(combined), "%u,%s,%s,%u,%d,%u/%u/%u,0",
                                pid, password, country, gender, is_nn_act, year, month, day);
    xor_obf_str(combined, len);

    const std::string encoded = base64_encode(reinterpret_cast<const uint8_t *>(combined), len);
    snprintf(cached_slot_base64, sizeof(cached_slot_base64), "%s", encoded.c_str());

    if (cached_slot_base64[0] == '\0') {
        DEBUG_FUNCTION_LINE("Invalid base64 token data");
        token_failed_notification("Could not generate auth header for Protaverse.");
        return;
    }

    cached_slot = slot_no;
}

DECL_FUNCTION(nn::Result, LoadConsoleAccount__Q2_2nn3actFUc13ACTLoadOptionPCcb,
              nn::act::SlotNo slot, nn::act::ACTLoadOption a, char const *b, bool c) {
    DEBUG_FUNCTION_LINE("requesting account switch");
    nn::Result ret = real_LoadConsoleAccount__Q2_2nn3actFUc13ACTLoadOptionPCcb(slot, a, b, c);
    init_olive_token();
    return ret;
}

DECL_FUNCTION(int, AcquireIndependentServiceToken__Q2_2nn3actFPcPCcUibT4,
              uint8_t *token, const char *client_id, uint32_t cache_duration_in_secs, bool a, bool b) {
    if (client_id != NULL && strcmp(client_id, OLV_CLIENT_ID) == 0) {
        const size_t len = strlen(cached_slot_base64);
        memcpy(token, cached_slot_base64, len);
        token[len] = 0;
        return 0;
    }
    return real_AcquireIndependentServiceToken__Q2_2nn3actFPcPCcUibT4(token, client_id, cache_duration_in_secs, a, b);
}

static PatchedFunctionHandle LCAPatchHandle = 0;
static PatchedFunctionHandle AistPatchHandle = 0;
static PatchedFunctionHandle AistPatchHandleApplet = 0;

static void remove_patch(PatchedFunctionHandle &handle, const char *name) {
    if (handle == 0) return;
    DEBUG_FUNCTION_LINE("Removing previous %s patch (handle %08X)", name, handle);
    FunctionPatcher_RemoveFunctionPatch(handle);
    handle = 0;
}

#define ADD_PATCH(FUNC, ADDRESS, RESULT)                                                          \
    do {                                                                                          \
        uint32_t physical = OSEffectiveToPhysical(ADDRESS);                                       \
        DEBUG_FUNCTION_LINE("effective %08X, physical %08X", (uint32_t) (ADDRESS), physical);     \
        PatchedFunctionHandle handle = 0;                                                         \
        function_replacement_data_t patchData REPLACE_FUNCTION_VIA_ADDRESS(FUNC, physical, ADDRESS); \
        FunctionPatcherStatus status = FunctionPatcher_AddFunctionPatch(&patchData, &handle, nullptr); \
        if (status != FUNCTION_PATCHER_RESULT_SUCCESS) {                                          \
            DEBUG_FUNCTION_LINE("AddFunctionPatch returned %d", status);                          \
            handle = 0;                                                                           \
        }                                                                                         \
        RESULT = handle;                                                                          \
    } while (0)

static void patch_nn_act() {
    if (!check_act_libs()) {
        DEBUG_FUNCTION_LINE("Inkay: act is not loaded");
        return;
    }

    OSDynLoad_Module nn_act = 0;
    if (OSDynLoad_Acquire("nn_act.rpl", &nn_act) != OS_DYNLOAD_OK) {
        DEBUG_FUNCTION_LINE("Failed to acquire nn_act.rpl module");
        return;
    }

    const bool applet = isRunningApplet();
    uint32_t lca_addr = 0, aist_addr = 0;

    if (OSDynLoad_FindExport(nn_act, OS_DYNLOAD_EXPORT_FUNC, "LoadConsoleAccount__Q2_2nn3actFUc13ACTLoadOptionPCcb", (void **) &lca_addr) != OS_DYNLOAD_OK) {
        DEBUG_FUNCTION_LINE("Failed to find LoadConsoleAccount function in nn_act.rpl");
    } else if (!applet) {
        remove_patch(LCAPatchHandle, "LCA");
        DEBUG_FUNCTION_LINE("Adding new LCA patch at %08X", lca_addr);
        ADD_PATCH(LoadConsoleAccount__Q2_2nn3actFUc13ACTLoadOptionPCcb, lca_addr, LCAPatchHandle);
        DEBUG_FUNCTION_LINE("New LCA patch handle = %08X", LCAPatchHandle);
    }

    if (OSDynLoad_FindExport(nn_act, OS_DYNLOAD_EXPORT_FUNC, "AcquireIndependentServiceToken__Q2_2nn3actFPcPCcUibT4", (void **) &aist_addr) != OS_DYNLOAD_OK) {
        DEBUG_FUNCTION_LINE("Failed to find AcquireIndependentServiceToken function in nn_act.rpl");
    } else if (applet && doesAppletNeedOlivePatch()) {
        remove_patch(AistPatchHandleApplet, "AIST applet");
        ADD_PATCH(AcquireIndependentServiceToken__Q2_2nn3actFPcPCcUibT4, aist_addr, AistPatchHandleApplet);
        DEBUG_FUNCTION_LINE("New AIST applet patch handle = %08X", AistPatchHandleApplet);
    } else {
        remove_patch(AistPatchHandle, "AIST");
        DEBUG_FUNCTION_LINE("Adding new AIST patch at %08X", aist_addr);
        ADD_PATCH(AcquireIndependentServiceToken__Q2_2nn3actFPcPCcUibT4, aist_addr, AistPatchHandle);
        DEBUG_FUNCTION_LINE("New AIST patch handle = %08X", AistPatchHandle);
    }
}

bool setup_olv_libs() {
    if (!Config::connect_to_network) {
        DEBUG_FUNCTION_LINE_VERBOSE("Inkay: Miiverse patches skipped.");
        return false;
    }

    if (!notify_callback_registered) {
        OSDynLoad_AddNotifyCallback(&new_rpl_loaded, nullptr);
        notify_callback_registered = true;
    }

    patch_nn_act();

    if (!check_olv_libs()) {
        DEBUG_FUNCTION_LINE("Inkay: olv is not loaded, quitting for now\n");
        return false;
    }

    uint32_t base_addr, size;
    if (OSGetMemBound(OS_MEM2, &base_addr, &size)) {
        DEBUG_FUNCTION_LINE("Inkay: OSGetMemBound failed!");
        return false;
    }

    if (replace(base_addr, size, original_url, sizeof(original_url), new_url, sizeof(new_url))) return true;

    return memory_contains(base_addr, size, new_url, sizeof(new_url));
}

void remove_aist_patches() {
    FunctionPatcher_RemoveFunctionPatch(LCAPatchHandle);
    FunctionPatcher_RemoveFunctionPatch(AistPatchHandle);
    FunctionPatcher_RemoveFunctionPatch(AistPatchHandleApplet);
    LCAPatchHandle = 0;
    AistPatchHandle = 0;
    AistPatchHandleApplet = 0;
}
