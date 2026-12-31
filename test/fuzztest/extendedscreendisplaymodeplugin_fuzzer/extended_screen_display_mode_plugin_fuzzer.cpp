/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "extended_screen_display_mode_plugin_fuzzer.h"

#include <vector>

#include "common_fuzzer.h"
#include "display_manager.h"
#define protected public
#define private public
#include "extended_screen_display_mode_plugin.h"
#undef protected
#undef private
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "ienterprise_device_mgr.h"
#include "message_parcel.h"
#include "refbase.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 20;
constexpr int32_t WITHOUT_USERID = 0;
constexpr int32_t INVALID_EXTEND_POLICY = 2;
constexpr uint64_t ALL_SCREENS_ID = 0;
constexpr uint64_t INVALID_SCREEN_ID = 100;
constexpr uint32_t USER_ID_MODULUS = 1000;

class ExtendedScreenDisplayModeFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void FuzzIpcSet();
    void FuzzIpcSetWithCode(uint32_t code, bool isNewInterface);
    void FuzzHandlePolicyDirect();
    void FuzzApplyDisplayMode();
    void FuzzScreenHelpers();
    void FuzzLifecycleHooks();

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t userId_ = 0;
    int32_t extendPolicy_ = 0;
    int64_t screenId_ = 0;
    ExtendedScreenDisplayModePlugin plugin_;
};

void ExtendedScreenDisplayModeFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    FuzzIpcSet();
    FuzzHandlePolicyDirect();
    FuzzApplyDisplayMode();
    FuzzScreenHelpers();
    FuzzLifecycleHooks();
}

void ExtendedScreenDisplayModeFuzzer::ParseInput()
{
    int32_t pos = 0;
    userId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    screenId_ = CommonFuzzer::GetLong(data_, pos, size_);
    extendPolicy_ = CommonFuzzer::GetU32Data(data_, pos, size_);
}

void ExtendedScreenDisplayModeFuzzer::FuzzIpcSet()
{
    // Reference SetAllowedKioskAppsPluginFuzzTest: cover every operate type on both interfaces.
    for (uint32_t operateType = static_cast<uint32_t>(FuncOperateType::GET);
        operateType <= static_cast<uint32_t>(FuncOperateType::REMOVE); operateType++) {
        uint32_t newCode = POLICY_FUNC_CODE_NEW(operateType, EdmInterfaceCode::EXTENDED_SCREEN_DISPLAY_MODE);
        FuzzIpcSetWithCode(newCode, true);
        uint32_t oldCode = POLICY_FUNC_CODE(operateType, EdmInterfaceCode::EXTENDED_SCREEN_DISPLAY_MODE);
        FuzzIpcSetWithCode(oldCode, false);
    }
}

void ExtendedScreenDisplayModeFuzzer::FuzzIpcSetWithCode(uint32_t code, bool isNewInterface)
{
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    if (isNewInterface) {
        parcel.WriteInt32(userId_);
    } else {
        parcel.WriteInt32(WITHOUT_USERID);
        AppExecFwk::ElementName admin;
        admin.SetBundleName("com.edm.fuzz");
        admin.SetAbilityName("EdmFuzzAbility");
        parcel.WriteParcelable(&admin);
        parcel.WriteString("");
    }
    parcel.WriteUint64(static_cast<uint64_t>(screenId_));
    parcel.WriteInt32(extendPolicy_);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void ExtendedScreenDisplayModeFuzzer::FuzzHandlePolicyDirect()
{
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::EXTENDED_SCREEN_DISPLAY_MODE);
    std::vector<int32_t> policies = { extendPolicy_, 0, 1, INVALID_EXTEND_POLICY, -1 };
    for (auto policy : policies) {
        MessageParcel parcel;
        parcel.WriteUint64(static_cast<uint64_t>(screenId_));
        parcel.WriteInt32(policy);
        MessageParcel reply;
        HandlePolicyData policyData;
        plugin_.OnHandlePolicy(code, parcel, reply, policyData, userId_);
    }
}

void ExtendedScreenDisplayModeFuzzer::FuzzApplyDisplayMode()
{
    std::vector<uint64_t> screenIds = { ALL_SCREENS_ID, static_cast<uint64_t>(screenId_),
        INVALID_SCREEN_ID };
    for (auto screenId : screenIds) {
        (void)plugin_.ApplyDisplayMode(screenId, extendPolicy_);
        (void)plugin_.ApplyDisplayMode(screenId, INVALID_EXTEND_POLICY);
    }
}

void ExtendedScreenDisplayModeFuzzer::FuzzScreenHelpers()
{
    std::vector<sptr<Rosen::Screen>> screens;
    (void)plugin_.QueryAllScreens(screens);
    (void)plugin_.IsScreenPresent(screens, static_cast<uint64_t>(screenId_));
    (void)plugin_.ToMultiScreenMode(extendPolicy_);
    if (screens.empty()) {
        return;
    }
    Rosen::ScreenId mainScreenId = plugin_.ResolveMainScreenId(screens);
    (void)plugin_.IsScreenPresent(screens, mainScreenId);
    (void)plugin_.ApplyPolicyToAllExtendedScreens(screens, mainScreenId,
        plugin_.ToMultiScreenMode(extendPolicy_));
}

void ExtendedScreenDisplayModeFuzzer::FuzzLifecycleHooks()
{
    // Reference SetAllowedKioskAppsPluginFuzzTest: exercise plugin lifecycle entry points.
    std::string policyData = "policyData";
    MessageParcel dataParcel;
    MessageParcel replyParcel;
    (void)plugin_.OnGetPolicy(policyData, dataParcel, replyParcel, userId_);
    (void)plugin_.OnAdminRemove("com.edm.fuzz", policyData, policyData, userId_);
    plugin_.OnOtherServiceStart(static_cast<int32_t>(static_cast<uint32_t>(userId_) % USER_ID_MODULUS));
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ExtendedScreenDisplayModeFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
