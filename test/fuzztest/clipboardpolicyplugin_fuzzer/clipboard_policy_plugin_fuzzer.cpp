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

#include "clipboard_policy_plugin_fuzzer.h"

#include <map>
#include <string>

#include "bundle_constants.h"
#include "clipboard_info.h"
#include "clipboard_policy.h"
#include "clipboard_policy_serializer.h"
#include "common_event_data.h"
#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_event_data.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "handle_policy_data.h"
#include "ienterprise_device_mgr.h"
#include "ipolicy_manager.h"
#include "message_parcel.h"
#include "utils.h"
#include "want.h"

#include "clipboard_policy_plugin.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 36;
constexpr size_t STRING_COUNT = 3;
constexpr size_t INT32_COUNT = 6;
constexpr int32_t POLICY_VALUE_COUNT = 6;
// ClipboardPolicy has no member with this value; used to hit the default branch.
constexpr int32_t INVALID_CLIPBOARD_POLICY = 42;
// ClipboardFunctionType has no member with value 0; used to hit the invalid-flag branch.
constexpr int32_t CLIPBOARD_FUNCTION_TYPE_NONE = 0;
constexpr int32_t CLIPBOARD_FUNCTION_TYPE_COUNT = 3;
constexpr int32_t TOKEN_ID_BASE = 1;
// Sentinel token id: the plugin resolves the real token id by bundle name when it is 0.
constexpr int32_t TOKEN_ID_BY_BUNDLE_NAME = 0;
constexpr int32_t MATCHING_TOKEN_ID = 5;
constexpr int32_t EXISTING_TOKEN_ID = 8;
constexpr int32_t NEW_TOKEN_ID = 9;
constexpr uint32_t OVERSIZE_GATE_MOD = 16;
// One entry past MAX_PASTEBOARD_POLICY_NUM (10000) in clipboard_policy_plugin.cpp.
constexpr int32_t OVERSIZE_POLICY_COUNT = 10001;
const int32_t CLIPBOARD_POLICY_VALUES[POLICY_VALUE_COUNT] = {
    static_cast<int32_t>(ClipboardPolicy::DEFAULT),
    static_cast<int32_t>(ClipboardPolicy::IN_APP),
    static_cast<int32_t>(ClipboardPolicy::LOCAL_DEVICE),
    static_cast<int32_t>(ClipboardPolicy::CROSS_DEVICE),
    static_cast<int32_t>(ClipboardPolicy::UNKNOWN),
    INVALID_CLIPBOARD_POLICY,
};
const char* const FUZZ_BUNDLE_NAME = "com.fuzz.clipboard";
const char* const FUZZ_ADMIN_NAME = "com.example.edmtest";

ClipboardInfo MakeClipboardInfo(int32_t policy, int32_t userId, const std::string &bundleName)
{
    ClipboardInfo info;
    info.policy = static_cast<ClipboardPolicy>(policy);
    info.userId = userId;
    info.bundleName = bundleName;
    return info;
}

class FuzzPolicyManager : public IPolicyManager {
public:
    ErrCode GetAdminByPolicyName(const std::string &policyName, AdminValueItemsMap &adminValueItems,
        int32_t userId = EdmConstants::DEFAULT_USER_ID) override
    {
        (void)policyName;
        (void)userId;
        adminValueItems = adminValues_;
        return ERR_OK;
    }

    ErrCode GetPolicy(const std::string &adminName, const std::string &policyName, std::string &policyValue,
        int32_t userId = EdmConstants::DEFAULT_USER_ID) override
    {
        (void)adminName;
        (void)policyName;
        (void)userId;
        policyValue = policyValue_;
        return ERR_OK;
    }

    void SetAdminValues(const AdminValueItemsMap &adminValues)
    {
        adminValues_ = adminValues;
    }

    void SetPolicyValue(const std::string &policyValue)
    {
        policyValue_ = policyValue;
    }

private:
    AdminValueItemsMap adminValues_;
    std::string policyValue_;
};

FuzzPolicyManager *GetFuzzPolicyManager()
{
    static FuzzPolicyManager manager;
    return &manager;
}

class ClipboardPolicyFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void FuzzIpcPhase();
    void FuzzSetPolicyByIpc(int32_t functionType);
    void FuzzGetPolicyByIpc();
    void FuzzSetPolicyPhase();
    void FuzzOnSetPolicy(const std::map<int32_t, ClipboardInfo> &data, const std::map<int32_t,
        ClipboardInfo> &currentData, const std::map<int32_t, ClipboardInfo> &mergeData, int32_t userId);
    void FuzzHandlePhase();
    void FuzzAdminRemovePhase();
    void FuzzOnAdminRemove(const std::string &adminName, const std::map<int32_t, ClipboardInfo> &data,
        const std::map<int32_t, ClipboardInfo> &mergeData, int32_t userId);
    void FuzzPasteboardPhase();
    void FuzzServiceStartPhase();
    void FuzzEventPhase();
    void FuzzSubscribePhase();

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t pos_ = 0;
    int32_t stringSize_ = 0;
    int32_t userId_ = 0;
    int32_t tokenId_ = 0;
    int32_t fuzzPolicy_ = 0;
    int32_t queryPolicy_ = 0;
    int32_t functionType_ = 0;
    uint32_t seed_ = 0;
    std::string bundleName_;
    std::string adminName_;
    std::string invalidJson_;
    ClipboardPolicyPlugin plugin_;
};

void ClipboardPolicyFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    FuzzIpcPhase();
    FuzzSetPolicyPhase();
    FuzzHandlePhase();
    FuzzAdminRemovePhase();
    FuzzPasteboardPhase();
    FuzzServiceStartPhase();
    FuzzEventPhase();
    FuzzSubscribePhase();
}

void ClipboardPolicyFuzzer::ParseInput()
{
    pos_ = 0;
    stringSize_ = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    seed_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    userId_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    tokenId_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    fuzzPolicy_ = CLIPBOARD_POLICY_VALUES[seed_ % POLICY_VALUE_COUNT];
    functionType_ = CommonFuzzer::GetU32Data(data_, pos_, size_) % CLIPBOARD_FUNCTION_TYPE_COUNT;
    queryPolicy_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    bundleName_ = CommonFuzzer::GetString(data_, pos_, stringSize_, size_);
    adminName_ = CommonFuzzer::GetString(data_, pos_, stringSize_, size_);
    invalidJson_ = CommonFuzzer::GetString(data_, pos_, stringSize_, size_);
}

void ClipboardPolicyFuzzer::FuzzSetPolicyByIpc(int32_t functionType)
{
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::CLIPBOARD_POLICY);
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    // Parcel layout must match ClipboardSerializer::GetPolicy: flag + branch-specific fields.
    parcel.WriteInt32(functionType);
    if (functionType == static_cast<int32_t>(ClipboardFunctionType::SET_HAS_TOKEN_ID)) {
        parcel.WriteInt32(tokenId_);
        parcel.WriteInt32(fuzzPolicy_);
    } else if (functionType == static_cast<int32_t>(ClipboardFunctionType::SET_HAS_BUNDLE_NAME)) {
        parcel.WriteString(bundleName_);
        parcel.WriteInt32(userId_);
        parcel.WriteInt32(fuzzPolicy_);
    }
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void ClipboardPolicyFuzzer::FuzzGetPolicyByIpc()
{
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::CLIPBOARD_POLICY);
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    parcel.WriteInt32(queryPolicy_);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void ClipboardPolicyFuzzer::FuzzIpcPhase()
{
    FuzzSetPolicyByIpc(functionType_);
    FuzzSetPolicyByIpc(static_cast<int32_t>(ClipboardFunctionType::SET_HAS_TOKEN_ID));
    FuzzSetPolicyByIpc(static_cast<int32_t>(ClipboardFunctionType::SET_HAS_BUNDLE_NAME));
    FuzzSetPolicyByIpc(CLIPBOARD_FUNCTION_TYPE_NONE);
    FuzzGetPolicyByIpc();
}

void ClipboardPolicyFuzzer::FuzzOnSetPolicy(const std::map<int32_t, ClipboardInfo> &data,
    const std::map<int32_t, ClipboardInfo> &currentData, const std::map<int32_t, ClipboardInfo> &mergeData,
    int32_t userId)
{
    std::map<int32_t, ClipboardInfo> handleData = data;
    std::map<int32_t, ClipboardInfo> handleCurrent = currentData;
    std::map<int32_t, ClipboardInfo> handleMerge = mergeData;
    plugin_.OnSetPolicy(handleData, handleCurrent, handleMerge, userId);
}

void ClipboardPolicyFuzzer::FuzzSetPolicyPhase()
{
    // Empty data: covers the PARAM_ERROR branch.
    FuzzOnSetPolicy({}, {}, {}, userId_);
    // UNKNOWN policy: covers the PARAM_ERROR branch.
    FuzzOnSetPolicy({ { tokenId_, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::UNKNOWN), userId_,
        bundleName_) } }, {}, {}, userId_);
    // DEFAULT + token 0 with a matching entry in current data: covers the DeleteHandle loop-match branch.
    FuzzOnSetPolicy({ { TOKEN_ID_BY_BUNDLE_NAME, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::DEFAULT),
        userId_, bundleName_) } },
        { { MATCHING_TOKEN_ID, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::IN_APP), userId_,
            bundleName_) } },
        { { MATCHING_TOKEN_ID, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::IN_APP), userId_,
            bundleName_) } }, userId_);
    // DEFAULT + token 0 without a match: covers the DeleteHandle bundle-manager fallback branch.
    FuzzOnSetPolicy({ { TOKEN_ID_BY_BUNDLE_NAME, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::DEFAULT),
        userId_, bundleName_) } }, {}, {}, userId_);
    // DEFAULT + non-zero token: covers the plain erase branch.
    FuzzOnSetPolicy({ { tokenId_, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::DEFAULT), userId_,
        bundleName_) } },
        { { tokenId_, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::CROSS_DEVICE), userId_,
            bundleName_) } }, {}, userId_);
    // UpdateHandle: invalid userId / empty bundleName / token resolution failure.
    FuzzOnSetPolicy({ { TOKEN_ID_BY_BUNDLE_NAME, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::IN_APP), -1,
        bundleName_) } }, {}, {}, userId_);
    FuzzOnSetPolicy({ { TOKEN_ID_BY_BUNDLE_NAME, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::IN_APP),
        userId_, "") } }, {}, {}, userId_);
    FuzzOnSetPolicy({ { TOKEN_ID_BY_BUNDLE_NAME, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::LOCAL_DEVICE),
        EdmConstants::DEFAULT_USER_ID, bundleName_) } }, {}, {}, userId_);
    // UpdateHandle + non-zero token existing in current data: covers the adopt-userId/bundleName branch.
    FuzzOnSetPolicy({ { EXISTING_TOKEN_ID, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::IN_APP), userId_,
        bundleName_) } },
        { { EXISTING_TOKEN_ID, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::DEFAULT),
            EdmConstants::DEFAULT_USER_ID, FUZZ_BUNDLE_NAME) } }, {}, userId_);
    // UpdateHandle + non-zero token not in current data: covers the fresh-insert branch.
    FuzzOnSetPolicy({ { NEW_TOKEN_ID, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::CROSS_DEVICE), userId_,
        bundleName_) } }, {}, {}, userId_);
    // Fuzz-driven policy value through the whole OnSetPolicy flow.
    FuzzOnSetPolicy({ { tokenId_, MakeClipboardInfo(fuzzPolicy_, userId_, bundleName_) } },
        { { tokenId_, MakeClipboardInfo(fuzzPolicy_, userId_, bundleName_) } },
        { { tokenId_, MakeClipboardInfo(fuzzPolicy_, userId_, bundleName_) } }, userId_);
    // Merge over-size (> MAX_PASTEBOARD_POLICY_NUM): gated to limit per-input cost.
    if (seed_ % OVERSIZE_GATE_MOD == 0) {
        std::map<int32_t, ClipboardInfo> oversizeMerge;
        for (int32_t i = 0; i < OVERSIZE_POLICY_COUNT; ++i) {
            oversizeMerge.emplace(i, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::IN_APP),
                userId_, bundleName_));
        }
        FuzzOnSetPolicy({ { tokenId_, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::IN_APP), userId_,
            bundleName_) } }, {}, oversizeMerge, userId_);
    }
}

void ClipboardPolicyFuzzer::FuzzHandlePhase()
{
    // DeleteHandle: token 0 with/without match, non-zero token.
    std::map<int32_t, ClipboardInfo> deleteData = { { TOKEN_ID_BY_BUNDLE_NAME, MakeClipboardInfo(
        static_cast<int32_t>(ClipboardPolicy::DEFAULT), userId_, bundleName_) } };
    std::map<int32_t, ClipboardInfo> deleteCurrent = { { MATCHING_TOKEN_ID, MakeClipboardInfo(
        static_cast<int32_t>(ClipboardPolicy::IN_APP), userId_, bundleName_) } };
    plugin_.DeleteHandle(deleteData, deleteCurrent);
    std::map<int32_t, ClipboardInfo> deleteDataNoMatch = { { TOKEN_ID_BY_BUNDLE_NAME, MakeClipboardInfo(
        static_cast<int32_t>(ClipboardPolicy::DEFAULT), userId_, bundleName_) } };
    std::map<int32_t, ClipboardInfo> emptyCurrent;
    plugin_.DeleteHandle(deleteDataNoMatch, emptyCurrent);
    std::map<int32_t, ClipboardInfo> tokenData = { { tokenId_, MakeClipboardInfo(
        static_cast<int32_t>(ClipboardPolicy::DEFAULT), userId_, bundleName_) } };
    plugin_.DeleteHandle(tokenData, deleteCurrent);
    // UpdateHandle: token 0 with invalid params, existing and non-existing current entries.
    std::map<int32_t, ClipboardInfo> updateInvalidUser = { { TOKEN_ID_BY_BUNDLE_NAME, MakeClipboardInfo(
        static_cast<int32_t>(ClipboardPolicy::IN_APP), -1, bundleName_) } };
    plugin_.UpdateHandle(updateInvalidUser, emptyCurrent);
    std::map<int32_t, ClipboardInfo> updateEmptyBundle = { { TOKEN_ID_BY_BUNDLE_NAME, MakeClipboardInfo(
        static_cast<int32_t>(ClipboardPolicy::IN_APP), userId_, "") } };
    plugin_.UpdateHandle(updateEmptyBundle, emptyCurrent);
    std::map<int32_t, ClipboardInfo> updateByBundle = { { TOKEN_ID_BY_BUNDLE_NAME, MakeClipboardInfo(
        static_cast<int32_t>(ClipboardPolicy::IN_APP), EdmConstants::DEFAULT_USER_ID, bundleName_) } };
    plugin_.UpdateHandle(updateByBundle, emptyCurrent);
    std::map<int32_t, ClipboardInfo> updateExisting = { { EXISTING_TOKEN_ID, MakeClipboardInfo(
        static_cast<int32_t>(ClipboardPolicy::IN_APP), userId_, bundleName_) } };
    std::map<int32_t, ClipboardInfo> existingCurrent = { { EXISTING_TOKEN_ID, MakeClipboardInfo(
        static_cast<int32_t>(ClipboardPolicy::DEFAULT), EdmConstants::DEFAULT_USER_ID, FUZZ_BUNDLE_NAME) } };
    plugin_.UpdateHandle(updateExisting, existingCurrent);
    std::map<int32_t, ClipboardInfo> updateMissing = { { NEW_TOKEN_ID, MakeClipboardInfo(
        static_cast<int32_t>(ClipboardPolicy::CROSS_DEVICE), userId_, bundleName_) } };
    plugin_.UpdateHandle(updateMissing, emptyCurrent);
}

void ClipboardPolicyFuzzer::FuzzAdminRemovePhase()
{
    std::map<int32_t, ClipboardInfo> data = {
        { 1, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::IN_APP), userId_, bundleName_) },
            { 2, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::CROSS_DEVICE), userId_, bundleName_) },
    };
    std::map<int32_t, ClipboardInfo> mergeOverlap = {
        { 1, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::LOCAL_DEVICE), userId_, bundleName_) },
    };
    std::map<int32_t, ClipboardInfo> emptyMerge;
    FuzzOnAdminRemove(adminName_, data, mergeOverlap, userId_);
    FuzzOnAdminRemove(FUZZ_ADMIN_NAME, data, mergeOverlap, EdmConstants::DEFAULT_USER_ID);
    FuzzOnAdminRemove(adminName_, data, emptyMerge, userId_);
}

void ClipboardPolicyFuzzer::FuzzOnAdminRemove(const std::string &adminName,
    const std::map<int32_t, ClipboardInfo> &data, const std::map<int32_t, ClipboardInfo> &mergeData,
    int32_t userId)
{
    std::map<int32_t, ClipboardInfo> handleData = data;
    std::map<int32_t, ClipboardInfo> handleMerge = mergeData;
    plugin_.OnAdminRemove(adminName, handleData, handleMerge, userId);
}

void ClipboardPolicyFuzzer::FuzzPasteboardPhase()
{
    // Empty map: covers both empty-container branches of HandlePasteboardPolicy.
    std::map<int32_t, ClipboardInfo> emptyData;
    plugin_.HandlePasteboardPolicy(emptyData);
    // All switch cases: DEFAULT/IN_APP/LOCAL_DEVICE/CROSS_DEVICE and the default case.
    for (int32_t i = 0; i < POLICY_VALUE_COUNT; ++i) {
        std::map<int32_t, ClipboardInfo> data = { { TOKEN_ID_BASE + i, MakeClipboardInfo(CLIPBOARD_POLICY_VALUES[i],
            userId_, bundleName_) } };
        plugin_.HandlePasteboardPolicy(data);
    }
    std::map<int32_t, ClipboardInfo> mixedData = {
        { TOKEN_ID_BASE, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::DEFAULT), userId_, bundleName_) },
        { TOKEN_ID_BASE + 1, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::IN_APP), userId_,
            bundleName_) },
        { TOKEN_ID_BASE + 2, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::LOCAL_DEVICE), userId_,
            bundleName_) },
        { TOKEN_ID_BASE + 3, MakeClipboardInfo(static_cast<int32_t>(ClipboardPolicy::CROSS_DEVICE), userId_,
            bundleName_) },
        { TOKEN_ID_BASE + 4, MakeClipboardInfo(INVALID_CLIPBOARD_POLICY, userId_, bundleName_) },
    };
    plugin_.HandlePasteboardPolicy(mixedData);
}

void ClipboardPolicyFuzzer::FuzzServiceStartPhase()
{
    FuzzPolicyManager *manager = GetFuzzPolicyManager();
    std::string validJson = "[{\"tokenId\":1,\"userId\":" + std::to_string(userId_) +
        ",\"bundleName\":\"" + FUZZ_BUNDLE_NAME + "\",\"clipboardPolicy\":2}]";
    manager->SetPolicyValue(validJson);
    plugin_.OnOtherServiceStart(userId_);
    manager->SetPolicyValue("");
    plugin_.OnOtherServiceStart(userId_);
    manager->SetPolicyValue(invalidJson_);
    plugin_.OnOtherServiceStart(userId_);
}

void ClipboardPolicyFuzzer::FuzzEventPhase()
{
    EventFwk::CommonEventData eventData;
    EventFwk::Want want;
    AppExecFwk::ElementName admin;
    admin.SetBundleName(bundleName_);
    want.SetElement(admin);
    want.SetParam(AppExecFwk::Constants::USER_ID, userId_);
    eventData.SetWant(want);
    EdmEventData edmData;
    edmData.commonEventData = eventData;
    HandlePolicyData handlePolicyData;
    handlePolicyData.policyData = "[{\"tokenId\":1,\"clipboardPolicy\":2}]";
    handlePolicyData.mergePolicyData = "[{\"tokenId\":1,\"clipboardPolicy\":1}]";
    plugin_.OnPluginEvent(adminName_, handlePolicyData, edmData, userId_);
}

void ClipboardPolicyFuzzer::FuzzSubscribePhase()
{
    plugin_.SubscribeEvent();
    plugin_.UnsubscribeEvent();
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    IPolicyManager::policyManagerInstance_ = GetFuzzPolicyManager();
    TEST::Utils::SetEdmPermissions();
    return 0;
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ClipboardPolicyFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
