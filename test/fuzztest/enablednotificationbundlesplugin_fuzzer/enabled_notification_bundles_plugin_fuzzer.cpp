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

#include "enabled_notification_bundles_plugin_fuzzer.h"

#include <string>
#include <vector>

#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "ienterprise_device_mgr.h"
#include "ipolicy_manager.h"
#include "message_parcel.h"
#include "utils.h"

#define private public
#define protected public
#include "enabled_notification_bundles_plugin.h"
#undef private
#undef protected

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 32;
constexpr size_t STRING_COUNT = 3;
constexpr size_t INT32_COUNT = 5;
constexpr uint32_t MAX_BUNDLE_COUNT = 210;
constexpr int32_t CONFLICT_MODE_COUNT = 5;
const char* const FUZZ_BUNDLE_PREFIX = "com.fuzz.bundle_";
const char* const FUZZ_ADMIN_NAME = "com.example.edmtest";
// Invalid userId values accepted by the OnSetPolicy/OnRemovePolicy guards (userId <= 0).
constexpr int32_t INVALID_USER_ID_ZERO = 0;
constexpr int32_t INVALID_USER_ID_NEGATIVE = -1;
constexpr int32_t OTHER_USER_ID_OFFSET = 1;
// Conflict-check mock data variants selected by the fuzz input.
constexpr int32_t CONFLICT_SAME_USER_WITH_BUNDLE = 0;
constexpr int32_t CONFLICT_SAME_USER_WITHOUT_BUNDLE = 1;
constexpr int32_t CONFLICT_OTHER_USER = 2;
constexpr int32_t CONFLICT_EMPTY_ALLOWED = 3;
// Distinct bundle counts for the fuzz-driven set/remove scenarios.
constexpr uint32_t BUNDLE_VARIANT_COUNT = 3;
constexpr uint32_t CONFLICT_CHECK_BUNDLE_COUNT = 2;
constexpr uint32_t CURRENT_DATA_BUNDLE_COUNT = 3;
constexpr uint32_t MERGE_DATA_BUNDLE_COUNT = 2;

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

class EnabledNotificationBundlesFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    std::vector<std::string> GenerateBundles(uint32_t count) const;
    std::string BuildAllowedJson(int32_t userId, bool containsBundle) const;
    void FuzzIpcPhase();
    void FuzzHandlePolicyByIpc(uint32_t operateType, const std::vector<std::string> &bundles);
    void FuzzSetPolicyPhase();
    void FuzzRemovePolicyPhase();
    void FuzzAdminRemovePhase();
    void FuzzConflictPhase();
    void FuzzPushPhase();

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t pos_ = 0;
    int32_t stringSize_ = 0;
    int32_t userId_ = 0;
    int32_t queryPolicy_ = 0;
    int32_t conflictMode_ = 0;
    uint32_t seed_ = 0;
    std::string bundleName_;
    std::string adminName_;
    std::string invalidJson_;
    EnabledNotificationBundlesPlugin plugin_;
};

void EnabledNotificationBundlesFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    FuzzIpcPhase();
    FuzzSetPolicyPhase();
    FuzzRemovePolicyPhase();
    FuzzAdminRemovePhase();
    FuzzConflictPhase();
    FuzzPushPhase();
}

void EnabledNotificationBundlesFuzzer::ParseInput()
{
    pos_ = 0;
    stringSize_ = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    seed_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    userId_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    queryPolicy_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    conflictMode_ = CommonFuzzer::GetU32Data(data_, pos_, size_) % CONFLICT_MODE_COUNT;
    uint32_t reserved = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data_, pos_, size_));
    (void)reserved;
    bundleName_ = CommonFuzzer::GetString(data_, pos_, stringSize_, size_);
    adminName_ = CommonFuzzer::GetString(data_, pos_, stringSize_, size_);
    invalidJson_ = CommonFuzzer::GetString(data_, pos_, stringSize_, size_);
}

std::vector<std::string> EnabledNotificationBundlesFuzzer::GenerateBundles(uint32_t count) const
{
    std::vector<std::string> bundles;
    bundles.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        bundles.push_back(FUZZ_BUNDLE_PREFIX + std::to_string(i));
    }
    return bundles;
}

std::string EnabledNotificationBundlesFuzzer::BuildAllowedJson(int32_t userId, bool containsBundle) const
{
    std::string trust = containsBundle ? std::string(FUZZ_BUNDLE_PREFIX) + "0" : "com.other.bundle";
    return "[{\"userId\":" + std::to_string(userId) + ",\"trustList\":[\"" + trust + "\"]}]";
}

void EnabledNotificationBundlesFuzzer::FuzzHandlePolicyByIpc(uint32_t operateType,
    const std::vector<std::string> &bundles)
{
    uint32_t code = POLICY_FUNC_CODE_NEW(operateType, EdmInterfaceCode::ENABLED_NOTIFICATION_BUNDLES);
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    parcel.WriteStringVector(bundles);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void EnabledNotificationBundlesFuzzer::FuzzIpcPhase()
{
    std::vector<std::string> bundles = GenerateBundles(seed_ % MAX_BUNDLE_COUNT);
    std::vector<std::string> emptyBundles;
    FuzzHandlePolicyByIpc(static_cast<uint32_t>(FuncOperateType::SET), bundles);
    FuzzHandlePolicyByIpc(static_cast<uint32_t>(FuncOperateType::SET), emptyBundles);
    FuzzHandlePolicyByIpc(static_cast<uint32_t>(FuncOperateType::REMOVE), bundles);
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::ENABLED_NOTIFICATION_BUNDLES);
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    parcel.WriteInt32(queryPolicy_);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void EnabledNotificationBundlesFuzzer::FuzzSetPolicyPhase()
{
    FuzzPolicyManager *manager = GetFuzzPolicyManager();
    // Conflict-check data: same user with/without the target bundle, another user, empty and invalid data.
    std::string allowedJson;
    switch (conflictMode_) {
        case CONFLICT_SAME_USER_WITH_BUNDLE:
            allowedJson = BuildAllowedJson(userId_, true);
            break;
        case CONFLICT_SAME_USER_WITHOUT_BUNDLE:
            allowedJson = BuildAllowedJson(userId_, false);
            break;
        case CONFLICT_OTHER_USER:
            allowedJson = BuildAllowedJson(userId_ + OTHER_USER_ID_OFFSET, true);
            break;
        case CONFLICT_EMPTY_ALLOWED:
            allowedJson = "";
            break;
        default:
            allowedJson = invalidJson_;
            break;
    }
    manager->SetPolicyValue(allowedJson);

    std::vector<std::string> bundles = GenerateBundles(seed_ % BUNDLE_VARIANT_COUNT);
    std::vector<std::string> emptyBundles;
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    // Invalid userId: covers the UID_INVALID branch.
    plugin_.OnSetPolicy(bundles, currentData, mergeData, INVALID_USER_ID_ZERO);
    plugin_.OnSetPolicy(bundles, currentData, mergeData, INVALID_USER_ID_NEGATIVE);
    // Empty input: covers the empty-data branch.
    plugin_.OnSetPolicy(emptyBundles, currentData, mergeData, userId_);
    plugin_.OnSetPolicy(emptyBundles, currentData, mergeData, EdmConstants::DEFAULT_USER_ID);
    // Normal input.
    plugin_.OnSetPolicy(bundles, currentData, mergeData, userId_);
    // Over-size input: covers the POLICY_LIST_OVER_SIZE branch (>200).
    std::vector<std::string> oversizeBundles = GenerateBundles(
        static_cast<uint32_t>(EdmConstants::NOTIFICATION_BUNDLES_MAX_SIZE) + 1);
    plugin_.OnSetPolicy(oversizeBundles, currentData, mergeData, userId_);
    // Merge over-size: input within limit but union with current data exceeds the limit.
    std::vector<std::string> fullCurrent = GenerateBundles(EdmConstants::NOTIFICATION_BUNDLES_MAX_SIZE);
    std::vector<std::string> newBundle = { std::string(FUZZ_BUNDLE_PREFIX) + "new" };
    plugin_.OnSetPolicy(newBundle, fullCurrent, mergeData, userId_);
}

void EnabledNotificationBundlesFuzzer::FuzzRemovePolicyPhase()
{
    std::vector<std::string> bundles = GenerateBundles(seed_ % BUNDLE_VARIANT_COUNT);
    std::vector<std::string> emptyBundles;
    std::vector<std::string> currentData = GenerateBundles(CURRENT_DATA_BUNDLE_COUNT);
    std::vector<std::string> mergeData = GenerateBundles(MERGE_DATA_BUNDLE_COUNT);
    plugin_.OnRemovePolicy(bundles, currentData, mergeData, INVALID_USER_ID_ZERO);
    plugin_.OnRemovePolicy(bundles, currentData, mergeData, INVALID_USER_ID_NEGATIVE);
    plugin_.OnRemovePolicy(emptyBundles, currentData, mergeData, userId_);
    plugin_.OnRemovePolicy(bundles, currentData, mergeData, userId_);
    std::vector<std::string> oversizeBundles = GenerateBundles(
        static_cast<uint32_t>(EdmConstants::NOTIFICATION_BUNDLES_MAX_SIZE) + 1);
    plugin_.OnRemovePolicy(oversizeBundles, currentData, mergeData, userId_);
}

void EnabledNotificationBundlesFuzzer::FuzzAdminRemovePhase()
{
    std::vector<std::string> mergeData = GenerateBundles(seed_ % BUNDLE_VARIANT_COUNT);
    std::vector<std::string> data = GenerateBundles(CONFLICT_CHECK_BUNDLE_COUNT);
    plugin_.OnAdminRemove(adminName_, data, mergeData, INVALID_USER_ID_ZERO);
    plugin_.OnAdminRemove(adminName_, data, mergeData, userId_);
    plugin_.OnAdminRemove(FUZZ_ADMIN_NAME, data, mergeData, EdmConstants::DEFAULT_USER_ID);
}

void EnabledNotificationBundlesFuzzer::FuzzConflictPhase()
{
    FuzzPolicyManager *manager = GetFuzzPolicyManager();
    std::vector<std::string> bundles = GenerateBundles(CONFLICT_CHECK_BUNDLE_COUNT);
    manager->SetPolicyValue(BuildAllowedJson(userId_, true));
    plugin_.CheckConflictWithAllowed(bundles, userId_);
    manager->SetPolicyValue(BuildAllowedJson(userId_, false));
    plugin_.CheckConflictWithAllowed(bundles, userId_);
    manager->SetPolicyValue(BuildAllowedJson(userId_ + OTHER_USER_ID_OFFSET, true));
    plugin_.CheckConflictWithAllowed(bundles, userId_);
    manager->SetPolicyValue("");
    plugin_.CheckConflictWithAllowed(bundles, userId_);
    manager->SetPolicyValue(invalidJson_);
    plugin_.CheckConflictWithAllowed(bundles, userId_);
}

void EnabledNotificationBundlesFuzzer::FuzzPushPhase()
{
    std::vector<std::string> mergeData = GenerateBundles(seed_ % BUNDLE_VARIANT_COUNT);
    std::vector<std::string> emptyMergeData;
    plugin_.PushMergedList(mergeData, userId_);
    plugin_.PushMergedList(emptyMergeData, EdmConstants::DEFAULT_USER_ID);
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
    EnabledNotificationBundlesFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
