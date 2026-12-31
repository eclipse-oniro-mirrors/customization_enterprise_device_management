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

#include "optimization_battery_exclusion_apps_plugin_fuzzer.h"

#include <string>
#include <unordered_map>
#include <vector>

#include "array_string_serializer.h"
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

#define protected public
#include "optimization_battery_exclusion_apps_plugin.h"
#undef protected

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 32;
constexpr size_t STRING_COUNT = 3;
constexpr size_t INT32_COUNT = 5;
constexpr uint32_t MAX_APP_COUNT = 12;
// Repeated identifiers exercise the merge/intersection branches of the serializer.
constexpr uint32_t DUPLICATE_IDENTIFIER_MOD = MAX_APP_COUNT / 2;
const char* const FUZZ_ADMIN_NAME = "com.example.edmtest";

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

class OptimizationBatteryExclusionAppsFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    std::vector<std::string> GenerateAppIdentifiers() const;
    std::string SerializeApps(const std::vector<std::string> &apps) const;
    void FuzzIpcPhase();
    void FuzzHandlePolicyPhase();
    void FuzzHandlePolicyByIpc(uint32_t operateType, const std::vector<std::string> &apps);
    void FuzzHandlePolicyDirect(uint32_t operateType, const std::vector<std::string> &apps,
        const std::string &policyJson, const std::string &mergeJson, int32_t userId);
    void FuzzMergePolicyPhase();
    void FuzzEventPhase();
    void FuzzSubscribePhase();

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t pos_ = 0;
    int32_t stringSize_ = 0;
    int32_t userId_ = 0;
    int32_t queryPolicy_ = 0;
    uint32_t seed_ = 0;
    std::string adminName_;
    std::string invalidJson_;
    std::string appIdentifier_;
    OptimizationBatteryExclusionAppsPlugin plugin_;
};

void OptimizationBatteryExclusionAppsFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    FuzzIpcPhase();
    FuzzHandlePolicyPhase();
    FuzzMergePolicyPhase();
    FuzzEventPhase();
    FuzzSubscribePhase();
}

void OptimizationBatteryExclusionAppsFuzzer::ParseInput()
{
    pos_ = 0;
    stringSize_ = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    seed_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    userId_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    queryPolicy_ = CommonFuzzer::GetU32Data(data_, pos_, size_);
    uint32_t reserved1 = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data_, pos_, size_));
    uint32_t reserved2 = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data_, pos_, size_));
    (void)reserved1;
    (void)reserved2;
    adminName_ = CommonFuzzer::GetString(data_, pos_, stringSize_, size_);
    invalidJson_ = CommonFuzzer::GetString(data_, pos_, stringSize_, size_);
    appIdentifier_ = CommonFuzzer::GetString(data_, pos_, stringSize_, size_);
}

std::vector<std::string> OptimizationBatteryExclusionAppsFuzzer::GenerateAppIdentifiers() const
{
    uint32_t count = seed_ % (MAX_APP_COUNT + 1);
    std::vector<std::string> apps;
    apps.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        // Repeated identifiers exercise the merge/intersection branches of the serializer.
        apps.push_back("appIdentifier_" + std::to_string(i % DUPLICATE_IDENTIFIER_MOD));
    }
    return apps;
}

std::string OptimizationBatteryExclusionAppsFuzzer::SerializeApps(const std::vector<std::string> &apps) const
{
    std::string json;
    ArrayStringSerializer::GetInstance()->Serialize(apps, json);
    return json;
}

void OptimizationBatteryExclusionAppsFuzzer::FuzzHandlePolicyByIpc(uint32_t operateType,
    const std::vector<std::string> &apps)
{
    uint32_t code = POLICY_FUNC_CODE_NEW(operateType, EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS);
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    parcel.WriteStringVector(apps);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void OptimizationBatteryExclusionAppsFuzzer::FuzzIpcPhase()
{
    std::vector<std::string> apps = GenerateAppIdentifiers();
    std::vector<std::string> emptyApps;
    FuzzHandlePolicyByIpc(static_cast<uint32_t>(FuncOperateType::SET), apps);
    FuzzHandlePolicyByIpc(static_cast<uint32_t>(FuncOperateType::SET), emptyApps);
    FuzzHandlePolicyByIpc(static_cast<uint32_t>(FuncOperateType::REMOVE), apps);
    FuzzHandlePolicyByIpc(static_cast<uint32_t>(FuncOperateType::REMOVE), emptyApps);
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS);
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    parcel.WriteInt32(queryPolicy_);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void OptimizationBatteryExclusionAppsFuzzer::FuzzHandlePolicyDirect(uint32_t operateType,
    const std::vector<std::string> &apps, const std::string &policyJson, const std::string &mergeJson,
    int32_t userId)
{
    uint32_t funcCode = POLICY_FUNC_CODE_NEW(operateType, EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS);
    MessageParcel data;
    data.WriteStringVector(apps);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    handlePolicyData.policyData = policyJson;
    handlePolicyData.mergePolicyData = mergeJson;
    plugin_.OnHandlePolicy(funcCode, data, reply, handlePolicyData, userId);
}

void OptimizationBatteryExclusionAppsFuzzer::FuzzHandlePolicyPhase()
{
    std::vector<std::string> apps = GenerateAppIdentifiers();
    std::vector<std::string> emptyApps;
    std::string validJson = SerializeApps(apps);
    std::string emptyJson = SerializeApps(emptyApps);
    uint32_t setType = static_cast<uint32_t>(FuncOperateType::SET);
    uint32_t removeType = static_cast<uint32_t>(FuncOperateType::REMOVE);
    uint32_t getType = static_cast<uint32_t>(FuncOperateType::GET);
    // SET/REMOVE with valid, empty and over-size input; GET covers the unsupported-operate branch.
    FuzzHandlePolicyDirect(setType, apps, validJson, validJson, userId_);
    FuzzHandlePolicyDirect(setType, apps, emptyJson, emptyJson, EdmConstants::DEFAULT_USER_ID);
    FuzzHandlePolicyDirect(setType, emptyApps, validJson, validJson, userId_);
    FuzzHandlePolicyDirect(setType, apps, invalidJson_, invalidJson_, userId_);
    FuzzHandlePolicyDirect(removeType, apps, validJson, validJson, userId_);
    FuzzHandlePolicyDirect(removeType, emptyApps, validJson, validJson, EdmConstants::DEFAULT_USER_ID);
    FuzzHandlePolicyDirect(removeType, apps, invalidJson_, invalidJson_, userId_);
    FuzzHandlePolicyDirect(getType, apps, validJson, validJson, userId_);
    // Cover the parcel-deserialize-failure branch with an empty parcel.
    uint32_t funcCode = POLICY_FUNC_CODE_NEW(setType, EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS);
    MessageParcel emptyData;
    MessageParcel emptyReply;
    HandlePolicyData emptyHandlePolicyData;
    plugin_.OnHandlePolicy(funcCode, emptyData, emptyReply, emptyHandlePolicyData, userId_);
}

void OptimizationBatteryExclusionAppsFuzzer::FuzzMergePolicyPhase()
{
    std::vector<std::string> apps = GenerateAppIdentifiers();
    std::string validJson = SerializeApps(apps);
    AdminValueItemsMap adminValues;
    adminValues[adminName_] = validJson;
    adminValues[FUZZ_ADMIN_NAME] = "";
    adminValues[std::string(FUZZ_ADMIN_NAME) + ".merge"] = validJson;
    adminValues[std::string(FUZZ_ADMIN_NAME) + ".invalid"] = invalidJson_;
    FuzzPolicyManager *manager = GetFuzzPolicyManager();
    std::string othersMergePolicyData;
    // Multiple admins with valid/invalid/empty values.
    manager->SetAdminValues(adminValues);
    plugin_.GetOthersMergePolicyData(adminName_, userId_, othersMergePolicyData);
    plugin_.GetOthersMergePolicyData(FUZZ_ADMIN_NAME, userId_, othersMergePolicyData);
    // Only the queried admin exists: covers the empty-after-erase branch.
    AdminValueItemsMap selfOnly;
    selfOnly[adminName_] = validJson;
    manager->SetAdminValues(selfOnly);
    plugin_.GetOthersMergePolicyData(adminName_, userId_, othersMergePolicyData);
    // No admin at all: covers the empty-map branch.
    manager->SetAdminValues({});
    plugin_.GetOthersMergePolicyData(adminName_, userId_, othersMergePolicyData);
}

void OptimizationBatteryExclusionAppsFuzzer::FuzzEventPhase()
{
    std::vector<std::string> apps = GenerateAppIdentifiers();
    std::string appList = SerializeApps(apps);
    // APP_IDENTIFIER present and contained in the policy list.
    if (!apps.empty()) {
        EventFwk::CommonEventData matchData;
        EventFwk::Want matchWant;
        matchWant.SetParam(EdmConstants::APP_IDENTIFIER, apps.front());
        matchData.SetWant(matchWant);
        EdmEventData edmMatchData;
        edmMatchData.commonEventData = matchData;
        HandlePolicyData handlePolicyData;
        handlePolicyData.policyData = appList;
        handlePolicyData.mergePolicyData = appList;
        plugin_.OnPluginEvent(adminName_, handlePolicyData, edmMatchData, userId_);
    }
    // APP_IDENTIFIER present but not in the policy list.
    EventFwk::CommonEventData missData;
    EventFwk::Want missWant;
    missWant.SetParam(EdmConstants::APP_IDENTIFIER, appIdentifier_);
    missData.SetWant(missWant);
    EdmEventData edmMissData;
    edmMissData.commonEventData = missData;
    HandlePolicyData missPolicyData;
    missPolicyData.policyData = appList;
    missPolicyData.mergePolicyData = appList;
    plugin_.OnPluginEvent(adminName_, missPolicyData, edmMissData, userId_);
    // APP_IDENTIFIER missing: covers the empty-identifier branch.
    EventFwk::CommonEventData emptyData;
    EventFwk::Want emptyWant;
    emptyData.SetWant(emptyWant);
    EdmEventData edmEmptyData;
    edmEmptyData.commonEventData = emptyData;
    HandlePolicyData emptyPolicyData;
    emptyPolicyData.policyData = appList;
    emptyPolicyData.mergePolicyData = appList;
    plugin_.OnPluginEvent(adminName_, emptyPolicyData, edmEmptyData, userId_);
}

void OptimizationBatteryExclusionAppsFuzzer::FuzzSubscribePhase()
{
    plugin_.SubscribeEvent();
    plugin_.UnsubscribeEvent();
    std::vector<std::string> apps = GenerateAppIdentifiers();
    std::vector<std::string> failedData;
    plugin_.SetOtherModulePolicy(apps, userId_, failedData);
    plugin_.SetOtherModulePolicy(apps, EdmConstants::DEFAULT_USER_ID, failedData);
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
    OptimizationBatteryExclusionAppsFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
