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

#include "power_mode_settings_plugin_fuzzer.h"

#include <system_ability_definition.h>

#define protected public
#define private public
#include "power_mode_settings_plugin.h"
#undef protected
#undef private
#include "cJSON.h"
#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "ienterprise_device_mgr.h"
#include "message_parcel.h"
#include "power_policy.h"
#include "setting_item_policy.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 28;
constexpr size_t STRING_COUNT = 4;
constexpr size_t INT32_COUNT = 6;
constexpr int32_t SETTINGS_ITEM_COUNT = 6;
constexpr int32_t MAX_POWER_POLICY_ACTION = 5;
constexpr uint32_t MAX_POWER_SCENE = 2;
const char* const FUZZ_SUSPEND_KEY_TIME_OUT = "timeout";
const char* const FUZZ_KEY_POWER_SCENE = "powerScene";
const char* const FUZZ_KEY_POWER_POLICY = "powerPolicy";
const char* const FUZZ_KEY_POWER_POLICY_ACTION = "powerPolicyAction";
const char* const FUZZ_KEY_DELAY_TIME = "delayTime";
const char* const FUZZ_KEY_ACTION = "action";
const char* const FUZZ_KEY_DELAY_MS = "delayMs";

class PowerModeSettingsFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void FuzzIpcPhase();
    void FuzzDirectPolicyPhase();
    void FuzzDispatchPhase();
    void FuzzScreenOffPhase();
    void FuzzPowerPolicyPhase();
    void FuzzCrossUserAndJsonPhase();
    void FuzzJsonObjectPhase();
    void FuzzCallbackPhase();
    void FuzzSetPolicyByIpc(int32_t item, const std::string &value);
    void FuzzGetPolicyByIpc(int32_t item);
    void FuzzHandlePolicyDirect(uint32_t funcCode, int32_t item, const std::string &value, int32_t userId);
    void FuzzGetPolicyDirect(int32_t item, int32_t userId);
    std::string GetItemValue(int32_t item, const std::string &screenOffTime) const;
    std::string CreatePowerPolicyJson() const;
    cJSON *CreateSuspendObject() const;

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t userId_ = 0;
    int32_t powerPolicyAction_ = 0;
    int32_t delayTime_ = 0;
    int32_t screenOffTimeValue_ = 0;
    int32_t queryPolicy_ = 0;
    uint32_t powerScene_ = 0;
    bool isAc_ = false;
    std::string screenOffTimeStr_;
    std::string adminName_;
    std::string policyData_;
    std::string mergeData_;
    std::string powerPolicyStr_;
    PowerModeSettingsPlugin plugin_{EdmInterfaceCode::POWER_MODE_SETTINGS,
        PolicyName::POLICY_POWER_MODE_SETTINGS};
};

void PowerModeSettingsFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    FuzzIpcPhase();
    FuzzDirectPolicyPhase();
    FuzzDispatchPhase();
    FuzzScreenOffPhase();
    FuzzPowerPolicyPhase();
    FuzzCrossUserAndJsonPhase();
    FuzzJsonObjectPhase();
    FuzzCallbackPhase();
}

void PowerModeSettingsFuzzer::ParseInput()
{
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    userId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    powerPolicyAction_ = CommonFuzzer::GetU32Data(data_, pos, size_) % MAX_POWER_POLICY_ACTION;
    delayTime_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    screenOffTimeValue_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    queryPolicy_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    powerScene_ = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data_, pos, size_)) % MAX_POWER_SCENE;
    screenOffTimeStr_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    adminName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    policyData_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    mergeData_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    powerPolicyStr_ = CreatePowerPolicyJson();
    isAc_ = CommonFuzzer::GetU32Data(data_) % BINARY_DECISION_DIVISOR;
}

std::string PowerModeSettingsFuzzer::CreatePowerPolicyJson() const
{
    cJSON *root = cJSON_CreateObject();
    if (root == nullptr) {
        return "";
    }
    cJSON *policyObj = cJSON_CreateObject();
    if (policyObj == nullptr) {
        cJSON_Delete(root);
        return "";
    }
    cJSON_AddNumberToObject(root, FUZZ_KEY_POWER_SCENE, powerScene_);
    cJSON_AddNumberToObject(policyObj, FUZZ_KEY_POWER_POLICY_ACTION, powerPolicyAction_);
    cJSON_AddNumberToObject(policyObj, FUZZ_KEY_DELAY_TIME, delayTime_);
    cJSON_AddItemToObject(root, FUZZ_KEY_POWER_POLICY, policyObj);
    char *jsonStr = cJSON_PrintUnformatted(root);
    std::string ret = jsonStr == nullptr ? "" : std::string(jsonStr);
    if (jsonStr != nullptr) {
        cJSON_free(jsonStr);
    }
    cJSON_Delete(root);
    return ret;
}

cJSON *PowerModeSettingsFuzzer::CreateSuspendObject() const
{
    cJSON *root = cJSON_CreateObject();
    if (root == nullptr) {
        return nullptr;
    }
    cJSON *valueObj = cJSON_CreateObject();
    if (valueObj == nullptr) {
        cJSON_Delete(root);
        return nullptr;
    }
    cJSON_AddNumberToObject(valueObj, FUZZ_KEY_ACTION, powerPolicyAction_);
    cJSON_AddNumberToObject(valueObj, FUZZ_KEY_DELAY_MS, delayTime_);
    cJSON_AddItemToObject(root, FUZZ_SUSPEND_KEY_TIME_OUT, valueObj);
    return root;
}

std::string PowerModeSettingsFuzzer::GetItemValue(int32_t item, const std::string &screenOffTime) const
{
    if (item == static_cast<int32_t>(SettingsItem::POWER_POLICY_DC) ||
        item == static_cast<int32_t>(SettingsItem::POWER_POLICY_AC)) {
        return powerPolicyStr_;
    }
    return screenOffTime;
}

void PowerModeSettingsFuzzer::FuzzSetPolicyByIpc(int32_t item, const std::string &value)
{
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    parcel.WriteInt32(item);
    parcel.WriteString(value);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void PowerModeSettingsFuzzer::FuzzGetPolicyByIpc(int32_t item)
{
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    MessageParcel parcel;
    if (!parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor())) {
        return;
    }
    parcel.WriteInt32(userId_);
    parcel.WriteInt32(queryPolicy_);
    parcel.WriteInt32(item);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
}

void PowerModeSettingsFuzzer::FuzzHandlePolicyDirect(uint32_t funcCode, int32_t item,
    const std::string &value, int32_t userId)
{
    MessageParcel data;
    data.WriteInt32(item);
    data.WriteString(value);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    plugin_.OnHandlePolicy(funcCode, data, reply, handlePolicyData, userId);
}

void PowerModeSettingsFuzzer::FuzzGetPolicyDirect(int32_t item, int32_t userId)
{
    std::string currentData = policyData_;
    MessageParcel data;
    data.WriteInt32(item);
    MessageParcel reply;
    plugin_.OnGetPolicy(currentData, data, reply, userId);
}

void PowerModeSettingsFuzzer::FuzzIpcPhase()
{
    for (int32_t item = 0; item < SETTINGS_ITEM_COUNT; item++) {
        FuzzSetPolicyByIpc(item, GetItemValue(item, screenOffTimeStr_));
        FuzzGetPolicyByIpc(item);
    }
}

void PowerModeSettingsFuzzer::FuzzDirectPolicyPhase()
{
    uint32_t setFuncCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    uint32_t getFuncCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    MessageParcel emptyData;
    MessageParcel emptyReply;
    HandlePolicyData emptyHandleData;
    plugin_.OnHandlePolicy(setFuncCode, emptyData, emptyReply, emptyHandleData, userId_);
    plugin_.OnHandlePolicy(getFuncCode, emptyData, emptyReply, emptyHandleData, userId_);
    std::string emptyGetPolicyData = policyData_;
    plugin_.OnGetPolicy(emptyGetPolicyData, emptyData, emptyReply, userId_);
    uint32_t oldSetFuncCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    FuzzHandlePolicyDirect(oldSetFuncCode, static_cast<int32_t>(SettingsItem::POWER_POLICY_AC),
        powerPolicyStr_, userId_);
    for (int32_t item = 0; item < SETTINGS_ITEM_COUNT; item++) {
        std::string itemValue = GetItemValue(item, std::to_string(screenOffTimeValue_));
        FuzzHandlePolicyDirect(setFuncCode, item, itemValue, userId_);
        FuzzHandlePolicyDirect(setFuncCode, item, itemValue, EdmConstants::DEFAULT_USER_ID);
        FuzzGetPolicyDirect(item, userId_);
        FuzzGetPolicyDirect(item, EdmConstants::DEFAULT_USER_ID);
    }
}

void PowerModeSettingsFuzzer::FuzzDispatchPhase()
{
    for (int32_t item = 0; item < SETTINGS_ITEM_COUNT; item++) {
        plugin_.DispatchSetPolicy(item, GetItemValue(item, std::to_string(screenOffTimeValue_)));
        MessageParcel dispatchReply;
        plugin_.DispatchGetPolicy(item, dispatchReply);
    }
}

void PowerModeSettingsFuzzer::FuzzScreenOffPhase()
{
    plugin_.SetScreenOffTime(std::to_string(screenOffTimeValue_), plugin_.GetScreenOffTimeKey(isAc_));
    plugin_.SetScreenOffTime(screenOffTimeStr_, plugin_.GetScreenOffTimeKey(!isAc_));
    MessageParcel screenOffReply;
    plugin_.GetScreenOffTime(screenOffReply, isAc_);
}

void PowerModeSettingsFuzzer::FuzzPowerPolicyPhase()
{
    plugin_.SetPowerPolicy(powerPolicyStr_, plugin_.GetSuspendKey(isAc_));
    plugin_.SetPowerPolicy(policyData_, plugin_.GetSuspendKey(!isAc_));
    MessageParcel powerPolicyReply;
    plugin_.GetPowerPolicy(powerPolicyReply, isAc_);
}

void PowerModeSettingsFuzzer::FuzzCrossUserAndJsonPhase()
{
    plugin_.IsCrossUserNotAllowed(userId_);
    plugin_.IsCrossUserNotAllowed(EdmConstants::DEFAULT_USER_ID);
    uint32_t parsedScene = 0;
    PowerPolicy parsedPolicy;
    plugin_.ParsePowerPolicy(powerPolicyStr_, parsedScene, parsedPolicy);
    plugin_.ParsePowerPolicy(policyData_, parsedScene, parsedPolicy);
    std::string sceneKey;
    plugin_.GetPowerSceneKey(static_cast<uint32_t>(PowerScene::TIME_OUT), sceneKey);
    plugin_.GetPowerSceneKey(powerScene_, sceneKey);
}

void PowerModeSettingsFuzzer::FuzzJsonObjectPhase()
{
    cJSON *suspendRoot = CreateSuspendObject();
    if (suspendRoot == nullptr) {
        return;
    }
    PowerPolicy objectPolicy;
    plugin_.SetPowerPolicyObject(suspendRoot, FUZZ_SUSPEND_KEY_TIME_OUT, objectPolicy);
    plugin_.UpdateSuspendSettingsData(suspendRoot, FUZZ_SUSPEND_KEY_TIME_OUT,
        plugin_.GetSuspendKey(isAc_), objectPolicy);
    cJSON_Delete(suspendRoot);
    PowerPolicy suspendPolicy;
    plugin_.DealPowerSuspendPolicy(FUZZ_SUSPEND_KEY_TIME_OUT, plugin_.GetSuspendKey(isAc_),
        suspendPolicy, true);
    plugin_.DealPowerSuspendPolicy(FUZZ_SUSPEND_KEY_TIME_OUT, plugin_.GetSuspendKey(!isAc_),
        suspendPolicy, false);
    plugin_.DealPowerSuspendPolicy(policyData_, plugin_.GetSuspendKey(isAc_), suspendPolicy, true);
}

void PowerModeSettingsFuzzer::FuzzCallbackPhase()
{
    uint32_t setFuncCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    plugin_.OnAdminRemove(adminName_, policyData_, mergeData_, userId_);
    plugin_.OnAdminRemoveDone(adminName_, policyData_, userId_);
    plugin_.OnHandlePolicyDone(setFuncCode, adminName_, true, userId_);
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    PowerModeSettingsFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
