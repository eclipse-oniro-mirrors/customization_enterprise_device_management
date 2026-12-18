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

#include "set_key_code_plugin_fuzzer.h"

#include <string>
#include <unordered_map>
#include <vector>

#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "enterprise_device_mgr_proxy.h"
#include "func_code.h"
#include "handle_policy_data.h"
#include "ienterprise_device_mgr.h"
#include "ipolicy_manager.h"
#include "key_code.h"
#include "message_parcel.h"
#include "set_key_code_plugin.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t STRING_COUNT = 10;
constexpr size_t INT32_COUNT = 1;
constexpr size_t MIN_SIZE = sizeof(int32_t) * INT32_COUNT + STRING_COUNT;
constexpr uint32_t MAX_KEY_CODE = 32;
constexpr uint32_t MAX_KEY_POLICY = 4;
constexpr uint32_t MAX_VECTOR_SIZE = 40;
constexpr uint32_t MAX_KEY_CODES = 8;

struct FuzzContext {
    const uint8_t *data = nullptr;
    size_t size = 0;
    int32_t pos = 0;
    int32_t stringSize = 0;
    uint32_t seed = 0;
    std::string adminName;
    std::string policyData;
    std::string mergeData;
    int32_t userId = 0;
    std::vector<KeyCustomization> keyCustomizations;
    std::vector<int32_t> keyCodes;
};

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

    void SetAdminValues(const AdminValueItemsMap &adminValues)
    {
        adminValues_ = adminValues;
    }

private:
    AdminValueItemsMap adminValues_;
};

FuzzPolicyManager *GetFuzzPolicyManager()
{
    static FuzzPolicyManager manager;
    return &manager;
}

KeyCustomization GenerateKeyCustomization(uint32_t seed, uint32_t index)
{
    KeyCustomization keyCustomization;
    keyCustomization.keyCode = static_cast<int32_t>((seed + index) % MAX_KEY_CODE);
    keyCustomization.keyPolicy = static_cast<int32_t>((seed / (index + 1)) % MAX_KEY_POLICY);
    return keyCustomization;
}

std::vector<KeyCustomization> GenerateKeyCustomizations(uint32_t seed)
{
    uint32_t count = seed % (MAX_VECTOR_SIZE + 1);
    std::vector<KeyCustomization> keyCustomizations;
    keyCustomizations.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        keyCustomizations.push_back(GenerateKeyCustomization(seed, i));
    }
    return keyCustomizations;
}

std::vector<int32_t> GenerateKeyCodes(uint32_t seed)
{
    uint32_t count = seed % MAX_KEY_CODES;
    std::vector<int32_t> keyCodes;
    keyCodes.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        keyCodes.push_back(static_cast<int32_t>((seed + i) % MAX_KEY_CODE));
    }
    return keyCodes;
}

std::string BuildKeyJson(const std::vector<KeyCustomization> &items)
{
    std::string json = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            json += ",";
        }
        json += "{\"keyCode\":" + std::to_string(items[i].keyCode) +
            ",\"keyPolicy\":" + std::to_string(items[i].keyPolicy) + "}";
    }
    json += "]";
    return json;
}

void FuzzMergePolicy(SetKeyCodePlugin &plugin, const FuzzContext &ctx)
{
    std::string validJson = BuildKeyJson(ctx.keyCustomizations);
    std::vector<KeyCustomization> otherItems = ctx.keyCustomizations;
    if (!otherItems.empty()) {
        otherItems[0].keyPolicy = 0;
    }
    AdminValueItemsMap adminValues;
    adminValues[ctx.adminName] = validJson;
    adminValues[ctx.mergeData] = BuildKeyJson(otherItems);
    adminValues[ctx.policyData] = ctx.policyData;
    FuzzPolicyManager *manager = GetFuzzPolicyManager();
    manager->SetAdminValues(adminValues);
    std::string mergedPolicy;
    plugin.GetOthersMergePolicyData(ctx.adminName, ctx.userId, mergedPolicy);
    plugin.GetOthersMergePolicyData(ctx.mergeData, ctx.userId, mergedPolicy);
    plugin.GetOthersMergePolicyData("fuzz_unknown_admin", ctx.userId, mergedPolicy);
    manager->SetAdminValues({});
    plugin.GetOthersMergePolicyData(ctx.adminName, ctx.userId, mergedPolicy);
}

void FuzzIpcRequests(FuzzContext &ctx)
{
    for (uint32_t operateType = static_cast<uint32_t>(FuncOperateType::GET);
        operateType <= static_cast<uint32_t>(FuncOperateType::REMOVE); ++operateType) {
        uint32_t code = POLICY_FUNC_CODE(operateType, EdmInterfaceCode::SET_KEY_CODE_POLICYS);
        AppExecFwk::ElementName admin;
        admin.SetBundleName(CommonFuzzer::GetString(ctx.data, ctx.pos, ctx.stringSize, ctx.size));
        admin.SetAbilityName(CommonFuzzer::GetString(ctx.data, ctx.pos, ctx.stringSize, ctx.size));
        MessageParcel parcel;
        parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
        parcel.WriteInt32(WITHOUT_USERID);
        if (operateType == static_cast<uint32_t>(FuncOperateType::SET)) {
            parcel.WriteParcelable(&admin);
            parcel.WriteString(WITHOUT_PERMISSION_TAG);
            KeyEventHandle::WriteKeyCustomizationVector(parcel, ctx.keyCustomizations);
        } else if (operateType == static_cast<uint32_t>(FuncOperateType::REMOVE)) {
            parcel.WriteParcelable(&admin);
            parcel.WriteString(WITHOUT_PERMISSION_TAG);
            parcel.WriteInt32Vector(ctx.keyCodes);
        } else {
            parcel.WriteString(WITHOUT_PERMISSION_TAG);
            int32_t hasAdmin = static_cast<int32_t>(ctx.seed % BINARY_DECISION_DIVISOR);
            if (hasAdmin) {
                parcel.WriteInt32(HAS_ADMIN);
                parcel.WriteParcelable(&admin);
            } else {
                parcel.WriteInt32(WITHOUT_ADMIN);
            }
        }
        CommonFuzzer::OnRemoteRequestFuzzerTest(code, ctx.data, ctx.size, parcel);
    }
}

void FuzzPluginDirect(SetKeyCodePlugin &plugin, FuzzContext &ctx)
{
    HandlePolicyData handlePolicyData;
    MessageParcel handleData;
    handleData.WriteString(ctx.policyData);
    MessageParcel reply;
    uint32_t setFuncCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::SET_KEY_CODE_POLICYS);
    plugin.OnHandlePolicy(setFuncCode, handleData, reply, handlePolicyData, ctx.userId);

    std::vector<KeyCustomization> currentData = ctx.keyCustomizations;
    std::vector<KeyCustomization> mergePolicyData = ctx.keyCustomizations;
    plugin.OnSetPolicy(ctx.keyCustomizations, currentData, mergePolicyData);
    plugin.OnRemovePolicy(ctx.keyCodes, currentData, mergePolicyData);
    plugin.OnGetPolicy(ctx.policyData, handleData, reply, ctx.userId);
    plugin.OnAdminRemove(ctx.adminName, ctx.policyData, ctx.mergeData, ctx.userId);
    plugin.OnHandlePolicyDone(setFuncCode, ctx.adminName, true, ctx.userId);
    plugin.OnAdminRemoveDone(ctx.adminName, ctx.policyData, ctx.userId);
    plugin.SetOtherModulePolicy(ctx.keyCustomizations);
    plugin.OnOtherServiceStartForAdmin(ctx.adminName, ctx.userId);
    plugin.SubscribeEvent();
    plugin.UnsubscribeEvent();

    std::string othersMergePolicyData;
    plugin.GetOthersMergePolicyData(ctx.adminName, ctx.userId, othersMergePolicyData);
    FuzzMergePolicy(plugin, ctx);
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    IPolicyManager::policyManagerInstance_ = GetFuzzPolicyManager();
    TEST::Utils::SetEdmPermissions();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    FuzzContext ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.stringSize = static_cast<int32_t>((size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    ctx.seed = CommonFuzzer::GetU32Data(data);
    ctx.keyCustomizations = GenerateKeyCustomizations(ctx.seed);
    ctx.keyCodes = GenerateKeyCodes(ctx.seed);
    FuzzIpcRequests(ctx);

    ctx.adminName = CommonFuzzer::GetString(data, ctx.pos, ctx.stringSize, size);
    ctx.policyData = CommonFuzzer::GetString(data, ctx.pos, ctx.stringSize, size);
    ctx.mergeData = CommonFuzzer::GetString(data, ctx.pos, ctx.stringSize, size);
    ctx.userId = CommonFuzzer::GetU32Data(data, ctx.pos, size);
    SetKeyCodePlugin plugin;
    FuzzPluginDirect(plugin, ctx);
    return 0;
}
} // namespace EDM
} // namespace OHOS
