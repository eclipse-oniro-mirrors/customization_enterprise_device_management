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

#include "disallow_screen_record_for_account_plugin_fuzzer.h"

#include <string>

#include "common_fuzzer.h"
#include "disallow_screen_record_for_account_plugin.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "handle_policy_data.h"
#include "ienterprise_device_mgr.h"
#include "message_parcel.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t STRING_COUNT = 3;
constexpr size_t INT32_COUNT = 2;
constexpr size_t MIN_SIZE = sizeof(int32_t) * INT32_COUNT + STRING_COUNT;
constexpr int32_t HAS_USERID = 1;
constexpr int32_t HAS_ADMIN = 0;
constexpr int32_t WITHOUT_ADMIN = 1;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

void FuzzLegacyIpc(uint32_t interfaceCode, const uint8_t *data, size_t size,
    const AppExecFwk::ElementName &admin, const std::string &permissionTag, int32_t accountId, bool disallow)
{
    uint32_t setCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET), interfaceCode);
    MessageParcel setData;
    setData.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    setData.WriteInt32(HAS_USERID);
    setData.WriteInt32(accountId);
    setData.WriteParcelable(&admin);
    setData.WriteString(permissionTag);
    setData.WriteBool(disallow);
    CommonFuzzer::OnRemoteRequestFuzzerTest(setCode, data, size, setData);

    uint32_t getCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::GET), interfaceCode);
    MessageParcel getData;
    getData.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    getData.WriteInt32(HAS_USERID);
    getData.WriteInt32(accountId);
    getData.WriteString(permissionTag);
    if (disallow) {
        getData.WriteInt32(HAS_ADMIN);
        getData.WriteParcelable(&admin);
    } else {
        getData.WriteInt32(WITHOUT_ADMIN);
    }
    CommonFuzzer::OnRemoteRequestFuzzerTest(getCode, data, size, getData);
}

void FuzzNewIpc(uint32_t interfaceCode, const uint8_t *data, size_t size, int32_t accountId,
    int32_t queryPolicy, bool disallow)
{
    uint32_t setCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), interfaceCode);
    MessageParcel setData;
    setData.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    setData.WriteInt32(accountId);
    setData.WriteBool(disallow);
    CommonFuzzer::OnRemoteRequestFuzzerTest(setCode, data, size, setData);

    uint32_t getCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET), interfaceCode);
    MessageParcel getData;
    getData.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    getData.WriteInt32(accountId);
    getData.WriteInt32(queryPolicy);
    CommonFuzzer::OnRemoteRequestFuzzerTest(getCode, data, size, getData);
}

void FuzzPluginDirect(const std::string &adminName, int32_t userId, bool disallow)
{
    DisallowScreenRecordForAccountPlugin plugin;
    plugin.GetCode();
    plugin.GetPolicyName();
    plugin.GetPermission(FuncOperateType::SET, IPlugin::PermissionType::SUPER_DEVICE_ADMIN);
    plugin.GetApiType(FuncOperateType::SET);
    plugin.NeedSavePolicy();
    plugin.IsGlobalPolicy();

    uint32_t setCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET), plugin.GetCode());
    HandlePolicyData policyData;
    policyData.policyData = disallow ? EdmConstants::CONST_TRUE : EdmConstants::CONST_FALSE;
    policyData.mergePolicyData = EdmConstants::CONST_FALSE;
    MessageParcel handleData;
    handleData.WriteBool(disallow);
    MessageParcel reply;
    plugin.OnHandlePolicy(setCode, handleData, reply, policyData, userId);
    MessageParcel prepareData;
    prepareData.WriteBool(disallow);
    plugin.OnHandlePolicyPrepare(setCode, prepareData, reply, policyData, userId);

    std::string currentPolicy = policyData.policyData;
    MessageParcel getData;
    MessageParcel getReply;
    plugin.OnGetPolicy(currentPolicy, getData, getReply, userId);
    std::string mergeData;
    plugin.OnAdminRemove(adminName, policyData.policyData, mergeData, userId);
    plugin.OnAdminRemoveDone(adminName, policyData.policyData, userId);
    plugin.GetOthersMergePolicyData(adminName, userId, mergeData);
    plugin.OnOtherServiceStart(userId);
    plugin.OnOtherServiceStartForAdmin(adminName, userId);
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return 0;
    }
    if (size < MIN_SIZE) {
        return 0;
    }
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    int32_t accountId = CommonFuzzer::GetU32Data(data, pos, size);
    int32_t queryPolicy = CommonFuzzer::GetU32Data(data, pos, size);
    std::string bundleName = CommonFuzzer::GetString(data, pos, stringSize, size);
    std::string abilityName = CommonFuzzer::GetString(data, pos, stringSize, size);
    std::string permissionTag = CommonFuzzer::GetString(data, pos, stringSize, size);
    bool disallow = CommonFuzzer::GetU32Data(data) % BINARY_DECISION_DIVISOR;

    AppExecFwk::ElementName admin;
    admin.SetBundleName(bundleName);
    admin.SetAbilityName(abilityName);
    uint32_t interfaceCode = EdmInterfaceCode::DISALLOW_SCREEN_RECORD_FOR_ACCOUNT;
    FuzzLegacyIpc(interfaceCode, data, size, admin, permissionTag, accountId, disallow);
    FuzzNewIpc(interfaceCode, data, size, accountId, queryPolicy, disallow);
    FuzzPluginDirect(bundleName, accountId, disallow);
    return 0;
}
} // namespace EDM
} // namespace OHOS
