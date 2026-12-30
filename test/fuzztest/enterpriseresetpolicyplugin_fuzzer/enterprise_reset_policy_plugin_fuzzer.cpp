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

#include "enterprise_reset_policy_plugin_fuzzer.h"

#include <string>
#include <vector>

#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "enterprise_reset_policy_plugin.h"
#include "enterprise_reset_policy_query.h"
#include "func_code.h"
#include "handle_policy_data.h"
#include "ienterprise_device_mgr.h"
#include "managed_policy.h"
#include "message_parcel.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 16;
constexpr size_t BYTE_BITS = 8;
constexpr size_t STRING_SIZE_DIVISOR = 2;
constexpr int32_t ILLEGAL_POLICY_VALUE = -1;
constexpr uint32_t INVALID_POLICY_CODE = static_cast<uint32_t>(EdmInterfaceCode::POLICY_CODE_END) + 1;
constexpr int32_t DEFAULT_POLICY_VALUE = static_cast<int32_t>(EnterpriseResetPolicy::DEFAULT);
constexpr int32_t AUTH_ON_POLICY_VALUE = static_cast<int32_t>(EnterpriseResetPolicy::ENTERPRISE_ACCOUNT_AUTH_ON);
constexpr int32_t AUTH_OFF_POLICY_VALUE = static_cast<int32_t>(EnterpriseResetPolicy::ENTERPRISE_ACCOUNT_AUTH_OFF);
constexpr int32_t DEFAULT_USER_ID = EdmConstants::DEFAULT_USER_ID;

// Fuzz enterprise account verification configuration (factory reset online verify):
// IPC SET/GET, plugin OnHandlePolicy, plugin callback lifecycle and policy query.
class EnterpriseResetPolicyFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    int32_t ReadInt32() const;
    std::string ReadString() const;
    void FuzzIpcSetPolicy();
    void FuzzIpcGetPolicy();
    void FuzzIpcUnsupportedOperateType();
    void FuzzPluginOnHandlePolicy();
    void FuzzPluginLifecycle();
    void FuzzQueryPolicy();

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
};

int32_t EnterpriseResetPolicyFuzzer::ReadInt32() const
{
    int32_t value = 0;
    for (size_t i = 0; i < sizeof(int32_t) && i < size_; ++i) {
        value |= static_cast<int32_t>(data_[i]) << (BYTE_BITS * i);
    }
    return value;
}

std::string EnterpriseResetPolicyFuzzer::ReadString() const
{
    return std::string(reinterpret_cast<const char *>(data_), size_ / STRING_SIZE_DIVISOR);
}

void EnterpriseResetPolicyFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    FuzzIpcSetPolicy();
    FuzzIpcGetPolicy();
    FuzzIpcUnsupportedOperateType();
    FuzzPluginOnHandlePolicy();
    FuzzPluginLifecycle();
    FuzzQueryPolicy();
}

void EnterpriseResetPolicyFuzzer::FuzzIpcSetPolicy()
{
    std::vector<int32_t> policyValues = {ReadInt32(), ILLEGAL_POLICY_VALUE, DEFAULT_POLICY_VALUE,
        AUTH_ON_POLICY_VALUE, AUTH_OFF_POLICY_VALUE};
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::ENTERPRISE_RESET_POLICY);
    for (int32_t policyValue : policyValues) {
        MessageParcel parcel;
        parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
        parcel.WriteInt32(DEFAULT_USER_ID);
        parcel.WriteInt32(policyValue);
        CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
    }
}

void EnterpriseResetPolicyFuzzer::FuzzIpcGetPolicy()
{
    std::vector<uint32_t> codes = {
        POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
            EdmInterfaceCode::ENTERPRISE_RESET_POLICY),
        POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::GET), EdmInterfaceCode::ENTERPRISE_RESET_POLICY),
    };
    std::vector<int32_t> queryPolicies = {static_cast<int32_t>(QueryPolicy::SELF),
        static_cast<int32_t>(QueryPolicy::ALL)};
    for (uint32_t code : codes) {
        for (int32_t queryPolicy : queryPolicies) {
            MessageParcel parcel;
            parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
            parcel.WriteInt32(DEFAULT_USER_ID);
            parcel.WriteInt32(queryPolicy);
            CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
        }
    }
}

void EnterpriseResetPolicyFuzzer::FuzzIpcUnsupportedOperateType()
{
    std::vector<uint32_t> codes = {
        POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE),
            EdmInterfaceCode::ENTERPRISE_RESET_POLICY),
        POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::UNKNOWN),
            EdmInterfaceCode::ENTERPRISE_RESET_POLICY),
        POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET), INVALID_POLICY_CODE),
    };
    for (uint32_t code : codes) {
        MessageParcel parcel;
        parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
        parcel.WriteInt32(DEFAULT_USER_ID);
        parcel.WriteInt32(ReadInt32());
        CommonFuzzer::OnRemoteRequestFuzzerTest(code, data_, size_, parcel);
    }
}

void EnterpriseResetPolicyFuzzer::FuzzPluginOnHandlePolicy()
{
    EnterpriseResetPolicyPlugin plugin;
    std::vector<uint32_t> codes = {
        POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
            EdmInterfaceCode::ENTERPRISE_RESET_POLICY),
        POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET), EdmInterfaceCode::ENTERPRISE_RESET_POLICY),
        POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
            EdmInterfaceCode::ENTERPRISE_RESET_POLICY),
        POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::REMOVE),
            EdmInterfaceCode::ENTERPRISE_RESET_POLICY),
        POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::UNKNOWN),
            EdmInterfaceCode::ENTERPRISE_RESET_POLICY),
    };
    for (uint32_t code : codes) {
        HandlePolicyData policyData;
        MessageParcel reply;
        MessageParcel emptyData;
        plugin.OnHandlePolicy(code, emptyData, reply, policyData, DEFAULT_USER_ID);
        MessageParcel valueData;
        valueData.WriteInt32(ReadInt32());
        plugin.OnHandlePolicy(code, valueData, reply, policyData, DEFAULT_USER_ID);
        MessageParcel stringData;
        stringData.WriteString(ReadString());
        plugin.OnHandlePolicy(code, stringData, reply, policyData, DEFAULT_USER_ID);
    }
}

void EnterpriseResetPolicyFuzzer::FuzzPluginLifecycle()
{
    EnterpriseResetPolicyPlugin plugin;
    std::string adminName = ReadString();
    std::string policyData = ReadString();
    std::string mergeData = ReadString();
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::ENTERPRISE_RESET_POLICY);
    plugin.OnHandlePolicyDone(code, adminName, true, DEFAULT_USER_ID);
    plugin.OnAdminRemove(adminName, policyData, mergeData, DEFAULT_USER_ID);
    plugin.OnAdminRemoveDone(adminName, policyData, DEFAULT_USER_ID);
    plugin.OnOtherServiceStart(DEFAULT_USER_ID);
    plugin.OnOtherServiceStartForAdmin(adminName, DEFAULT_USER_ID);
    std::string othersMergeData;
    plugin.GetOthersMergePolicyData(adminName, DEFAULT_USER_ID, othersMergeData);
    MessageParcel data;
    MessageParcel reply;
    plugin.OnGetPolicy(policyData, data, reply, DEFAULT_USER_ID);
}

void EnterpriseResetPolicyFuzzer::FuzzQueryPolicy()
{
    EnterpriseResetPolicyQuery query;
    query.GetPolicyName();
    query.GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
    std::vector<int32_t> userIds = {DEFAULT_USER_ID, ReadInt32()};
    for (int32_t userId : userIds) {
        std::string policyData;
        MessageParcel data;
        MessageParcel reply;
        data.WriteInt32(ReadInt32());
        query.QueryPolicy(policyData, data, reply, userId);
    }
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnterpriseResetPolicyFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
