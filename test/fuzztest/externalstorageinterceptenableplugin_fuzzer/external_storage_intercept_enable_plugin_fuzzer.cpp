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

#include "external_storage_intercept_enable_plugin_fuzzer.h"

#include <system_ability_definition.h>

#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "external_storage_intercept_enable_plugin.h"
#include "func_code.h"
#include "ienterprise_device_mgr.h"
#include "message_parcel.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 19;
constexpr int32_t STRING_COUNT = 3;
constexpr int32_t INT32_COUNT = 4;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

void FuzzPluginDirect(ExternalStorageInterceptEnablePlugin &plugin, const uint8_t *data, const size_t size,
    int32_t &pos, int32_t stringSize)
{
    std::string adminName = CommonFuzzer::GetString(data, pos, stringSize, size);
    std::string policyData = CommonFuzzer::GetString(data, pos, stringSize, size);
    std::string mergeData = CommonFuzzer::GetString(data, pos, stringSize, size);
    int32_t userId = CommonFuzzer::GetU32Data(data, pos, size);
    bool dataStatus = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    plugin.OnAdminRemove(adminName, policyData, mergeData, userId);

    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::EXTERNAL_STORAGE_INTERCEPT_ENABLE);
    MessageParcel request;
    request.WriteBool(dataStatus);
    MessageParcel reply;
    HandlePolicyData handlePolicyData{policyData, mergeData, false};
    plugin.OnHandlePolicy(funcCode, request, reply, handlePolicyData, userId);
    plugin.OnHandlePolicyDone(funcCode, adminName, true, userId);
    plugin.OnAdminRemoveDone(adminName, policyData, userId);

    std::string getPolicyData = policyData;
    MessageParcel getReply;
    plugin.OnGetPolicy(getPolicyData, request, getReply, userId);
    std::string others;
    plugin.GetOthersMergePolicyData(adminName, userId, others);
    plugin.OnOtherServiceStart(0);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    int32_t stringSize = static_cast<int32_t>((size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    int32_t pos = 0;
    bool status = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    uint32_t setCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::EXTERNAL_STORAGE_INTERCEPT_ENABLE);
    MessageParcel setParcel;
    setParcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    setParcel.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    setParcel.WriteBool(status);
    CommonFuzzer::OnRemoteRequestFuzzerTest(setCode, data, size, setParcel);

    int32_t queryPolicy = CommonFuzzer::GetU32Data(data, pos, size);
    uint32_t getCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::EXTERNAL_STORAGE_INTERCEPT_ENABLE);
    MessageParcel getParcel;
    getParcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    getParcel.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    getParcel.WriteInt32(queryPolicy);
    CommonFuzzer::OnRemoteRequestFuzzerTest(getCode, data, size, getParcel);

    ExternalStorageInterceptEnablePlugin plugin;
    FuzzPluginDirect(plugin, data, size, pos, stringSize);
    return 0;
}
} // namespace EDM
} // namespace OHOS
