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

#include "set_usb_device_states_plugin_fuzzer.h"

#include <system_ability_definition.h>

#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "ienterprise_device_mgr.h"
#include "ipolicy_manager.h"
#include "message_parcel.h"
#include "set_usb_device_states_plugin.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 61;
constexpr int32_t STRING_COUNT = 1;
constexpr int32_t INT32_COUNT = 15;

// Make the USB intercept policy evaluate to enabled so the public OnHandlePolicy path reaches the state setting logic.
class FuzzPolicyManager : public IPolicyManager {
public:
    ErrCode GetPolicy(const std::string &adminName, const std::string &policyName, std::string &policyValue,
        int32_t userId) override
    {
        (void)adminName;
        (void)userId;
        if (policyName == PolicyName::POLICY_USB_INTERCEPT_ENABLE) {
            policyValue = EdmConstants::CONST_TRUE;
        }
        return ERR_OK;
    }
};

static FuzzPolicyManager g_policyManager;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    IPolicyManager::policyManagerInstance_ = &g_policyManager;
    return 0;
}

USBDeviceConfigInfo BuildConfig(const uint8_t *data, const size_t size, int32_t &pos)
{
    USBDeviceConfigInfo config;
    config.busNum = CommonFuzzer::GetU32Data(data, pos, size);
    config.devAddress = CommonFuzzer::GetU32Data(data, pos, size);
    config.hasConfigId = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    config.configId = CommonFuzzer::GetU32Data(data, pos, size);
    config.hasInterfaceId = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    config.interfaceId = CommonFuzzer::GetU32Data(data, pos, size);
    return config;
}

void FuzzPluginDirect(const uint8_t *data, const size_t size, int32_t &pos, int32_t stringSize)
{
    SetUsbDeviceStatesPlugin plugin;
    int32_t userId = CommonFuzzer::GetU32Data(data, pos, size);
    USBDeviceConfigInfo config = BuildConfig(data, size, pos);
    bool isEnable = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;

    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::SET_USB_DEVICE_STATES);
    MessageParcel request;
    config.Marshalling(request);
    request.WriteBool(isEnable);
    MessageParcel reply;
    HandlePolicyData handlePolicyData{"", "", false};
    plugin.OnHandlePolicy(funcCode, request, reply, handlePolicyData, userId);

    std::string policyData = CommonFuzzer::GetString(data, pos, stringSize, size);
    MessageParcel getReply;
    plugin.OnGetPolicy(policyData, request, getReply, userId);
    plugin.OnHandlePolicyDone(funcCode, policyData, true, userId);
    plugin.OnAdminRemove(policyData, policyData, policyData, userId);
    plugin.OnAdminRemoveDone(policyData, policyData, userId);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    int32_t stringSize = static_cast<int32_t>((size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    int32_t pos = 0;
    USBDeviceConfigInfo config = BuildConfig(data, size, pos);
    bool isEnable = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    uint32_t code = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::SET_USB_DEVICE_STATES);
    MessageParcel parcel;
    parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    parcel.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    config.Marshalling(parcel);
    parcel.WriteBool(isEnable);
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data, size, parcel);

    FuzzPluginDirect(data, size, pos, stringSize);
    return 0;
}
} // namespace EDM
} // namespace OHOS
