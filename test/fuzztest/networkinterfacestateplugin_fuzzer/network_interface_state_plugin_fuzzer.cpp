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

#include "network_interface_state_plugin_fuzzer.h"

#include <string>

#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "ienterprise_device_mgr.h"
#include "message_parcel.h"
#include "network_interface_state_plugin.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr int32_t STRING_COUNT = 1;
constexpr int32_t INT32_COUNT = 2;
constexpr size_t MIN_SIZE = sizeof(int32_t) * INT32_COUNT + STRING_COUNT;
constexpr uint32_t STATE_DIVISOR = 3;
constexpr uint32_t QUERY_POLICY_DIVISOR = 2;

class TestNetworkInterfaceStatePlugin : public NetworkInterfaceStatePlugin {
public:
    using NetworkInterfaceStatePlugin::SetInterfaceState;
    using NetworkInterfaceStatePlugin::GetInterfaceState;
};

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

void FuzzDirectPolicy(NetworkInterfaceStatePlugin &plugin, const std::string &ifaceName,
    int32_t stateValue)
{
    uint32_t setCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::NETWORK_INTERFACE_STATE);
    HandlePolicyData policyData;
    MessageParcel requestData;
    requestData.WriteString(ifaceName);
    requestData.WriteInt32(stateValue);
    MessageParcel reply;
    plugin.OnHandlePolicy(setCode, requestData, reply, policyData, EdmConstants::DEFAULT_USER_ID);

    MessageParcel getData;
    getData.WriteString(ifaceName);
    std::string policyString;
    plugin.OnGetPolicy(policyString, getData, reply, EdmConstants::DEFAULT_USER_ID);
}

void FuzzEmptyPolicy(NetworkInterfaceStatePlugin &plugin)
{
    uint32_t setCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::NETWORK_INTERFACE_STATE);
    HandlePolicyData policyData;
    MessageParcel emptyData;
    MessageParcel reply;
    plugin.OnHandlePolicy(setCode, emptyData, reply, policyData, EdmConstants::DEFAULT_USER_ID);
    std::string policyString;
    plugin.OnGetPolicy(policyString, emptyData, reply, EdmConstants::DEFAULT_USER_ID);
}

void FuzzInterfaceMethods(TestNetworkInterfaceStatePlugin &plugin, const std::string &ifaceName,
    int32_t stateValue)
{
    plugin.SetInterfaceState(ifaceName, NetworkInterfaceState::UP);
    plugin.SetInterfaceState(ifaceName, NetworkInterfaceState::DOWN);
    plugin.SetInterfaceState(ifaceName, static_cast<NetworkInterfaceState>(stateValue));
    NetworkInterfaceState state = NetworkInterfaceState::UP;
    plugin.GetInterfaceState(ifaceName, state);
}

void FuzzPolicyIpc(const std::string &ifaceName, int32_t stateValue, int32_t queryPolicy,
    const uint8_t *data, size_t size)
{
    uint32_t setCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::NETWORK_INTERFACE_STATE);
    MessageParcel setParcel;
    setParcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    setParcel.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    setParcel.WriteString(ifaceName);
    setParcel.WriteInt32(stateValue);
    CommonFuzzer::OnRemoteRequestFuzzerTest(setCode, data, size, setParcel);

    uint32_t getCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::NETWORK_INTERFACE_STATE);
    MessageParcel getParcel;
    getParcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    getParcel.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    getParcel.WriteInt32(queryPolicy);
    getParcel.WriteString(ifaceName);
    CommonFuzzer::OnRemoteRequestFuzzerTest(getCode, data, size, getParcel);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    int32_t pos = 0;
    uint32_t stateRaw = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data, pos, size));
    uint32_t queryRaw = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data, pos, size));
    int32_t stringSize = (size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT;
    std::string ifaceName = CommonFuzzer::GetString(data, pos, stringSize, size);
    int32_t stateValue = static_cast<int32_t>(stateRaw % STATE_DIVISOR);
    int32_t queryPolicy = static_cast<int32_t>(queryRaw % QUERY_POLICY_DIVISOR);

    FuzzPolicyIpc(ifaceName, stateValue, queryPolicy, data, size);

    TestNetworkInterfaceStatePlugin plugin;
    FuzzDirectPolicy(plugin, ifaceName, stateValue);
    FuzzEmptyPolicy(plugin);
    FuzzInterfaceMethods(plugin, ifaceName, stateValue);
    return 0;
}
} // namespace EDM
} // namespace OHOS
