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

#include "network_interface_state_plugin.h"

#include <vector>

#include "netsys_controller.h"

#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "iplugin_manager.h"

namespace OHOS {
namespace EDM {

const bool REGISTER_RESULT =
    IPluginManager::GetInstance()->AddPlugin(std::make_shared<NetworkInterfaceStatePlugin>());

NetworkInterfaceStatePlugin::NetworkInterfaceStatePlugin()
{
    EDMLOGI("NetworkInterfaceStatePlugin InitPlugin...");
    policyCode_ = EdmInterfaceCode::NETWORK_INTERFACE_STATE;
    policyName_ = PolicyName::POLICY_NETWORK_INTERFACE_STATE;
    permissionConfig_ = IPlugin::PolicyPermissionConfig(EdmPermission::PERMISSION_ENTERPRISE_MANAGE_NETWORK,
        IPlugin::PermissionType::SUPER_DEVICE_ADMIN, IPlugin::ApiType::PUBLIC);
    needSave_ = false;
}

ErrCode NetworkInterfaceStatePlugin::OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data,
    MessageParcel &reply, HandlePolicyData &policyData, int32_t userId)
{
    EDMLOGI("NetworkInterfaceStatePlugin OnHandlePolicy");
    std::string ifaceName;
    if (!data.ReadString(ifaceName) || ifaceName.empty()) {
        EDMLOGE("NetworkInterfaceStatePlugin: read interface name failed.");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    int32_t stateValue = 0;
    if (!data.ReadInt32(stateValue)) {
        EDMLOGE("NetworkInterfaceStatePlugin: read interface state failed.");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    if (stateValue != static_cast<int32_t>(NetworkInterfaceState::UP) &&
        stateValue != static_cast<int32_t>(NetworkInterfaceState::DOWN)) {
        EDMLOGE("NetworkInterfaceStatePlugin: invalid interface state.");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    int32_t ret = SetInterfaceState(ifaceName, static_cast<NetworkInterfaceState>(stateValue));
    if (ret != ERR_OK) {
        EDMLOGE("NetworkInterfaceStatePlugin: set state failed, iface=%{public}s, state=%{public}d, ret=%{public}d",
            ifaceName.c_str(), stateValue, ret);
        return ret;
    }
    return ERR_OK;
}

ErrCode NetworkInterfaceStatePlugin::OnGetPolicy(std::string &policyData, MessageParcel &data,
    MessageParcel &reply, int32_t userId)
{
    EDMLOGI("NetworkInterfaceStatePlugin OnGetPolicy.");
    std::string ifaceName;
    if (!data.ReadString(ifaceName) || ifaceName.empty()) {
        EDMLOGE("NetworkInterfaceStatePlugin: read interface name failed.");
        reply.WriteInt32(EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED);
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    NetworkInterfaceState state = NetworkInterfaceState::UP;
    int32_t ret = GetInterfaceState(ifaceName, state);
    if (ret != ERR_OK) {
        reply.WriteInt32(ret);
        return ret;
    }
    reply.WriteInt32(ERR_OK);
    reply.WriteInt32(static_cast<int32_t>(state));
    return ERR_OK;
}

int32_t NetworkInterfaceStatePlugin::SetInterfaceState(const std::string &ifaceName, NetworkInterfaceState state)
{
    NetworkInterfaceState currentState = NetworkInterfaceState::UP;
    int32_t ret = GetInterfaceState(ifaceName, currentState);
    if (ret != ERR_OK) {
        EDMLOGE("NetworkInterfaceStatePlugin: interface %{public}s check failed, ret=%{public}d",
            ifaceName.c_str(), ret);
        return ret;
    }
    auto &netsysController = NetManagerStandard::NetsysController::GetInstance();
    if (state == NetworkInterfaceState::DOWN) {
        ret = netsysController.SetInterfaceDown(ifaceName);
    } else {
        ret = netsysController.SetInterfaceUp(ifaceName);
    }
    if (ret != ERR_OK) {
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}

int32_t NetworkInterfaceStatePlugin::GetInterfaceState(const std::string &ifaceName, NetworkInterfaceState &state)
{
    std::vector<NetManagerStandard::InterfaceAdminStatus> statusList;
    int32_t ret = NetManagerStandard::NetsysController::GetInstance().GetAllInterfaceStatus(statusList);
    if (ret != ERR_OK) {
        EDMLOGE("NetworkInterfaceStatePlugin: GetAllInterfaceStatus failed, ret=%{public}d", ret);
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    for (const auto &status : statusList) {
        if (status.ifName != ifaceName) {
            continue;
        }
        state = (status.adminDown || !status.linkUp) ? NetworkInterfaceState::DOWN : NetworkInterfaceState::UP;
        return ERR_OK;
    }
    EDMLOGE("NetworkInterfaceStatePlugin: interface %{public}s not found.", ifaceName.c_str());
    return EdmReturnErrCode::NETWORK_INTERFACE_NOT_EXIST;
}
} // namespace EDM
} // namespace OHOS
