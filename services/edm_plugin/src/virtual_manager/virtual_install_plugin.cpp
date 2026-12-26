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

#include "virtual_install_plugin.h"

#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "func_code.h"
#include "iplugin_manager.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(std::make_shared<VirtualInstallPlugin>());

VirtualInstallPlugin::VirtualInstallPlugin()
{
    EDMLOGI("VirtualInstallPlugin construction");
    policyCode_ = EdmInterfaceCode::VIRTUAL_INSTALL;
    policyName_ = PolicyName::POLICY_VIRTUAL_INSTALL;
    permissionConfig_.typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL);
    permissionConfig_.apiType = IPlugin::ApiType::PUBLIC;
    needSave_ = false;
}

ErrCode VirtualInstallPlugin::OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data, MessageParcel &reply,
    HandlePolicyData &policyData, int32_t userId)
{
    EDMLOGI("VirtualInstallPlugin::OnHandlePolicy funcCode=%{public}u", funcCode);
    auto operateType = static_cast<FuncOperateType>(FUNC_TO_OPERATE(funcCode));
    if (operateType != FuncOperateType::SET) {
        EDMLOGW("VirtualInstallPlugin unsupported operate type: %{public}d", static_cast<int32_t>(operateType));
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    EDMLOGE("VirtualInstallPlugin::OnHandlePolicy SET is not supported");
    return EdmReturnErrCode::EXECUTE_TIME_OUT;
}

ErrCode VirtualInstallPlugin::OnGetPolicy(std::string &policyData, MessageParcel &data, MessageParcel &reply,
    int32_t userId)
{
    EDMLOGE("VirtualInstallPlugin::OnGetPolicy is not supported");
    reply.WriteInt32(EdmReturnErrCode::EXECUTE_TIME_OUT);
    return EdmReturnErrCode::EXECUTE_TIME_OUT;
}
} // namespace EDM
} // namespace OHOS
