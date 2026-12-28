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

#include "disallow_multi_window_dock_plugin.h"

#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "gesture_policy_utils.h"
#include "iplugin_manager.h"
#include "parameters.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(
    std::make_shared<DisallowMultiWindowDockPlugin>());

DisallowMultiWindowDockPlugin::DisallowMultiWindowDockPlugin()
{
    EDMLOGI("DisallowMultiWindowDockPlugin InitPlugin...");
    policyCode_ = EdmInterfaceCode::DISALLOW_MULTI_WINDOW_DOCK;
    policyName_ = PolicyName::POLICY_DISALLOW_MULTI_WINDOW_DOCK;
    std::map<IPlugin::PermissionType, std::string> typePermissions;
    typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS);
    permissionConfig_ = IPlugin::PolicyPermissionConfig(typePermissions, IPlugin::ApiType::PUBLIC);
    persistParam_ = "persist.edm.multi_window_dock_disable";
}

void DisallowMultiWindowDockPlugin::OnHandlePolicyDone(std::uint32_t funcCode, const std::string &adminName,
    bool isGlobalChanged, int32_t userId)
{
    EDMLOGI("DisallowMultiWindowDockPlugin OnHandlePolicyDone isGlobalChanged:%{public}d", isGlobalChanged);
    if (isGlobalChanged) {
        GesturePolicyUtils::NotifyGesturePolicyChanged();
    }
}

ErrCode DisallowMultiWindowDockPlugin::OnAdminRemove(const std::string &adminName, bool &data, bool &mergeData,
    int32_t userId)
{
    EDMLOGI("DisallowMultiWindowDockPlugin OnAdminRemove adminName : %{public}s, data : %{public}d",
        adminName.c_str(), data);
    if (!mergeData && data) {
        if (!system::SetParameter(persistParam_, EdmConstants::CONST_FALSE)) {
            EDMLOGE("DisallowMultiWindowDockPlugin OnAdminRemove SetParameter fail");
            return EdmReturnErrCode::EXECUTE_TIME_OUT;
        }
        GesturePolicyUtils::NotifyGesturePolicyChanged();
    }
    return ERR_OK;
}
} // namespace EDM
} // namespace OHOS