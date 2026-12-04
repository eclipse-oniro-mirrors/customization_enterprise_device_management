/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "control_panel_restricted_plugin.h"

#include "parameters.h"

#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "iextra_policy_notification.h"
#include "iplugin_manager.h"
#include "override_interface_name.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(
    std::make_shared<ControlPanelRestrictedPlugin>());

ControlPanelRestrictedPlugin::ControlPanelRestrictedPlugin()
{
    EDMLOGI("ControlPanelRestrictedPlugin InitPlugin...");
    policyCode_ = EdmInterfaceCode::CONTROL_PANEL_RESTRICTED;
    policyName_ = PolicyName::POLICY_CONTROL_PANEL_RESTRICTED;
    std::map<IPlugin::PermissionType, std::string> typePermissions;
    typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SETTINGS);
    permissionConfig_ = IPlugin::PolicyPermissionConfig(typePermissions, IPlugin::ApiType::PUBLIC);
    persistParam_ = EdmConstants::PARAM_EDM_CONTROL_PANEL_RESTRICTED;
}

ErrCode ControlPanelRestrictedPlugin::OnSetPolicy(bool &data, bool &currentData, bool &mergePolicy, int32_t userId)
{
    ErrCode ret = BasicBoolPlugin::OnSetPolicy(data, currentData, mergePolicy, userId);
    if (ret == EdmReturnErrCode::SYSTEM_ABNORMALLY) {
        EDMLOGE("ControlPanelRestrictedPlugin set persist param failed.");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ret;
}

void ControlPanelRestrictedPlugin::OnHandlePolicyDone(std::uint32_t funcCode, const std::string &adminName,
    bool isGlobalChanged, int32_t userId)
{
    if (isGlobalChanged) {
        IExtraPolicyNotification::GetInstance()->NotifyPolicyChanged(
            OverrideInterfaceName::DeviceSettings::SET_CONTROL_PANEL_RESTRICTED, "");
    }
    // Notify the control panel on every successful set, even if the value is unchanged.
    IExtraPolicyNotification::GetInstance()->NotifyControlPanelRestrictedChanged();
}

ErrCode ControlPanelRestrictedPlugin::GetRestrictedValue(bool &restricted)
{
    std::string value = system::GetParameter(persistParam_, EdmConstants::CONST_FALSE);
    if (value == EdmConstants::CONST_TRUE) {
        restricted = true;
        return ERR_OK;
    }
    if (value == EdmConstants::CONST_FALSE) {
        restricted = false;
        return ERR_OK;
    }
    EDMLOGE("ControlPanelRestrictedPlugin get persist param invalid: %{public}s", value.c_str());
    return EdmReturnErrCode::EXECUTE_TIME_OUT;
}

ErrCode ControlPanelRestrictedPlugin::OnGetPolicy(std::string &policyData, MessageParcel &data,
    MessageParcel &reply, int32_t userId)
{
    // Device-level flag: always return the effective persist value so that an
    // admin who has never set this policy also sees the current device state.
    bool restricted = false;
    ErrCode ret = GetRestrictedValue(restricted);
    if (FAILED(ret)) {
        return ret;
    }
    // Build the whole success reply in a temporary parcel first. If writing the
    // bool fails, leave reply empty so that the stub's error code becomes the
    // first int32 and the proxy can return 9200016 instead of reading it as true.
    MessageParcel temp;
    if (!temp.WriteInt32(ERR_OK)) {
        EDMLOGE("ControlPanelRestrictedPlugin write reply status failed.");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    if (!temp.WriteBool(restricted)) {
        EDMLOGE("ControlPanelRestrictedPlugin write reply bool failed.");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    if (!reply.Append(temp)) {
        EDMLOGE("ControlPanelRestrictedPlugin append reply failed.");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}

ErrCode ControlPanelRestrictedPlugin::OnAdminRemove(const std::string &adminName, const std::string &policyData,
    const std::string &mergeData, int32_t userId)
{
    ErrCode ret = BasicBoolPlugin::OnAdminRemove(adminName, policyData, mergeData, userId);
    if (ret == EdmReturnErrCode::SYSTEM_ABNORMALLY) {
        EDMLOGE("ControlPanelRestrictedPlugin reset persist param failed.");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    if (FAILED(ret) || mergeData == EdmConstants::CONST_TRUE) {
        return ret;
    }
    IExtraPolicyNotification::GetInstance()->NotifyPolicyChanged(
        OverrideInterfaceName::DeviceSettings::SET_CONTROL_PANEL_RESTRICTED, "");
    IExtraPolicyNotification::GetInstance()->NotifyControlPanelRestrictedChanged();
    return ERR_OK;
}
} // namespace EDM
} // namespace OHOS