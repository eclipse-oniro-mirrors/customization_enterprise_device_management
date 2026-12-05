/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "device_admin.h"

#include "edm_constants.h"
#include "edm_ipc_interface_code.h"

namespace OHOS {
namespace EDM {
// LCOV_EXCL_START
DeviceAdmin::DeviceAdmin(const AdminInfo& adminInfo): Admin(adminInfo)
{
    adminInfo_.adminType_ = AdminType::NORMAL;
}

bool DeviceAdmin::IsEnterpriseAdminKeepAlive() const
{
    return true;
}

bool DeviceAdmin::IsAllowedAcrossAccountSetPolicy() const
{
    return true;
}


bool DeviceAdmin::HasPermissionToCallServiceCode(uint32_t interfaceCode) const
{
    switch (interfaceCode) {
        case static_cast<uint32_t>(EdmInterfaceCode::REMOVE_DEVICE_ADMIN):
        case static_cast<uint32_t>(EdmInterfaceCode::SUBSCRIBE_MANAGED_EVENT):
        case static_cast<uint32_t>(EdmInterfaceCode::UNSUBSCRIBE_MANAGED_EVENT):
        case static_cast<uint32_t>(EdmInterfaceCode::SUBSCRIBE_SMS_EVENT):
        case static_cast<uint32_t>(EdmInterfaceCode::UNSUBSCRIBE_SMS_EVENT):
        case static_cast<uint32_t>(EdmInterfaceCode::GET_ADMIN_INFOS):
        case static_cast<uint32_t>(EdmInterfaceCode::SET_ENTERPRISE_DISPLAY_INFO):
        case static_cast<uint32_t>(EdmInterfaceCode::GET_ENTERPRISE_DISPLAY_INFO):
        case static_cast<uint32_t>(EdmInterfaceCode::UNINSTALL_SELF):
        case static_cast<uint32_t>(EdmInterfaceCode::SUBSCRIBE_NOTIFICATION_EVENT):
        case static_cast<uint32_t>(EdmInterfaceCode::UNSUBSCRIBE_NOTIFICATION_EVENT):
        case static_cast<uint32_t>(EdmInterfaceCode::CONNECT_APP_SERVICE_EXTENSION_ABILITY):
            return true;
        default:
            return false;
    }
}

bool DeviceAdmin::HasPermissionToHandlePolicy(const std::string &policyName, FuncOperateType operateType) const
{
#ifdef FEATURE_PC_ONLY
    return true;
#else
    if (policyName == PolicyName::POLICY_SET_BROWSER_POLICIES ||
        policyName == PolicyName::POLICY_MANAGED_BROWSER_POLICY) {
        return operateType == FuncOperateType::GET;
    }
    return false;
#endif
}

std::string DeviceAdmin::GetDisableSelfPermission() const
{
#ifdef FEATURE_PC_ONLY
    return EdmPermission::PERMISSION_ENTERPRISE_DEACTIVATE_DEVICE_ADMIN;
#else
    return EdmPermission::PERMISSION_DENIED;
#endif
}

bool DeviceAdmin::HasPermissionSubscribeManagedEvents(const std::vector<uint32_t> &events) const
{
    auto iter = std::find(events.begin(), events.end(), static_cast<uint32_t>(ManagedEvent::POLICIES_CHANGED));
    return iter == events.end();
}
// LCOV_EXCL_STOP
} // namespace EDM
} // namespace OHOS