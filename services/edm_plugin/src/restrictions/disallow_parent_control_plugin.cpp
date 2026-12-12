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

#include "disallow_parent_control_plugin.h"

#include <algorithm>
#include <vector>

#include <system_ability_definition.h>

#include "application_instance.h"
#include "bundle_mgr_interface.h"
#include "edm_constants.h"
#include "edm_event_data.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "edm_os_account_manager_impl.h"
#include "edm_sys_manager.h"
#include "iext_info_manager.h"
#include "iplugin_manager.h"
#include "iplugin_event_subscribe_manager.h"
#include "ipolicy_manager.h"
#include "manage_apps_serializer.h"
#include "managed_event.h"
#include "parameters.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(std::make_shared<DisallowParentControlPlugin>());

DisallowParentControlPlugin::DisallowParentControlPlugin()
{
    EDMLOGI("DisallowParentControlPlugin InitPlugin...");
    policyCode_ = EdmInterfaceCode::DISALLOW_PARENT_CONTROL;
    policyName_ = PolicyName::POLICY_DISALLOW_PARENT_CONTROL;
    std::map<IPlugin::PermissionType, std::string> typePermissions;
    typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS);
    permissionConfig_ = IPlugin::PolicyPermissionConfig(typePermissions, IPlugin::ApiType::PUBLIC);
    persistParam_ = "persist.edm.parent_control_disable";
}

ErrCode DisallowParentControlPlugin::CheckConflictPolicy(int32_t userId)
{
    ErrCode ret = CheckConflictWithNonStop(userId);
    if (FAILED(ret)) {
        EDMLOGE("DisallowParentControlPlugin CheckConflictPolicy CheckConflictWithNonStop faile or conflict");
        return ret;
    }
    return ERR_OK;
}

ErrCode DisallowParentControlPlugin::CheckConflictWithNonStop(int32_t userId)
{
    std::string policyData;
    IPolicyManager::GetInstance()->GetPolicy("", PolicyName::POLICY_MANAGE_USER_NON_STOP_APPS, policyData);
    std::vector<ApplicationInstance> apps;
    if (!ManageAppsSerializer::GetInstance()->Deserialize(policyData, apps)) {
        EDMLOGE("DisallowParentControlPlugin CheckConflictWithNonStop ManageAppsSerializer error");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    if (apps.empty()) {
        return ERR_OK;
    }
    if (std::find_if(apps.begin(), apps.end(), [&](const auto& item) {
        return item.accountId == userId && item.bundleName == IExtInfoManager::parentControlBundleName;
        }) != apps.end()) {
        EDMLOGE("DisallowParentControlPlugin CheckConflictWithNonStop CONFLICT WITH USER_NON_STOP");
        return EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED;
    }
    return ERR_OK;
}

ErrCode DisallowParentControlPlugin::SetOtherModulePolicy(bool data, int32_t userId)
{
    EDMLOGI("DisallowParentControlPlugin SetOtherModulePolicy data:%{public}d, userId: %{public}d", data, userId);
    auto remoteObject = EdmSysManager::GetRemoteObjectOfSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    auto iBundleMgr = iface_cast<AppExecFwk::IBundleMgr>(remoteObject);
    if (iBundleMgr == nullptr) {
        EDMLOGE("DisallowParentControlPlugin can not get iBundleMgr");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    ErrCode ret = iBundleMgr->SetApplicationEnabled(IExtInfoManager::parentControlBundleName, !data, userId);
    if (FAILED(ret)) {
        EDMLOGE("DisallowParentControlPlugin SetApplicationEnabled failed:%{public}d", ret);
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}

ErrCode DisallowParentControlPlugin::OnGetPolicy(std::string& policyData, MessageParcel& data,
    MessageParcel& reply, int32_t userId)
{
    EDMLOGI("DisallowParentControlPlugin OnGetPolicy ");
    reply.WriteInt32(ERR_OK);
    reply.WriteBool(system::GetBoolParameter(persistParam_, false));
    return ERR_OK;
}

// LCOV_EXCL_START
bool DisallowParentControlPlugin::SubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("DisallowParentControlPlugin SubscribeEvent manager is nullptr");
        return false;
    }
    return manager->SubscribeEvent(PolicyName::POLICY_DISALLOW_PARENT_CONTROL,
        static_cast<uint32_t>(ManagedEvent::USER_SWITCHED),
        EdmInterfaceCode::DISALLOW_PARENT_CONTROL, false, false);
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
bool DisallowParentControlPlugin::UnsubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("DisallowParentControlPlugin UnsubscribeEvent manager is nullptr");
        return false;
    }
    manager->UnsubscribeEvent(PolicyName::POLICY_DISALLOW_PARENT_CONTROL,
        static_cast<uint32_t>(ManagedEvent::USER_SWITCHED));
    return true;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void DisallowParentControlPlugin::OnPluginEvent(const std::string &adminName, HandlePolicyData &policyData,
    const EdmEventData &data, int32_t userId)
{
    if (data.eventId.code == static_cast<uint32_t>(ManagedEvent::USER_SWITCHED)) {
        OnUserSwitched(policyData, data);
    }
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void DisallowParentControlPlugin::OnUserSwitched(HandlePolicyData &policyData, const EdmEventData &data)
{
    EDMLOGI("DisallowParentControlPlugin OnUserSwitched");
    int32_t switchedUserId = data.commonEventData.GetCode();
    if (switchedUserId < 0) {
        EDMLOGE("DisallowParentControlPlugin OnUserSwitched invalid switched user id");
        return;
    }
    bool disallow = policyData.mergePolicyData == EdmConstants::CONST_TRUE;
    ErrCode ret = SetOtherModulePolicy(disallow, switchedUserId);
    if (FAILED(ret)) {
        EDMLOGE("DisallowParentControlPlugin OnUserSwitched fail res: %{public}d", ret);
    }
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode DisallowParentControlPlugin::OnAdminRemove(const std::string &adminName, bool &data, bool &mergeData,
    int32_t userId)
{
    EDMLOGI("DisallowParentControlPlugin OnAdminRemove adminName:%{public}s, data:%{public}d", adminName.c_str(), data);
    if (!mergeData && data) {
        std::vector<int32_t> ids;
        ErrCode queryRet = std::make_shared<EdmOsAccountManagerImpl>()->QueryActiveOsAccountIds(ids);
        if (FAILED(queryRet) || ids.empty()) {
            EDMLOGE("DisallowParentControlPlugin OnAdminRemove QueryActiveOsAccountIds failed");
            ids.push_back(userId);
        }
        for (int32_t accountId : ids) {
            ErrCode ret = SetOtherModulePolicy(false, accountId);
            if (FAILED(ret)) {
                EDMLOGE("DisallowParentControlPlugin OnAdminRemove restore user %{public}d failed:%{public}d",
                    accountId, ret);
            }
        }
        if (!persistParam_.empty() && !system::SetParameter(persistParam_, EdmConstants::CONST_FALSE)) {
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP
} // namespace EDM
} // namespace OHOS