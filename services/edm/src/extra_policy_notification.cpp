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

#include "extra_policy_notification.h"

#include "admin.h"
#include "admin_manager.h"
#include "callback_strategies.h"
#include "common_event_data.h"
#include "common_event_manager.h"
#include "common_event_publish_info.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "edm_os_account_manager_impl.h"
#include "enterprise_conn_manager.h"
#include "ienterprise_admin.h"
#include "plugin_manager.h"
#include "ipc_skeleton.h"
#include "want.h"

namespace OHOS {
namespace EDM {
// LCOV_EXCL_START
ErrCode ExtraPolicyNotification::Notify(const std::string &adminName, const int32_t userId, const bool isSuccess)
{
    UnloadPlugin((std::uint32_t)EdmInterfaceCode::POLICY_CODE_END +
        (std::uint32_t)EdmConstants::PolicyCode::START_COLLECT_LOG);
    std::shared_ptr<Admin> admin = AdminManager::GetInstance()->GetAdminByPkgName(adminName, userId);
    if (admin != nullptr) {
        std::string bundleName = admin->adminInfo_.packageName_;
        std::string abilityName = admin->adminInfo_.className_;
        if (abilityName.empty()) {
            EDMLOGE("Notify abilityName is empty");
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
        auto manager = DelayedSingleton<EnterpriseConnManager>::GetInstance();
        auto strategy = std::make_shared<LogCollectedStrategy>(isSuccess);
        bool ret = manager->ExecuteCallback(bundleName, abilityName, userId, strategy);
        if (!ret) {
            EDMLOGE("Notify ExecuteCallback failed");
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode ExtraPolicyNotification::ReportKeyEvent(const std::string &adminName, const int32_t userId,
    const std::string &keyEvent)
{
    EDMLOGI("EnterpriseMgrAbility::ReportKeyEvent start");
    UnloadPlugin((std::uint32_t)EdmInterfaceCode::SET_KEY_CODE_POLICYS);
    std::shared_ptr<Admin> admin = AdminManager::GetInstance()->GetAdminByPkgName(adminName, userId);
    if (admin != nullptr) {
        std::string bundleName = admin->adminInfo_.packageName_;
        std::string abilityName = admin->adminInfo_.className_;
        if (abilityName.empty()) {
            EDMLOGE("ReportKeyEvent abilityName is empty");
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
        auto manager = DelayedSingleton<EnterpriseConnManager>::GetInstance();
        auto strategy = std::make_shared<KeyEventStrategy>(keyEvent);
        bool ret = manager->ExecuteCallback(bundleName, abilityName, userId, strategy);
        if (!ret) {
            EDMLOGE("ReportKeyEvent ExecuteCallback failed");
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode ExtraPolicyNotification::NotifyVirtualAppInstallResult(const std::string &adminName, const int32_t userId,
    const VirtualAppInstallResult &installResult)
{
    EDMLOGI("ExtraPolicyNotification::NotifyVirtualAppInstallResult start");
    std::string truncatedErrMsg = installResult.errMsg.substr(0, EdmConstants::VIRTUAL_INSTALL_ERR_MSG_MAX_SIZE);
    std::shared_ptr<Admin> admin = AdminManager::GetInstance()->GetAdminByPkgName(adminName, userId);
    if (admin != nullptr) {
        std::string adminBundleName = admin->adminInfo_.packageName_;
        std::string abilityName = admin->adminInfo_.className_;
        if (abilityName.empty()) {
            EDMLOGE("NotifyVirtualAppInstallResult abilityName is empty");
            return EdmReturnErrCode::EXECUTE_TIME_OUT;
        }
        auto manager = DelayedSingleton<EnterpriseConnManager>::GetInstance();
        auto strategy = std::make_shared<VirtualAppInstallResultStrategy>(installResult.bundleName,
            installResult.accountId, installResult.status, truncatedErrMsg);
        bool ret = manager->ExecuteCallback(adminBundleName, abilityName, userId, strategy);
        if (!ret) {
            EDMLOGE("NotifyVirtualAppInstallResult ExecuteCallback failed");
            return EdmReturnErrCode::EXECUTE_TIME_OUT;
        }
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode ExtraPolicyNotification::UnloadPlugin(uint32_t code)
{
    EDMLOGI("ExtraPolicyNotification::UnloadCollectLogPlugin");
    return PluginManager::GetInstance()->SetPluginUnloadFlag(code, true);
}
// LCOV_EXCL_STOP

bool ExtraPolicyNotification::NotifyPolicyChanged(const std::string &interfaceName, const std::string &parameters)
{
    EDMLOGI("ExtraPolicyNotification::NotifyPolicyChanged policy: %{public}s", interfaceName.c_str());
    int32_t userId = edmOsAccountManagerImpl_->GetCurrentUserId();
    if (userId < 0) {
        EDMLOGE("ExtraPolicyNotification::NotifyPolicyChanged get current userId failed.");
        return false;
    }
    std::vector<std::shared_ptr<Admin>> admins;
    AdminManager::GetInstance()->GetAdmins(admins, userId);
    if (admins.empty()) {
        EDMLOGD("ExtraPolicyNotification::NotifyPolicyChanged no subscribers");
        return true;
    }
    std::string callingBundleName;
    if (edmBundleManagerImpl_->GetNameForUid(IPCSkeleton::GetCallingUid(), callingBundleName) != ERR_OK) {
        EDMLOGW("CheckCallingUid failed: get calling bundleName fail.");
        return false;
    }
    auto now = std::chrono::system_clock::now();
    auto timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
    PolicyChangedEvent changedEvent(interfaceName, callingBundleName, parameters, timestamp);
    for (const auto &admin : admins) {
        if (admin != nullptr && admin->ShouldNotifyPolicyChanged()) {
            NotifySubscriber(admin->adminInfo_.packageName_, admin->adminInfo_.className_, changedEvent, userId);
        }
    }
    return true;
}

bool ExtraPolicyNotification::NotifyControlPanelRestrictedChanged()
{
    EDMLOGI("ExtraPolicyNotification::NotifyControlPanelRestrictedChanged");
    AAFwk::Want want;
    want.SetAction(EdmConstants::EDM_CONFIG_CHANGED_EVENT);

    EventFwk::CommonEventData eventData;
    eventData.SetWant(want);

    EventFwk::CommonEventPublishInfo publishInfo;
    publishInfo.SetBundleName(EdmConstants::SCENEBOARD_BUNDLE_NAME);

    std::vector<int32_t> userIds;
    if (edmOsAccountManagerImpl_->QueryActiveOsAccountIds(userIds) != ERR_OK || userIds.empty()) {
        EDMLOGW("NotifyControlPanelRestrictedChanged get active userIds failed, use current user.");
        int32_t currentUserId = edmOsAccountManagerImpl_->GetCurrentUserId();
        if (currentUserId < 0) {
            EDMLOGE("NotifyControlPanelRestrictedChanged get current userId failed.");
            return false;
        }
        userIds.push_back(currentUserId);
    }

    bool success = true;
    for (int32_t userId : userIds) {
        if (EventFwk::CommonEventManager::NewPublishCommonEventAsUser(eventData, publishInfo, userId) != ERR_OK) {
            EDMLOGE("NotifyControlPanelRestrictedChanged publish failed, userId=%{public}d", userId);
            success = false;
        }
    }
    return success;
}

// LCOV_EXCL_START
void ExtraPolicyNotification::NotifySubscriber(const std::string &bundleName, const std::string &abilityName,
    const PolicyChangedEvent &changedEvent, int32_t userId)
{
    EDMLOGI("ExtraPolicyNotification::NotifySubscriber admin: %{public}s", bundleName.c_str());
    auto manager = DelayedSingleton<EnterpriseConnManager>::GetInstance();
    auto strategy = std::make_shared<AdminPolicyChangedStrategy>(changedEvent);
    bool ret = manager->ExecuteCallback(bundleName, abilityName, userId, strategy);
    if (!ret) {
        EDMLOGE("ExtraPolicyNotification::NotifySubscriber ExecuteCallback failed.");
    }
}
// LCOV_EXCL_STOP
} // namespace EDM
} // namespace OHOS