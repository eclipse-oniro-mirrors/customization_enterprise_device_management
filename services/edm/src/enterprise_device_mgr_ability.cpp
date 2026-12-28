/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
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

#include "enterprise_device_mgr_ability.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <future>
#include <string_ex.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "ability_controller.h"
#include "ability_controller_factory.h"
#include "accesstoken_kit.h"
#include "admin_observer.h"
#include "appexecfwk_errors.h"
#include "bundle_info.h"
#include "bundle_installer_interface.h"
#include "bundle_mgr_interface.h"
#include "hap_token_info.h"
#include "install_param.h"
#include "status_receiver_host.h"
#include "uninstall_self_callback.h"
#include "clipboard_policy.h"
#include "common_event_manager.h"
#ifdef TELEPHONY_CORE_EDM_ENABLE
#include "core_service_client.h"
#endif
#include "device_policies_storage_rdb.h"
#include "directory_ex.h"
#include "ipc_skeleton.h"
#include "iservice_registry.h"
#include "message_parcel.h"
#include "parameters.h"
#include "system_ability.h"
#include "system_ability_definition.h"
#include "system_service_start_handler.h"
#include "admin_action.h"
#ifdef FEATURE_PC_ONLY
#include "admin_backup_data_codec.h"
#include "backup_extension_handler.h"
#include "restore_extension_handler.h"
#endif
#include "edm_bluetooth_manager_impl.h"
#ifdef MOBILE_DATA_ENABLE
#include "edm_cellular_data_manager_impl.h"
#endif
#include "edm_bundle_manager_impl.h"
#include "edm_constants.h"
#include "edm_data_ability_utils.h"
#include "edm_errors.h"
#ifdef ABILITY_FORM_FWK_EDM_ENABLE
#include "edm_form_manager_impl.h"
#endif
#ifdef POWER_MANAGER_EDM_ENABLE
#include "power_mode_manager_impl.h"
#endif
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "edm_sys_manager.h"
#include "edm_timer_manager.h"
#include "delay_unload_manager.h"
#include "disallowed_running_apps_install_recovery.h"
#include "admin_manager.h"
#ifdef FEATURE_PHONE_PAD_ONLY
#include "system_timer_manager.h"
#endif
#include "adapter_factory.h"
#include "mdm_event_relayer.h"
#include "plugin_event_router.h"
#include "callback_strategies.h"
#include "enterprise_conn_manager.h"
#include "app_service_connection_manager.h"
#include "app_service_extension_controller.h"
#include "caller_info.h"
#include "event_subscription_manager.h"
#include "ext_info_manager.h"
#include "func_code_utils.h"
#include "hisysevent_adapter.h"
#include "language_manager.h"
#include "managed_feature.h"
#include "notification_manager.h"
#include "plugin_policy_reader.h"
#ifdef FEATURE_PHONE_PAD_ONLY
#include "sensitive_api_whitelist.h"
#include "sensitive_call_notify_manager.h"
#endif
#include "policy_manager.h"
#include "policy_type.h"
#include "array_string_serializer.h"

#ifdef NET_MANAGER_BASE_EDM_ENABLE
#include "map_string_serializer.h"
#endif
#ifdef PASTEBOARD_EDM_ENABLE
#include "clipboard_policy_serializer.h"
#endif
#ifdef USERIAM_EDM_ENABLE
#include "fingerprint_policy.h"
#include "fingerprint_policy_serializer.h"
#include "password_policy_serializer.h"
#endif

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT =
    SystemAbility::MakeAndRegisterAbility(EnterpriseDeviceMgrAbility::GetInstance().GetRefPtr());

const std::string BYOD_KEEP_ALIVE_KEY = "byodKeepAlive";
const std::string PARAM_EDM_ENABLE = "persist.edm.edm_enable";
const std::string PARAM_EDM_ENTERPRISE_CONFIG_ENABLE = "persist.edm.enterprise_config_enable";
const std::string PARAM_SECURITY_MODE = "ohos.boot.advsecmode.state";
const std::string WANT_BUNDLE_NAME = "bundleName";
const std::string DEVELOP_MODE_STATE = "const.security.developermode.state";
const std::string EDM_ADMIN_ENABLED_EVENT = "com.ohos.edm.edmadminenabled";
const std::string EDM_ADMIN_DISABLED_EVENT = "com.ohos.edm.edmadmindisabled";
const std::string APP_TYPE_ENTERPRISE_MDM = "enterprise_mdm";
const std::string APP_TYPE_ENTERPRISE_NORMAL = "enterprise_normal";
const char* const KEY_EDM_DISPLAY = "com.enterprise.enterprise_device_manager_display";
const std::string POLICY_ALLOW_ALL = "allow_all";
const int32_t INVALID_SYSTEM_ABILITY_ID = -1;
const int32_t MAX_POLICY_TYPE = 3;
const int32_t INSTALL_MARKET_APPS_PLUGIN_CODE = 3028;
const int32_t APPS_STATE_ON_AG_CHANGE = 1;
const int32_t APPS_STATE_ON_BMS_CHANGE = 2;
const int32_t INIT_AG_TASK = 3;
const int32_t AG_COMMON_EVENT_SIZE = 3;
const int32_t AG_PERMISSION_INDEX = 2;
const char* const REASON = "reason";
constexpr const char *WITHOUT_PERMISSION_TAG = "";
constexpr int32_t MAX_SDA_AND_DA_COUNT = 10;

#if defined(FEATURE_PC_ONLY)
constexpr float ICON_AXIS = 0.5;
#endif
const std::string EDM_LOG_PATH = "/data/service/el1/public/edm/log";
const std::string PARAM_DISABLE_SLOT = "persist.edm.disable_slot_";

const std::string PARAM_MAINTENANCE_MODE = "persist.hiviewcare.maintenancemode";
const std::string PARAM_QUICKACCESS_FUNCTION_TYPE = "const.quickaccess.function_type";
const std::string PARAM_SUPERPRIVACY_FEATUREENABLED = "const.appsecurityprivacy.superprivacy.feature_enabled";
const std::string DEFAULT_QUICKACCESS_FUNCTION_TYPE = "0";
const std::string DEFAULT_SUPERPRIVACY_FEATUREENABLED = "0";

const std::vector<int32_t> FEATURE_SUPPORTED_LIST = {
#if defined(FEATURE_PC_ONLY)
    static_cast<int32_t>(ManagedFeature::LOCAL_HOTA_DOMAIN),
    static_cast<int32_t>(ManagedFeature::USER_EXTEND_CREDENTIAL),
    static_cast<int32_t>(ManagedFeature::DEVICE_SECURITY_LEVEL),
    static_cast<int32_t>(ManagedFeature::PRINTER_IP_ADDRESS_POLICY),
    static_cast<int32_t>(ManagedFeature::OPTICAL_DISC_DRIVE_BURN),
    static_cast<int32_t>(ManagedFeature::X_KEY),
#else
    static_cast<int32_t>(ManagedFeature::EXACT_TIMER),
    static_cast<int32_t>(ManagedFeature::EXEMPTION_RESOURCE),
    static_cast<int32_t>(ManagedFeature::X_KEY),
    static_cast<int32_t>(ManagedFeature::SYSTEM_ROLLBACK),
    static_cast<int32_t>(ManagedFeature::SUPER_PRIVACY),
    static_cast<int32_t>(ManagedFeature::ADVANCED_MESSAGE),
#endif
};

std::shared_mutex EnterpriseDeviceMgrAbility::adminLock_;

const int EDC_UID = 7200;

// LCOV_EXCL_START
void EnterpriseDeviceMgrAbility::AddOnAddSystemAbilityFuncMapSecond()
{
    addSystemAbilityFuncMap_[BUNDLE_MGR_SERVICE_SYS_ABILITY_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->CallOnOtherServiceStart(EdmInterfaceCode::ALLOWED_KIOSK_APPS, BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
        };
    addSystemAbilityFuncMap_[ABILITY_MGR_SERVICE_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->OnAbilityManagerServiceStart();
            that->OnHandleInitExecute(EdmInterfaceCode::HIDDEN_SETTINGS_MENU);
            that->CallOnOtherServiceStart(EdmInterfaceCode::ALLOWED_KIOSK_APPS, ABILITY_MGR_SERVICE_ID);
        };
    addSystemAbilityFuncMap_[WINDOW_MANAGER_SERVICE_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->CallOnOtherServiceStart(EdmInterfaceCode::SNAPSHOT_SKIP);
            that->CallOnOtherServiceStart(EdmInterfaceCode::ALLOWED_KIOSK_APPS, WINDOW_MANAGER_SERVICE_ID);
            that->CallOnOtherServiceStart(EdmInterfaceCode::MANAGE_USER_NON_STOP_APPS, WINDOW_MANAGER_SERVICE_ID);
            that->CallOnOtherServiceStartForWatermark(EdmInterfaceCode::SCREEN_WATERMARK_IMAGE);
        };
    addSystemAbilityFuncMap_[MULTIMODAL_INPUT_SERVICE_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->OnHandleInitExecute(EdmInterfaceCode::SET_KEY_CODE_POLICYS);
        };
#ifdef MOBILE_DATA_ENABLE
    addSystemAbilityFuncMap_[TELEPHONY_CALL_MANAGER_SYS_ABILITY_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->CallOnOtherServiceStart(EdmInterfaceCode::TELEPHONY_CALL_POLICY);
        };
#endif
#ifdef USERIAM_EDM_ENABLE
    addSystemAbilityFuncMap_[SUBSYS_USERIAM_SYS_ABILITY_USERAUTH] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->CallOnOtherServiceStart(EdmInterfaceCode::PASSWORD_POLICY);
            that->CallOnOtherServiceStart(EdmInterfaceCode::FINGERPRINT_AUTH);
        };
    addSystemAbilityFuncMap_[SUBSYS_USERIAM_SYS_ABILITY_PINAUTH] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->OnPinAuthServiceStart();
        };
#endif
}

void EnterpriseDeviceMgrAbility::OnHandleInitExecute(uint32_t interfaceCode)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::OnHandleInitExecute calling.");
    int32_t currentUserId = GetCurrentUserId();
    if (currentUserId < 0) {
        EDMLOGE("EnterpriseDeviceMgrAbility::currentUserId error.");
        return;
    }
    std::vector<std::shared_ptr<Admin>> admins;
    AdminManager::GetInstance()->GetAdmins(admins, currentUserId);
    std::vector<std::string> bundleNames;
    for (const auto& admin : admins) {
        bundleNames.push_back(admin->adminInfo_.packageName_);
    }
    PluginManager::GetInstance()->OnInitExecute(interfaceCode, bundleNames, currentUserId);
}

void EnterpriseDeviceMgrAbility::AddOnAddSystemAbilityFuncMapThird()
{
#ifdef USB_SERVICE_EDM_ENABLE
    addSystemAbilityFuncMap_[USB_SYSTEM_ABILITY_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->CallOnOtherServiceStart(EdmInterfaceCode::DISABLE_USB);
            that->CallOnOtherServiceStart(EdmInterfaceCode::ALLOWED_USB_DEVICES);
            that->CallOnOtherServiceStart(EdmInterfaceCode::DISALLOWED_USB_DEVICES);
        };
#endif
    addSystemAbilityFuncMap_[RENDER_SERVICE] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->CallOnOtherServiceStartForWatermark(EdmInterfaceCode::WATERMARK_IMAGE);
        };
    addSystemAbilityFuncMap_[DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->OnDistributedKvDataServiceStart();
        };
    addSystemAbilityFuncMap_[RES_SCHED_SYS_ABILITY_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->CallOnOtherServiceStart(EdmInterfaceCode::MANAGE_FREEZE_EXEMPTED_APPS, RES_SCHED_SYS_ABILITY_ID);
#ifdef FEATURE_PHONE_PAD_ONLY
            std::vector<std::pair<std::string, int32_t>> byodAdmins;
            AdminManager::GetInstance()->GetKeepAliveByodAdmins(byodAdmins);
            if (!byodAdmins.empty()) {
                EdmEventData eventData;
                eventData.eventId.code = static_cast<uint32_t>(ManagedEvent::BMS_READY);
                PluginManager::GetInstance()->DispatchPluginEvent(
                    EdmInterfaceCode::MANAGE_FREEZE_EXEMPTED_APPS, eventData, false, false);
            }
#endif
        };
}

void EnterpriseDeviceMgrAbility::AddOnAddSystemAbilityFuncMap()
{
    AddOnAddSystemAbilityFuncMapSecond();
    addSystemAbilityFuncMap_[APP_MGR_SERVICE_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->OnAppManagerServiceStart();
        };
    addSystemAbilityFuncMap_[COMMON_EVENT_SERVICE_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->OnCommonEventServiceStart();
        };
#ifdef PASTEBOARD_EDM_ENABLE
    addSystemAbilityFuncMap_[PASTEBOARD_SERVICE_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->CallOnOtherServiceStart(EdmInterfaceCode::CLIPBOARD_POLICY);
        };
#endif
#ifdef NET_MANAGER_BASE_EDM_ENABLE
    addSystemAbilityFuncMap_[COMM_NET_POLICY_MANAGER_SYS_ABILITY_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->CallOnOtherServiceStart(EdmInterfaceCode::DISABLED_NETWORK_INTERFACE);
            SystemServiceStartHandler::GetInstance()->OnNetPolicyManagerStart();
        };
#endif
#if defined(NETMANAGER_EXT_EDM_ENABLE) && defined(FEATURE_PC_ONLY)
    addSystemAbilityFuncMap_[COMM_FIREWALL_MANAGER_SYS_ABILITY_ID] =
        [](EnterpriseDeviceMgrAbility* that, int32_t systemAbilityId, const std::string &deviceId) {
            that->CallOnOtherServiceStart(EdmInterfaceCode::DISALLOWED_PACKET_FILTERING);
        };
#endif
    AddOnAddSystemAbilityFuncMapThird();
}

void EnterpriseDeviceMgrAbility::OnCommonEventUserSwitched(const EventFwk::CommonEventData &data)
{
    int32_t oldUserId = -1;
    std::string oldId = data.GetWant().GetStringParam("oldId");
    if (oldId.empty() || !OHOS::StrToInt(oldId, oldUserId)) {
        EDMLOGE("get old user id failed.");
    }
    int userIdToSwitch = data.GetCode();
    if (userIdToSwitch < 0) {
        EDMLOGE("EnterpriseDeviceMgrAbility OnCommonEventUserSwitched error");
        return;
    }
    EDMLOGI("EnterpriseDeviceMgrAbility OnCommonEventUserSwitched");
    std::vector<std::shared_ptr<Admin>> userAdmin;
    std::vector<std::shared_ptr<Admin>> currentUserAdmins;
    if (userIdToSwitch != EdmConstants::DEFAULT_USER_ID) {
        AdminManager::GetInstance()->GetAdminByUserId(EdmConstants::DEFAULT_USER_ID, userAdmin);
    }
    AdminManager::GetInstance()->GetAdminByUserId(userIdToSwitch, currentUserAdmins);
    userAdmin.insert(userAdmin.end(), std::make_move_iterator(currentUserAdmins.begin()),
        std::make_move_iterator(currentUserAdmins.end()));
    for (auto &admin : userAdmin) {
        if (admin->IsEnterpriseAdminKeepAlive()) {
#if defined(FEATURE_PC_ONLY) && defined(LOG_SERVICE_PLUGIN_EDM_ENABLE)
            std::string packageName = admin->adminInfo_.packageName_;
            if (GetBundleMgr()->IsBundleInstalled(packageName, userIdToSwitch)) {
                CreateLogDirIfNeed(EDM_LOG_PATH + "/" + std::to_string(userIdToSwitch) + "/" + packageName);
            }
#endif
            ConnectAbility(userIdToSwitch, admin);
        }
    }
    UpdateNetworkAccessPolicy(oldUserId, userIdToSwitch);
}

void EnterpriseDeviceMgrAbility::UpdateNetworkAccessPolicy(int oldId, int newId)
{
    std::vector<std::string> oldbundleNames = AdminManager::GetInstance()->GetDisallowedCrossAccountAdmins(oldId);
    std::vector<std::string> newbundleNames = AdminManager::GetInstance()->GetDisallowedCrossAccountAdmins(newId);
    SystemServiceStartHandler::GetInstance()->RemoveNetworkAccessPolicy(oldbundleNames);
    SystemServiceStartHandler::GetInstance()->AddNetworkAccessPolicy(newbundleNames);
}

void EnterpriseDeviceMgrAbility::OnCommonEventUserRemoved(const EventFwk::CommonEventData &data)
{
    int userIdToRemove = data.GetCode();
    if (userIdToRemove < 0) {
        EDMLOGE("EnterpriseDeviceMgrAbility OnCommonEventUserRemoved error");
        return;
    }
    EDMLOGI("OnCommonEventUserRemoved");
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    // include super admin, need to be removed
    std::vector<std::shared_ptr<Admin>> userAdmin;
    AdminManager::GetInstance()->GetAdminByUserId(userIdToRemove, userAdmin);
    for (auto &item : userAdmin) {
        if (FAILED(RemoveAdminAndAdminPolicy(item->adminInfo_.packageName_, userIdToRemove,
            item->adminInfo_.adminType_))) {
            EDMLOGW("EnterpriseDeviceMgrAbility::OnCommonEventUserRemoved remove admin failed packagename = %{public}s",
                item->adminInfo_.packageName_.c_str());
        }
    }
    std::vector<std::shared_ptr<Admin>> subAndSuperAdmin;
    AdminManager::GetInstance()->GetAdminByUserId(EdmConstants::DEFAULT_USER_ID, subAndSuperAdmin);
    for (const auto &subAdmin : subAndSuperAdmin) {
        if (subAdmin->IsAllowedAcrossAccountSetPolicy() &&
            FAILED(RemoveAdminAndAdminPolicy(subAdmin->adminInfo_.packageName_, userIdToRemove,
            subAdmin->adminInfo_.adminType_))) {
            EDMLOGW("EnterpriseDeviceMgrAbility::OnCommonEventUserRemoved: remove sub and super admin policy failed.");
        }
    }
#if defined(FEATURE_PC_ONLY) && defined(LOG_SERVICE_PLUGIN_EDM_ENABLE)
    DeleteSubUserLogDirIfNeed(userIdToRemove);
#endif
}

void EnterpriseDeviceMgrAbility::OnCommonEventPackageRemoved(const EventFwk::CommonEventData &data)
{
    EDMLOGI("OnCommonEventPackageRemoved");
    std::string bundleName = data.GetWant().GetElement().GetBundleName();
    int32_t userId = data.GetWant().GetIntParam(AppExecFwk::Constants::USER_ID, AppExecFwk::Constants::INVALID_USERID);
    int32_t appIndex = data.GetWant().GetIntParam(AppExecFwk::Constants::APP_INDEX,
        AppExecFwk::Constants::DEFAULT_APP_INDEX);
    if (userId == AppExecFwk::Constants::INVALID_USERID) {
        EDMLOGE("OnCommonEventPackageRemoved get INVALID_USERID");
        return;
    }
#ifdef FEATURE_PHONE_PAD_ONLY
    auto notifyManager = SensitiveCallNotifyManager::GetInstance();
    if (notifyManager != nullptr) {
        notifyManager->ClearByApp(bundleName, appIndex);
    } else {
        EDMLOGE("OnCommonEventPackageRemoved: SensitiveCallNotifyManager instance is null, skip ClearByApp.");
    }
#endif
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    if (appIndex == 0) {
        std::shared_ptr<Admin> admin = AdminManager::GetInstance()->GetAdminByPkgName(bundleName, userId);
        if (admin != nullptr) {
            if (!admin->IsAllowedAcrossAccountSetPolicy()) {
                RemoveAdminAndAdminPolicy(bundleName, userId, admin->adminInfo_.adminType_);
            }
            if (!admin->IsSuperAdmin() && admin->IsAllowedAcrossAccountSetPolicy() &&
                userId == EdmConstants::DEFAULT_USER_ID) {
                // remove sub super admin and sub super admin policy
                RemoveSubSuperAdminAndAdminPolicy(bundleName, admin->adminInfo_.adminType_);
            }
            if (admin->IsSuperAdmin() && userId == EdmConstants::DEFAULT_USER_ID) {
                // remove super admin and super admin policy
                RemoveSuperAdminAndAdminPolicy(bundleName);
            }
            if (!AdminManager::GetInstance()->IsAdminExist()) {
                system::SetParameter(PARAM_EDM_ENABLE, "false");
                NotifyAdminEnabled(false);
                DelayUnloadManager::GetInstance()->TryStartDelayUnload();
            }
        }
    }
    autoLock.unlock();
}

void EnterpriseDeviceMgrAbility::OnCommonEventPackageChanged(const EventFwk::CommonEventData &data)
{
    EDMLOGI("OnCommonEventPackageChanged");
    std::string bundleName = data.GetWant().GetElement().GetBundleName();
    int32_t userId = data.GetWant().GetIntParam(AppExecFwk::Constants::USER_ID, AppExecFwk::Constants::INVALID_USERID);
    std::shared_ptr<Admin> admin = AdminManager::GetInstance()->GetAdminByPkgName(bundleName, userId);
    if (admin != nullptr) {
        if (admin->IsEnterpriseAdminKeepAlive()) {
            ConnectAbility(userId, admin);
        }
        std::vector<std::string> permissionList;
        if (FAILED(GetPermissionChecker()->GetAllPermissionsByAdmin(bundleName, userId, permissionList))) {
            EDMLOGW("OnCommonEventPackageChanged: GetAllPermissionsByAdmin failed");
            return;
        }
        if (FAILED(AdminManager::GetInstance()->UpdateAdminPermission(bundleName, userId, permissionList))) {
            EDMLOGW("OnCommonEventPackageChanged: update admin permission failed.");
        }
    }
}

void EnterpriseDeviceMgrAbility::OnCommonEventBmsReady(const EventFwk::CommonEventData &data)
{
    EDMLOGI("OnCommonEventBmsReady");
    ConnectEnterpriseAbility();
}

void EnterpriseDeviceMgrAbility::OnCommonEventKioskMode(const EventFwk::CommonEventData &data, bool isModeOn)
{
    AAFwk::Want want = data.GetWant();
    int32_t paramUserId = want.GetIntParam(AppExecFwk::Constants::USER_ID, EdmConstants::DEFAULT_USER_ID);
    std::string bundleName = want.GetStringParam(WANT_BUNDLE_NAME);
    auto code = static_cast<uint32_t>(
        isModeOn ? IEnterpriseAdmin::COMMAND_ON_KIOSK_MODE_ENTERING : IEnterpriseAdmin::COMMAND_ON_KIOSK_MODE_EXITING);
    std::vector<std::shared_ptr<Admin>> admins;
    int32_t currentUserId = GetCurrentUserId();
    if (currentUserId < 0) {
        return;
    }
    AdminManager::GetInstance()->GetAdmins(admins, currentUserId);
    std::shared_ptr<EnterpriseConnManager> manager = DelayedSingleton<EnterpriseConnManager>::GetInstance();
    for (const auto& admin : admins) {
        auto strategy = std::make_shared<KioskModeStrategy>(code, bundleName, paramUserId);
        bool ret = manager->ExecuteCallback(admin->adminInfo_.packageName_, admin->adminInfo_.className_, currentUserId,
            strategy);
        if (!ret) {
            EDMLOGW("EnterpriseDeviceMgrAbility::OnCommonEventKioskMode ExecuteCallback failed.");
        }
    }
}

void EnterpriseDeviceMgrAbility::OnCommonEventSimStateChanged(const EventFwk::CommonEventData &data)
{
    EDMLOGI("OnCommonEventSimStateChanged");
    AAFwk::Want want = data.GetWant();
    int32_t slotId = want.GetIntParam("slotId", -1);
    if (slotId < 0) {
        return;
    }
#ifdef TELEPHONY_CORE_EDM_ENABLE
    int32_t simStatus = want.GetIntParam("state", -1);
    if (simStatus != static_cast<int32_t>(Telephony::SimState::SIM_STATE_LOADED) &&
            simStatus != static_cast<int32_t>(Telephony::SimState::SIM_STATE_READY)) {
        return;
    }
    if (system::GetBoolParameter(PARAM_DISABLE_SLOT + std::to_string(slotId), false)) {
        Telephony::CoreServiceClient::GetInstance().SetActiveSim(slotId, 0);
    }
#endif
}

bool EnterpriseDeviceMgrAbility::OnAdminEnabled(const std::string &bundleName, const std::string &abilityName,
    uint32_t code, int32_t userId)
{
    if (abilityName.empty() || userId < 0) {
        EDMLOGW("EnterpriseDeviceMgrAbility::OnAdminEnabled ignore bundlename is %{public}s", bundleName.c_str());
        return false;
    }
    std::shared_ptr<EnterpriseConnManager> manager = DelayedSingleton<EnterpriseConnManager>::GetInstance();
    std::shared_ptr<ICallbackStrategy> strategy = std::make_shared<AdminStrategy>(code);
    return manager->ExecuteCallback(bundleName, abilityName, userId, strategy);
}

bool EnterpriseDeviceMgrAbility::OnAdminEnabled(AdminInfo adminInfo, uint32_t code, int32_t userId,
    const std::string &enabledBundleName)
{
    if (adminInfo.className_.empty() || userId < 0) {
        EDMLOGW("EnterpriseDeviceMgrAbility::OnAdminEnabled ignore bundlename is %{public}s",
            adminInfo.packageName_.c_str());
        return false;
    }
    std::shared_ptr<EnterpriseConnManager> manager = DelayedSingleton<EnterpriseConnManager>::GetInstance();
    std::shared_ptr<ICallbackStrategy> strategy = std::make_shared<DeviceAdminStrategy>(code, enabledBundleName);
    return manager->ExecuteCallback(adminInfo.packageName_, adminInfo.className_, userId, strategy);
}

bool EnterpriseDeviceMgrAbility::ConnectAbility(const int32_t accountId, std::shared_ptr<Admin> admin)
{
    std::shared_ptr<EnterpriseConnManager> manager = DelayedSingleton<EnterpriseConnManager>::GetInstance();
    auto strategy = std::make_shared<StartStrategy>();
    bool ret = manager->ExecuteCallback(admin->adminInfo_.packageName_, admin->adminInfo_.className_, accountId,
        strategy);
    if (!ret) {
        EDMLOGW("EnterpriseDeviceMgrAbility::ConnectAbility ExecuteCallback failed.");
        return false;
    }
    return true;
}

void EnterpriseDeviceMgrAbility::NotifyAdminEnabled(bool isEnabled)
{
    EDMLOGI("EnterpriseDeviceMgrAbility notify admin enabled: %{public}d.", isEnabled);
    AAFwk::Want want;
    if (isEnabled) {
        want.SetAction(EDM_ADMIN_ENABLED_EVENT);
    } else {
        want.SetAction(EDM_ADMIN_DISABLED_EVENT);
    }
    EventFwk::CommonEventData eventData;
    eventData.SetWant(want);
    if (!EventFwk::CommonEventManager::PublishCommonEvent(eventData)) {
        EDMLOGE("EnterpriseDeviceMgrAbility notify admin enabled failed.");
    }
}

void EnterpriseDeviceMgrAbility::HandleEdmEnabled()
{
    system::SetParameter(PARAM_EDM_ENABLE, "true");
    NotifyAdminEnabled(true);
    DelayUnloadManager::GetInstance()->CancelDelayUnload();
}

sptr<EnterpriseDeviceMgrAbility> EnterpriseDeviceMgrAbility::GetInstance()
{
    static sptr<EnterpriseDeviceMgrAbility> instance = new (std::nothrow) EnterpriseDeviceMgrAbility();
    return instance;
}

EnterpriseDeviceMgrAbility::EnterpriseDeviceMgrAbility() : SystemAbility(ENTERPRISE_DEVICE_MANAGER_SA_ID, true)
{
    EDMLOGI("EnterpriseDeviceMgrAbility:new instance");
}

EnterpriseDeviceMgrAbility::~EnterpriseDeviceMgrAbility()
{
    if (policyMgr_) {
        policyMgr_.reset();
    }
    EDMLOGD("instance is destroyed");
}

// LCOV_EXCL_START
int32_t EnterpriseDeviceMgrAbility::Dump(int32_t fd, const std::vector<std::u16string> &args)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::Dump");
    if (fd < 0) {
        EDMLOGE("Dump fd invalid");
        return ERR_EDM_DUMP_FAILED;
    }
    std::string result;
    result.append("Ohos enterprise device manager service: \n");
    std::vector<std::string> enabledAdminList;
    GetEnabledAdmin(AdminType::NORMAL, enabledAdminList);
    if (enabledAdminList.empty()) {
        result.append("There is no admin enabled\n");
    } else {
        result.append("Enabled admin exist :\n");
        for (const auto &enabledAdmin : enabledAdminList) {
            result.append(enabledAdmin);
            result.append("\n");
        }
    }
    int32_t ret = dprintf(fd, "%s", result.c_str());
    if (ret < 0) {
        EDMLOGE("dprintf to dump fd failed");
        return ERR_EDM_DUMP_FAILED;
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

void EnterpriseDeviceMgrAbility::OnStart()
{
    fdsan_set_error_level(FDSAN_ERROR_LEVEL_FATAL);
    {
        std::unique_lock<std::shared_mutex> autoLock(adminLock_);
        EDMLOGD("EnterpriseDeviceMgrAbility::OnStart() Publish");
        InitAllAdmins();
        InitAllPolices();
        RemoveAllDebugAdmin();
        if (!registerToService_) {
            if (!Publish(this)) {
                EDMLOGE("EnterpriseDeviceMgrAbility: res == false");
                return;
            }
            registerToService_ = true;
        }
        AddOnAddSystemAbilityFuncMap();
        AddSystemAbilityListeners();
        CheckAndUpdateByodSettingsData();
        std::shared_ptr<IAdminObserver> observer = std::make_shared<AdminObserver>();
        AdminManager::GetInstance()->Register(observer);
        EdmBluetoothManagerImpl::GetInstance();
#ifdef MOBILE_DATA_ENABLE
        EdmCellularDataManagerImpl::GetInstance();
#endif
        EdmTimerManager::GetInstance();
#ifdef ABILITY_FORM_FWK_EDM_ENABLE
        EdmFormManagerImpl::GetInstance();
#endif
#ifdef POWER_MANAGER_EDM_ENABLE
        PowerModeManagerImpl::GetInstance();
#endif
        MdmEventRelayer::GetInstance();
    }
    ExtInfoManager::GetInstance()->GetSuperHubInfo();
    ExtInfoManager::GetInstance()->GetAppUidMap();
    ExtInfoManager::GetInstance()->GetParentControlInfo();
    InitAgTask();
    CheckAndReportInstalledBundleInfoOnStart();
    CleanHapTempDirectory();
}

void EnterpriseDeviceMgrAbility::CheckAndUpdateByodSettingsData()
{
    if (AdminManager::GetInstance()->IsByodAdminExist()) {
        EDMLOGD("CheckAndUpdateByodSettingsData:byod exist.");
        std::string data = "false";
        EdmDataAbilityUtils::GetStringFromSettingsDataShare(KEY_EDM_DISPLAY, data);
        if (data == "false") {
            EdmDataAbilityUtils::UpdateSettingsData(KEY_EDM_DISPLAY, "true");
        }
    }
}

void EnterpriseDeviceMgrAbility::CleanHapTempDirectory()
{
    std::vector<std::string> files;
    OHOS::GetDirFiles(EdmConstants::BundleManager::HAP_DIRECTORY, files);
    for (const auto &file : files) {
        if (!OHOS::RemoveFile(file)) {
            EDMLOGW("CleanHapTempDirectory: failed to remove file : %{public}s", file.c_str());
        }
    }
    EDMLOGI("CleanHapTempDirectory: cleaned %{public}zu files from stream_install directory", files.size());
}

void EnterpriseDeviceMgrAbility::InitAllAdmins()
{
    AdminManager::GetInstance()->Init();
    EDMLOGD("create AdminManager::GetInstance() success");
}

void EnterpriseDeviceMgrAbility::InitAllPolices()
{
    if (!policyMgr_) {
        policyMgr_ = PolicyManager::GetInstance();
    }
    if (!policyNotification_) {
        policyNotification_ = std::make_shared<ExtraPolicyNotification>();
        IExtraPolicyNotification::instance_ = policyNotification_.get();
    }
    policyMgr_->Init();
}

void EnterpriseDeviceMgrAbility::RemoveAllDebugAdmin()
{
    bool isDebug = system::GetBoolParameter(DEVELOP_MODE_STATE, false);
    if (!isDebug) {
        std::vector<std::shared_ptr<Admin>> userAdmin;
        AdminManager::GetInstance()->GetAdminByUserId(EdmConstants::DEFAULT_USER_ID, userAdmin);
        for (const auto &item: userAdmin) {
            if (item->adminInfo_.isDebug_) {
                EDMLOGD("remove debug admin %{public}s", item->adminInfo_.packageName_.c_str());
                RemoveSuperAdminAndAdminPolicy(item->adminInfo_.packageName_);
                isNeedRemoveSettigsMenu_ = true;
            }
        }
    }
}

void EnterpriseDeviceMgrAbility::AddSystemAbilityListeners()
{
    AddSystemAbilityListener(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    AddSystemAbilityListener(COMMON_EVENT_SERVICE_ID);
    AddSystemAbilityListener(APP_MGR_SERVICE_ID);
    AddSystemAbilityListener(ABILITY_MGR_SERVICE_ID);
    AddSystemAbilityListener(RES_SCHED_SYS_ABILITY_ID);
    AddSystemAbilityListener(SUBSYS_USERIAM_SYS_ABILITY_USERAUTH);
#ifdef USERIAM_EDM_ENABLE
    AddSystemAbilityListener(SUBSYS_USERIAM_SYS_ABILITY_PINAUTH);
#endif
    AddSystemAbilityListener(WINDOW_MANAGER_SERVICE_ID);
    AddSystemAbilityListener(MULTIMODAL_INPUT_SERVICE_ID);
#ifdef PASTEBOARD_EDM_ENABLE
    AddSystemAbilityListener(PASTEBOARD_SERVICE_ID);
#endif
#ifdef NET_MANAGER_BASE_EDM_ENABLE
    AddSystemAbilityListener(COMM_NET_POLICY_MANAGER_SYS_ABILITY_ID);
#endif
#if defined(NETMANAGER_EXT_EDM_ENABLE) && defined(FEATURE_PC_ONLY)
    AddSystemAbilityListener(COMM_FIREWALL_MANAGER_SYS_ABILITY_ID);
#endif
#ifdef USB_EDM_ENABLE
    AddSystemAbilityListener(USB_SYSTEM_ABILITY_ID);
#endif
    AddSystemAbilityListener(RENDER_SERVICE);
#ifdef MOBILE_DATA_ENABLE
    AddSystemAbilityListener(TELEPHONY_CALL_MANAGER_SYS_ABILITY_ID);
#endif
    AddSystemAbilityListener(DISTRIBUTED_KV_DATA_SERVICE_ABILITY_ID);
}

void EnterpriseDeviceMgrAbility::OnAddSystemAbility(int32_t systemAbilityId, const std::string &deviceId)
{
    EDMLOGD("OnAddSystemAbility systemAbilityId:%{public}d added!", systemAbilityId);
    auto func = addSystemAbilityFuncMap_.find(systemAbilityId);
    if (func != addSystemAbilityFuncMap_.end()) {
        auto memberFunc = func->second;
        if (memberFunc != nullptr) {
            return memberFunc(this, systemAbilityId, deviceId);
        }
    }
}

void EnterpriseDeviceMgrAbility::OnAppManagerServiceStart()
{
    EDMLOGI("OnAppManagerServiceStart");
#ifndef EDM_FUZZ_TEST
    EventSubscriptionManager::GetInstance().ResetAdapterSubscribedState(
        EventId{static_cast<uint32_t>(ManagedEvent::APP_START)});
    MdmEventRelayer::GetInstance().RestoreAppLifecycleSubscriptions();
    EventSubscriptionManager::GetInstance().RetryFailedAdapters(AdapterType::APP_LIFECYCLE);
#endif
    ConnectEnterpriseAbility();
}

void EnterpriseDeviceMgrAbility::OnAbilityManagerServiceStart()
{
    EDMLOGI("OnAbilityManagerServiceStart");
    ConnectEnterpriseAbility();
}

void EnterpriseDeviceMgrAbility::ConnectEnterpriseAbility()
{
    std::vector<std::shared_ptr<Admin>> userAdmin;
    int32_t userId = GetCurrentUserId();
    AdminManager::GetInstance()->GetAdminByUserId(userId, userAdmin);
    for (auto &admin : userAdmin) {
        std::string bundleName = admin->adminInfo_.packageName_;
        if (admin->IsEnterpriseAdminKeepAlive() && (adminConnectMap_.find(bundleName) == adminConnectMap_.end() ||
            !adminConnectMap_[bundleName])) {
            adminConnectMap_[bundleName] = ConnectAbility(userId, admin);
        }
    }
}

void EnterpriseDeviceMgrAbility::CallOnOtherServiceStart(uint32_t interfaceCode)
{
    CallOnOtherServiceStart(interfaceCode, INVALID_SYSTEM_ABILITY_ID);
}

void EnterpriseDeviceMgrAbility::CallOnOtherServiceStart(uint32_t interfaceCode, int32_t systemAbilityId)
{
    PluginManager::GetInstance()->CallOnOtherServiceStart(interfaceCode, systemAbilityId);
}

void EnterpriseDeviceMgrAbility::CallOnOtherServiceStartForWatermark(uint32_t interfaceCode)
{
    auto policyManager = IPolicyManager::GetInstance();
    std::string policyName;
    if (interfaceCode == EdmInterfaceCode::SCREEN_WATERMARK_IMAGE) {
        policyName = PolicyName::POLICY_SCREEN_WATERMARK_IMAGE;
    } else if (interfaceCode == EdmInterfaceCode::WATERMARK_IMAGE) {
        policyName = PolicyName::POLICY_WATERMARK_IMAGE_POLICY;
    }
    if (policyName.empty()) {
        return;
    }
    std::string policyValue;
    policyManager->GetPolicy("", policyName, policyValue, EdmConstants::DEFAULT_USER_ID);
    if (policyValue.empty()) {
        return;
    }
    CallOnOtherServiceStart(interfaceCode, INVALID_SYSTEM_ABILITY_ID);
}

void EnterpriseDeviceMgrAbility::OnPinAuthServiceStart()
{
    EDMLOGI("OnPinAuthServiceStart");
#ifndef EDM_FUZZ_TEST
    EventSubscriptionManager::GetInstance().ResetAdapterSubscribedState(
        EventId{static_cast<uint32_t>(ManagedEvent::PASSWORD_FAILED)});
    MdmEventRelayer::GetInstance().RestoreAdminSubscriptions();
    EventSubscriptionManager::GetInstance().RetryFailedAdapters(AdapterType::USER_AUTH);
#endif
}

void EnterpriseDeviceMgrAbility::OnCommonEventServiceStart()
{
    saCoreHandles_.clear();
    EventSubscriptionManager::GetInstance().ResetCommonEventAdapterStates();

    auto &manager = EventSubscriptionManager::GetInstance();

    saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
        EventId{static_cast<uint32_t>(ManagedEvent::USER_SWITCHED)},
        [this](const EdmEventData &data) { OnCommonEventUserSwitched(data.commonEventData); }));

    saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
        EventId{static_cast<uint32_t>(ManagedEvent::USER_REMOVED)},
        [this](const EdmEventData &data) { OnCommonEventUserRemoved(data.commonEventData); }));

    saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
        EventId{static_cast<uint32_t>(ManagedEvent::BUNDLE_REMOVED)},
        [this](const EdmEventData &data) { OnCommonEventPackageRemoved(data.commonEventData); }));

    saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
        EventId{static_cast<uint32_t>(ManagedEvent::BUNDLE_ADDED)},
        [this](const EdmEventData &data) { UpdateMarketAppsState(data.commonEventData, APPS_STATE_ON_BMS_CHANGE); }));

    saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
        EventId{static_cast<uint32_t>(ManagedEvent::BUNDLE_UPDATED)},
        [this](const EdmEventData &data) { OnCommonEventPackageChanged(data.commonEventData); }));

    saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
        EventId{static_cast<uint32_t>(ManagedEvent::BMS_READY)},
        [this](const EdmEventData &data) { OnCommonEventBmsReady(data.commonEventData); }));

    saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
        EventId{static_cast<uint32_t>(ManagedEvent::KIOSK_MODE_ON)},
        [this](const EdmEventData &data) { OnCommonEventKioskMode(data.commonEventData, true); }));

    saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
        EventId{static_cast<uint32_t>(ManagedEvent::KIOSK_MODE_OFF)},
        [this](const EdmEventData &data) { OnCommonEventKioskMode(data.commonEventData, false); }));

    saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
        EventId{static_cast<uint32_t>(ManagedEvent::SIM_STATE_CHANGED)},
        [this](const EdmEventData &data) { OnCommonEventSimStateChanged(data.commonEventData); }));

    std::vector<std::string> agCommonEventList = ExtInfoManager::GetInstance()->GetAgCommonEventName();
    if (agCommonEventList.size() == AG_COMMON_EVENT_SIZE) {
        saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
            EventId{static_cast<uint32_t>(ManagedEvent::APP_MARKET_DOWNLOAD)},
            [this](const EdmEventData &data) { UpdateMarketAppsState(data.commonEventData, APPS_STATE_ON_AG_CHANGE); },
            agCommonEventList[0], agCommonEventList[AG_PERMISSION_INDEX]));
        saCoreHandles_.push_back(manager.Subscribe("EDM_SA", SubscriberType::SA_CORE,
            EventId{static_cast<uint32_t>(ManagedEvent::APP_MARKET_INSTALL)},
            [this](const EdmEventData &data) { UpdateMarketAppsState(data.commonEventData, APPS_STATE_ON_AG_CHANGE); },
            agCommonEventList[1], agCommonEventList[AG_PERMISSION_INDEX]));
        EDMLOGI("OnCommonEventServiceStart subscribe ag events success");
    }
    DisallowedRunningAppsInstallRecovery::GetInstance().Start([this]() { return GetOsAccountMgr(); });
#ifndef EDM_FUZZ_TEST
    MdmEventRelayer::GetInstance().RestoreAdminSubscriptions();
    PluginEventRouter::GetInstance().RestorePluginSubscriptions();
    EventSubscriptionManager::GetInstance().RetryFailedAdapters(AdapterType::COMMON_EVENT);
#endif
}

// LCOV_EXCL_START
void EnterpriseDeviceMgrAbility::UpdateMarketAppsState(const EventFwk::CommonEventData &data, int32_t event)
{
    auto superAdmin = AdminManager::GetInstance()->GetSuperAdmin();
    if (superAdmin == nullptr) {
        EDMLOGE("current super admin is nullptr");
        return;
    }
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::INSTALL_MARKET_APPS);
    MessageParcel reply;
    MessageParcel messageData;
    messageData.WriteString(WITHOUT_PERMISSION_TAG);
    std::vector<std::string> bundleNames = {};
    messageData.WriteStringVector(bundleNames);
    messageData.WriteInt32(event);
    messageData.WriteInt32(data.GetCode());
    messageData.WriteString(data.GetWant().GetStringParam(WANT_BUNDLE_NAME));
    messageData.WriteInt32(data.GetWant().GetIntParam(REASON, -1));

    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName(superAdmin->adminInfo_.packageName_);
    elementName.SetAbilityName(superAdmin->adminInfo_.className_);
    HandleDevicePolicy(funcCode, elementName, messageData, reply, EdmConstants::DEFAULT_USER_ID);
}
// LCOV_EXCL_STOP

void EnterpriseDeviceMgrAbility::InitAgTask()
{
    auto superAdmin = AdminManager::GetInstance()->GetSuperAdmin();
    if (superAdmin == nullptr) {
        EDMLOGE("InitAgTask current super admin is nullptr");
        return;
    }
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::INSTALL_MARKET_APPS);
    MessageParcel reply;
    MessageParcel messageData;
    messageData.WriteString(WITHOUT_PERMISSION_TAG);
    std::vector<std::string> bundleNames = {};
    messageData.WriteStringVector(bundleNames);
    messageData.WriteInt32(INIT_AG_TASK);

    OHOS::AppExecFwk::ElementName elementName;
    elementName.SetBundleName(superAdmin->adminInfo_.packageName_);
    elementName.SetAbilityName(superAdmin->adminInfo_.className_);
    HandleDevicePolicy(funcCode, elementName, messageData, reply, EdmConstants::DEFAULT_USER_ID);
}

void EnterpriseDeviceMgrAbility::OnDistributedKvDataServiceStart()
{
    EDMLOGI("OnDistributedKvDataServiceStart");
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    if (isNeedRemoveSettigsMenu_ && !AdminManager::GetInstance()->IsAdminExist()) {
        system::SetParameter(PARAM_EDM_ENABLE, "false");
        NotifyAdminEnabled(false);
        DelayUnloadManager::GetInstance()->TryStartDelayUnload();
        EdmDataAbilityUtils::UpdateSettingsData(KEY_EDM_DISPLAY, "false");
    }
}

void EnterpriseDeviceMgrAbility::OnRemoveSystemAbility(int32_t systemAbilityId, const std::string &deviceId) {}

void EnterpriseDeviceMgrAbility::OnStop()
{
    DelayUnloadManager::GetInstance()->CancelDelayUnload();
    DisallowedRunningAppsInstallRecovery::GetInstance().Stop();
    PluginManager::GetInstance()->NotifyUnloadAllPlugin();
}

std::shared_ptr<IEdmBundleManager> EnterpriseDeviceMgrAbility::GetBundleMgr()
{
    return GetExternalManagerFactory()->CreateBundleManager();
}

std::shared_ptr<IEdmAppManager> EnterpriseDeviceMgrAbility::GetAppMgr()
{
    return GetExternalManagerFactory()->CreateAppManager();
}

std::shared_ptr<IEdmOsAccountManager> EnterpriseDeviceMgrAbility::GetOsAccountMgr()
{
    return GetExternalManagerFactory()->CreateOsAccountManager();
}

std::shared_ptr<PermissionChecker> EnterpriseDeviceMgrAbility::GetPermissionChecker()
{
    return PermissionChecker::GetInstance();
}

ErrCode EnterpriseDeviceMgrAbility::VerifyEnableAdminCondition(const AppExecFwk::ElementName &admin, AdminType type,
    int32_t userId, bool isDebug)
{
    if (type == AdminType::ENT && userId != EdmConstants::DEFAULT_USER_ID) {
        EDMLOGW("EnableAdmin: super device admin can only be enabled in default user.");
        return ERR_EDM_ADD_ADMIN_FAILED;
    }

    if (type != AdminType::ENT && system::GetBoolParameter(PARAM_SECURITY_MODE, false)) {
        EDMLOGW("EnableAdmin: The current mode is not supported.");
        return ERR_EDM_ADD_ADMIN_FAILED;
    }

    if (AdminManager::GetInstance()->IsExistTargetAdmin(!isDebug)) {
        EDMLOGW("EnableAdmin: An official super admin exsit, cannot enable another debug admin");
        return ERR_EDM_ADD_ADMIN_FAILED;
    }

    if (VerifyEnableAdminConditionCheckExistAdmin(admin, type, userId, isDebug) != ERR_OK) {
        return ERR_EDM_ADD_ADMIN_FAILED;
    }
    return ERR_OK;
}

// LCOV_EXCL_START
ErrCode EnterpriseDeviceMgrAbility::VerifyEnableAdminConditionCheckExistAdmin(const AppExecFwk::ElementName &admin,
    AdminType type, int32_t userId, bool isDebug)
{
    std::shared_ptr<Admin> existAdmin = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(), userId);
    if (existAdmin != nullptr) {
        if (existAdmin->GetAdminType() != type) {
            EDMLOGW("EnableAdmin: a byod admin can't be enabled when alreadly enabled other admin.");
            return ERR_EDM_ADD_ADMIN_FAILED;
        }
        if (isDebug != existAdmin->adminInfo_.isDebug_) {
            EDMLOGW("EnableAdmin: debug parameter can not be changed.");
            return ERR_EDM_ADD_ADMIN_FAILED;
        }
        /* An application can't be enabled twice with different ability name */
        if (existAdmin->adminInfo_.className_ != admin.GetAbilityName()) {
            EDMLOGW("EnableAdmin: There is another admin ability enabled with the same package name.");
            return ERR_EDM_ADD_ADMIN_FAILED;
        }
        return ERR_OK;
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

ErrCode EnterpriseDeviceMgrAbility::CheckReplaceAdmins(const AppExecFwk::ElementName &oldAdmin,
    const AppExecFwk::ElementName &newAdmin, std::vector<AppExecFwk::ExtensionAbilityInfo> &abilityInfo,
    std::vector<std::string> &permissionList)
{
    if (IsInMaintenanceMode()) {
        return EdmReturnErrCode::REPLACE_ADMIN_FAILED;
    }
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN)) {
        EDMLOGW("EnterpriseDeviceMgrAbility::ReplaceSuperAdmin check permission failed");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }

    auto edmAdmin = AdminManager::GetInstance()->GetSuperAdmin();
    if (edmAdmin == nullptr || edmAdmin->adminInfo_.packageName_ != oldAdmin.GetBundleName() ||
        edmAdmin->adminInfo_.className_ != oldAdmin.GetAbilityName()) {
        EDMLOGE("CheckReplaceAdmins param oldAdmin is not super admin");
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }

    AAFwk::Want want;
    want.SetElement(newAdmin);
    if (!GetBundleMgr()->QueryExtensionAbilityInfos(want, AppExecFwk::ExtensionAbilityType::ENTERPRISE_ADMIN,
        AppExecFwk::ExtensionAbilityInfoFlag::GET_EXTENSION_INFO_WITH_PERMISSION, EdmConstants::DEFAULT_USER_ID,
        abilityInfo) || abilityInfo.empty()) {
        EDMLOGW("ReplaceSuperAdmin: QueryExtensionAbilityInfos_newAdmin failed");
        return EdmReturnErrCode::COMPONENT_INVALID;
    }

    if (FAILED(VerifyEnableAdminCondition(newAdmin, AdminType::ENT, EdmConstants::DEFAULT_USER_ID, false))) {
        EDMLOGW("ReplaceSuperAdmin: VerifyEnableAdminCondition failed.");
        return EdmReturnErrCode::REPLACE_ADMIN_FAILED;
    }
    if (FAILED(GetPermissionChecker()->GetAllPermissionsByAdmin(newAdmin.GetBundleName(),
        EdmConstants::DEFAULT_USER_ID, permissionList))) {
        EDMLOGW("ReplaceSuperAdmin: GetAllPermissionsByAdmin failed");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::AddDisallowUninstallApp(const std::string &bundleName)
{
    if (!GetBundleMgr()->SetDisallowedUninstall(bundleName, true)) {
        EDMLOGE("AddDisallowUninstallApp: SetDisallowedUninstall failed, bundleName:%{public}s",
            bundleName.c_str());
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::DelDisallowUninstallApp(const std::string &bundleName)
{
    if (!GetBundleMgr()->SetDisallowedUninstall(bundleName, false)) {
        EDMLOGE("DelDisallowUninstallApp: SetDisallowedUninstall failed, bundleName:%{public}s",
            bundleName.c_str());
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    std::vector<int32_t> ids;
    GetOsAccountMgr()->QueryActiveOsAccountIds(ids);
    for (auto id : ids) {
        DelDisallowUninstallAppForAccount(bundleName, id);
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::AddDisallowUninstallAppForAccount(const std::string &bundleName, int32_t userId)
{
    AppExecFwk::BundleInfo bundleInfo;
    GetBundleMgr()->GetBundleInfo(bundleName, AppExecFwk::BundleFlag::GET_BUNDLE_WITH_ABILITIES,
        bundleInfo, userId);
    std::vector<std::string> data = {bundleInfo.appId};
    if (FAILED(GetBundleMgr()->AddAppInstallControlRule(data,
        AppExecFwk::AppInstallControlRuleType::DISALLOWED_UNINSTALL, userId))) {
        EDMLOGE("AddDisallowUninstallAppForAccount: AddAppInstallControlRule failed, bundleName:%{public}s, "
            "userId:%{public}d", bundleName.c_str(), userId);
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::DelDisallowUninstallAppForAccount(const std::string &bundleName, int32_t userId)
{
    AppExecFwk::BundleInfo bundleInfo;
    GetBundleMgr()->GetBundleInfo(bundleName, AppExecFwk::BundleFlag::GET_BUNDLE_WITH_ABILITIES,
        bundleInfo, userId);
    std::vector<std::string> data = {bundleInfo.appId};
    if (FAILED(GetBundleMgr()->DeleteAppInstallControlRule(
        AppExecFwk::AppInstallControlRuleType::DISALLOWED_UNINSTALL, data, userId))) {
        EDMLOGE("DelDisallowUninstallAppForAccount: DeleteAppInstallControlRule failed, bundleName:%{public}s, "
            "userId:%{public}d", bundleName.c_str(), userId);
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::HandleKeepPolicy(std::string &adminName, std::string &newAdminName,
    const AdminInfo &edmAdminInfo, const AdminInfo &oldAdminInfo)
{
    if (FAILED(AdminManager::GetInstance()->ReplaceSuperAdminByPackageName(adminName, edmAdminInfo))) {
        EDMLOGE("ReplaceSuperAdmin update Admin Policies Failed");
        return EdmReturnErrCode::REPLACE_ADMIN_FAILED;
    }
    std::string adminPolicyValue;
    policyMgr_->GetPolicy(adminName, PolicyName::POLICY_DISALLOWED_UNINSTALL_BUNDLES, adminPolicyValue);
    std::string combinedPolicyValue;
    policyMgr_->GetPolicy("", PolicyName::POLICY_DISALLOWED_UNINSTALL_BUNDLES, combinedPolicyValue);

    if (FAILED(policyMgr_->ReplaceAllPolicy(EdmConstants::DEFAULT_USER_ID, adminName, newAdminName))) {
        EDMLOGE("ReplaceSuperAdmin update device Policies Failed");
        AdminManager::GetInstance()->ReplaceSuperAdminByPackageName(newAdminName, oldAdminInfo);
        return EdmReturnErrCode::REPLACE_ADMIN_FAILED;
    }
    if (!adminPolicyValue.empty() && adminPolicyValue.find(adminName) != std::string::npos) {
        if (FAILED(DelDisallowUninstallApp(adminName))) {
            EDMLOGE("HandleKeepPolicy: DelDisallowUninstallApp failed, adminName:%{public}s", adminName.c_str());
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
        if (FAILED(AddDisallowUninstallApp(newAdminName))) {
            EDMLOGE("HandleKeepPolicy: AddDisallowUninstallApp failed, newAdminName:%{public}s",
                newAdminName.c_str());
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
        adminPolicyValue.replace(adminPolicyValue.find(adminName), adminName.length(), newAdminName);
        combinedPolicyValue.replace(combinedPolicyValue.find(adminName), adminName.length(), newAdminName);
        EDMLOGD("ReplaceSuperAdmin uninstall new admin policy value: %{public}s", adminPolicyValue.c_str());
        EDMLOGD("ReplaceSuperAdmin uninstall new combined policy value: %{public}s", combinedPolicyValue.c_str());
        if (FAILED(policyMgr_->SetPolicy(newAdminName, PolicyName::POLICY_DISALLOWED_UNINSTALL_BUNDLES,
            adminPolicyValue, combinedPolicyValue))) {
            EDMLOGE("ReplaceSuperAdmin update uninstall policy failed");
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
    }
    EDMLOGD("ReportEdmEventManagerAdmin HandleKeepPolicy");
    HiSysEventAdapter::ReportEdmEventManagerAdmin(newAdminName.c_str(),
        static_cast<int32_t>(AdminAction::REPLACE),
        static_cast<int32_t>(AdminType::ENT), adminName.c_str(),
        static_cast<int32_t>(EnableSource::REPLACE));
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::ReplaceSuperAdmin(const AppExecFwk::ElementName &oldAdmin,
    const AppExecFwk::ElementName &newAdmin, bool keepPolicy)
{
    EDMLOGD("ReplaceSuperAdmin: oldAdmin[%{public}s/%{public}s], newAdmin[%{public}s/%{public}s]",
        oldAdmin.GetBundleName().c_str(), oldAdmin.GetAbilityName().c_str(),
        newAdmin.GetBundleName().c_str(), newAdmin.GetAbilityName().c_str());
    std::vector<AppExecFwk::ExtensionAbilityInfo> abilityInfo;
    std::vector<std::string> permissionList;
    ErrCode ret = CheckReplaceAdmins(oldAdmin, newAdmin, abilityInfo, permissionList);
    if (FAILED(ret)) {
        EDMLOGE("ReplaceSuperAdmin: CheckReplaceAdmins failed");
        return ret;
    }
    auto superAdmin = AdminManager::GetInstance()->GetSuperAdmin();
    if (superAdmin->adminInfo_.runningMode_ == RunningMode::MULTI_USER) {
        EDMLOGE("multi user not support replace admin");
        return EdmReturnErrCode::REPLACE_ADMIN_FAILED;
    }
    std::string adminName = oldAdmin.GetBundleName();
    std::shared_ptr<Admin> adminPtr = AdminManager::GetInstance()->GetAdminByPkgName(adminName,
        EdmConstants::DEFAULT_USER_ID);
    if (adminPtr == nullptr) {
        EDMLOGE("ReplaceSuperAdmin adminName is not admin");
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    EntInfo entInfo = adminPtr->adminInfo_.entInfo_;
    AdminInfo adminInfo = {.packageName_ = abilityInfo.at(0).bundleName, .className_ = abilityInfo.at(0).name,
        .entInfo_ = entInfo, .permission_ = permissionList, .adminType_ = AdminType::ENT,
        .isDebug_ = false, .enableSource_ = EnableSource::REPLACE};
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    if (keepPolicy) {
        std::string newAdminName = newAdmin.GetBundleName();
        HandleKeepPolicy(adminName, newAdminName, adminInfo, adminPtr->adminInfo_);
    } else {
        ErrCode res = DoDisableAdmin(adminPtr, EdmConstants::DEFAULT_USER_ID, AdminType::ENT);
        if (res != ERR_OK) {
            EDMLOGE("ReplaceSuperAdmin: delete admin failed");
            return EdmReturnErrCode::REPLACE_ADMIN_FAILED;
        }
        if (FAILED(AdminManager::GetInstance()->SetAdminValue(EdmConstants::DEFAULT_USER_ID, adminInfo))) {
            EDMLOGE("ReplaceSuperAdmin: SetAdminValue failed.");
            return EdmReturnErrCode::REPLACE_ADMIN_FAILED;
        }
    }
    HandleEdmEnabled();
    OnAdminEnabled(newAdmin.GetBundleName(), newAdmin.GetAbilityName(), IEnterpriseAdmin::COMMAND_ON_ADMIN_ENABLED,
        EdmConstants::DEFAULT_USER_ID);
    EDMLOGI("EnableAdmin: SetAdminEnabled success %{public}s", newAdmin.GetBundleName().c_str());
    AfterEnableAdminReportEdmEvent(newAdmin, oldAdmin);
    return ERR_OK;
}

void EnterpriseDeviceMgrAbility::AfterEnableAdminReportEdmEvent(const AppExecFwk::ElementName &newAdmin,
    const AppExecFwk::ElementName &oldAdmin)
{
    DelDisallowUninstallApp(oldAdmin.GetBundleName());
    AddDisallowUninstallApp(newAdmin.GetBundleName());
    EdmDataAbilityUtils::UpdateSettingsData(KEY_EDM_DISPLAY, "true");
    HiSysEventAdapter::ReportEdmEventManagerAdmin(newAdmin.GetBundleName().c_str(),
        static_cast<int32_t>(AdminAction::REPLACE),
        static_cast<int32_t>(AdminType::ENT), oldAdmin.GetBundleName().c_str(),
        static_cast<int32_t>(EnableSource::REPLACE));
}

ErrCode EnterpriseDeviceMgrAbility::EnableAdmin(const AppExecFwk::ElementName &admin, const EntInfo &entInfo,
    AdminType adminType, int32_t userId, bool enableSelf, EnableSource enableSource)
{
#if defined(FEATURE_PC_ONLY)
    ErrCode ret = ERR_OK;
    if (enableSelf) {
        ret = EnableAdminWithPermission(admin, entInfo, adminType, userId,
            EdmPermission::PERMISSION_ENTERPRISE_ACTIVATE_DEVICE_ADMIN, enableSource);
    } else {
        ret = EnableAdminWithPermission(admin, entInfo, adminType, userId,
            EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN, enableSource);
    }
    if (FAILED(ret)) {
        DelayUnloadManager::GetInstance()->TryStartDelayUnload();
    }
    return ret;
#else
    EDMLOGW("EnterpriseDeviceMgrAbility::EnableAdmin self Unsupported Capabilities.");
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
#endif
}

ErrCode EnterpriseDeviceMgrAbility::VerifyEnableAdminAbility(const AppExecFwk::ElementName &admin, AdminType type,
    int32_t userId, bool isDebug, std::vector<AppExecFwk::ExtensionAbilityInfo> &abilityInfo)
{
    AAFwk::Want want;
    want.SetElement(admin);
    if (!GetBundleMgr()->QueryExtensionAbilityInfos(want, AppExecFwk::ExtensionAbilityType::ENTERPRISE_ADMIN,
        AppExecFwk::ExtensionAbilityInfoFlag::GET_EXTENSION_INFO_WITH_PERMISSION, userId, abilityInfo) ||
        abilityInfo.empty()) {
        EDMLOGW("EnableAdmin: QueryExtensionAbilityInfos failed");
        return EdmReturnErrCode::COMPONENT_INVALID;
    }
    if (FAILED(VerifyEnableAdminCondition(admin, type, userId, isDebug))) {
        return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
    }
    std::shared_ptr<Admin> existAdmin = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(), userId);
    if (!isDebug && type == AdminType::ENT && AdminManager::GetInstance()->IsSuperAdminExist() &&
        existAdmin == nullptr) {
        EDMLOGW("EnableAdmin: There is another super admin enabled.");
        return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::EnableAdminWithPermission(const AppExecFwk::ElementName &admin,
    const EntInfo &entInfo, AdminType type, int32_t userId, const std::string &permission,
    EnableSource enableSource, const std::unordered_map<std::string, std::string> &parameters)
{
    EDMLOGD("EnterpriseDeviceMgrAbility::EnableAdmin");
    ErrCode res = EnableAdminPreCheck(type, enableSource);
    if (FAILED(res)) {
        return res;
    }
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    if (AdminManager::GetInstance()->GetSuperDeviceAdminAndDeviceAdminCount() >= MAX_SDA_AND_DA_COUNT) {
        EDMLOGE("EnterpriseDeviceMgrAbility::super device admin and device admin has reach max count %{public}d.",
            MAX_SDA_AND_DA_COUNT);
        return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
    }
    bool isDebug = GetPermissionChecker()->CheckIsDebug();
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (!isDebug && !GetPermissionChecker()->VerifyCallingPermission(tokenId, permission)) {
        EDMLOGW("EnterpriseDeviceMgrAbility::EnableAdmin check permission failed");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    std::vector<AppExecFwk::ExtensionAbilityInfo> abilityInfo;
    res = VerifyEnableAdminAbility(admin, type, userId, isDebug, abilityInfo);
    if (FAILED(res)) {
        return res;
    }
    /* Get all request and registered permissions */
    std::vector<std::string> permissionList;
    if (FAILED(GetPermissionChecker()->GetAllPermissionsByAdmin(admin.GetBundleName(), userId, permissionList))) {
        EDMLOGW("EnableAdmin: GetAllPermissionsByAdmin failed");
        return EdmReturnErrCode::COMPONENT_INVALID;
    }
    AdminInfo adminInfo = {.packageName_ = abilityInfo.at(0).bundleName, .className_ = abilityInfo.at(0).name,
        .entInfo_ = entInfo, .permission_ = permissionList, .adminType_ = type, .isDebug_ = isDebug,
        .enableSource_ = enableSource,
        .keepAlive_ = type == AdminType::BYOD && parameters.count(BYOD_KEEP_ALIVE_KEY) > 0 &&
            parameters.at(BYOD_KEEP_ALIVE_KEY) == "true"};
    int32_t saveUserId = type == AdminType::ENT || type == AdminType::NORMAL ? EdmConstants::DEFAULT_USER_ID : userId;
    if (FAILED(AdminManager::GetInstance()->SetAdminValue(saveUserId, adminInfo))) {
        return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
    }
    AfterEnableAdmin(admin, type, userId, enableSource);
    return ERR_OK;
}

int32_t EnterpriseDeviceMgrAbility::OnExtension(const std::string& extension,
    MessageParcel &data, MessageParcel &reply)
{
    EDMLOGI("OnExtension: %{public}s", extension.c_str());
#ifdef FEATURE_PC_ONLY
    if (extension == "backup") {
        return BackupExtensionHandler::GetInstance()->OnBackup(data, reply);
    }
    if (extension == "restore") {
        return RestoreExtensionHandler::GetInstance()->OnRestore(data, reply);
    }
#endif
    EDMLOGE("OnExtension: unsupported extension %{public}s", extension.c_str());
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
}

ErrCode EnterpriseDeviceMgrAbility::EnableAdminFromBackup(const AppExecFwk::ElementName &admin,
    const EntInfo &entInfo, AdminType adminType, int32_t userId, EnableSource enableSource, bool isDebug)
{
    EDMLOGI("EnableAdminFromBackup: %{public}s, type=%{public}d, userId=%{public}d",
        admin.GetBundleName().c_str(), static_cast<int32_t>(adminType), userId);
    ErrCode res = EnableAdminPreCheck(adminType, enableSource);
    if (FAILED(res)) {
        return res;
    }
    if (FAILED(VerifyEnableAdminCondition(admin, adminType, userId, isDebug))) {
        return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
    }
    std::vector<AppExecFwk::ExtensionAbilityInfo> abilityInfo;
    AAFwk::Want want;
    want.SetElement(admin);
    if (!GetBundleMgr()->QueryExtensionAbilityInfos(want, AppExecFwk::ExtensionAbilityType::ENTERPRISE_ADMIN,
        AppExecFwk::ExtensionAbilityInfoFlag::GET_EXTENSION_INFO_WITH_PERMISSION, userId, abilityInfo) ||
        abilityInfo.empty()) {
        EDMLOGW("EnableAdminFromBackup: QueryExtensionAbilityInfos failed");
        return EdmReturnErrCode::COMPONENT_INVALID;
    }
    std::vector<std::string> permissionList;
    if (FAILED(GetPermissionChecker()->GetAllPermissionsByAdmin(admin.GetBundleName(), userId, permissionList))) {
        EDMLOGW("EnableAdminFromBackup: GetAllPermissionsByAdmin failed");
        return EdmReturnErrCode::COMPONENT_INVALID;
    }
    int32_t saveUserId = adminType == AdminType::ENT || adminType == AdminType::NORMAL
        ? EdmConstants::DEFAULT_USER_ID : userId;
    if (adminType == AdminType::ENT && FAILED(RemoveAdminPolicy(admin.GetBundleName(), saveUserId))) {
        EDMLOGE("EnableAdminFromBackup: remove residual policy failed, %{public}s", admin.GetBundleName().c_str());
        return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
    }
    AdminInfo adminInfo = {.packageName_ = abilityInfo.at(0).bundleName, .className_ = abilityInfo.at(0).name,
        .entInfo_ = entInfo, .permission_ = permissionList, .adminType_ = adminType, .isDebug_ = isDebug,
        .enableSource_ = enableSource};
    if (FAILED(AdminManager::GetInstance()->SetAdminValue(saveUserId, adminInfo))) {
        return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
    }
    AfterEnableAdmin(admin, adminType, userId, enableSource);
    return ERR_OK;
}


ErrCode EnterpriseDeviceMgrAbility::EnableAdmin(
    const AppExecFwk::ElementName &admin, const EntInfo &entInfo, AdminType type, int32_t userId,
    EnableSource enableSource, const std::unordered_map<std::string, std::string> &parameters)
{
    ErrCode ret = EnableAdminWithPermission(admin, entInfo, type, userId,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN, enableSource, parameters);
    if (FAILED(ret)) {
        DelayUnloadManager::GetInstance()->TryStartDelayUnload();
    }
    return ret;
}

ErrCode EnterpriseDeviceMgrAbility::CheckEnableDeviceAdmin(const AppExecFwk::ElementName &admin)
{
    int32_t adminCount = AdminManager::GetInstance()->GetSuperDeviceAdminAndDeviceAdminCount();
    if (adminCount >= MAX_SDA_AND_DA_COUNT) {
        EDMLOGE("EnterpriseDeviceMgrAbility::EnableDeviceAdmin Exceeded maximum admin count");
        return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
    }

    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_DEVICE_ADMIN)) {
        EDMLOGW("EnterpriseDeviceMgrAbility::EnableDeviceAdmin check permission failed");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }

    std::vector<AppExecFwk::ExtensionAbilityInfo> abilityInfo;
    AAFwk::Want want;
    want.SetElement(admin);
    int32_t userId = GetCurrentUserId();
    if (!GetBundleMgr()->QueryExtensionAbilityInfos(want, AppExecFwk::ExtensionAbilityType::ENTERPRISE_ADMIN,
        AppExecFwk::ExtensionAbilityInfoFlag::GET_EXTENSION_INFO_WITH_PERMISSION,
        userId, abilityInfo) || abilityInfo.empty()) {
        EDMLOGW("EnableDeviceAdmin: QueryExtensionAbilityInfos failed");
        return EdmReturnErrCode::COMPONENT_INVALID;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::EnableDeviceAdmin(const AppExecFwk::ElementName &admin)
{
    EDMLOGD("EnterpriseDeviceMgrAbility::EnableDeviceAdmin");
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    std::string callingBundleName = GetPermissionChecker()->GetHapTokenBundleName(tokenId);
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    std::shared_ptr<Admin> superAdmin = AdminManager::GetInstance()->GetAdminByPkgName(callingBundleName,
        EdmConstants::DEFAULT_USER_ID);
    if (superAdmin == nullptr) {
        EDMLOGE("EnableDeviceAdmin: the admin is not a super admin.");
        DelayUnloadManager::GetInstance()->TryStartDelayUnload();
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!superAdmin->HasPermissionToCallServiceCode(EdmInterfaceCode::ENABLE_DEVICE_ADMIN)) {
        EDMLOGE("EnableDeviceAdmin the admin has no permission.");
        DelayUnloadManager::GetInstance()->TryStartDelayUnload();
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    ErrCode ret = CheckEnableDeviceAdmin(admin);
    if (FAILED(ret)) {
        DelayUnloadManager::GetInstance()->TryStartDelayUnload();
        return ret;
    }
    std::shared_ptr<Admin> existAdmin = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(),
        EdmConstants::DEFAULT_USER_ID);
    if (existAdmin != nullptr) {
        if (existAdmin->adminInfo_.adminType_ == AdminType::NORMAL) {
            EDMLOGI("EnableDeviceAdmin the device admin has exist.");
            return ERR_OK;
        } else {
            EDMLOGE("EnableDeviceAdmin the admin has exist but is not a device admin.");
            DelayUnloadManager::GetInstance()->TryStartDelayUnload();
            return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
        }
    }

    /* Get all request and registered permissions */
    std::vector<std::string> permissionList;
    GetPermissionChecker()->GetAllPermissionsByAdmin(admin.GetBundleName(),
        EdmConstants::DEFAULT_USER_ID, permissionList);
    AdminInfo adminInfo = {.packageName_ = admin.GetBundleName(), .className_ = admin.GetAbilityName(),
        .permission_ = permissionList, .adminType_ = AdminType::NORMAL, .isDebug_ = superAdmin->adminInfo_.isDebug_,
        .enableSource_ = EnableSource::SUPER_ADMIN};
    if (FAILED(AdminManager::GetInstance()->SetAdminValue(EdmConstants::DEFAULT_USER_ID, adminInfo))) {
        DelayUnloadManager::GetInstance()->TryStartDelayUnload();
        return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
    }
    int32_t userId = GetCurrentUserId();
    AfterEnableAdmin(admin, AdminType::NORMAL, userId, EnableSource::SUPER_ADMIN);
    return ERR_OK;
}

void EnterpriseDeviceMgrAbility::AfterEnableAdmin(const AppExecFwk::ElementName &admin, AdminType type, int32_t userId,
    EnableSource enableSource)
{
#if defined(FEATURE_PC_ONLY) && defined(LOG_SERVICE_PLUGIN_EDM_ENABLE)
    std::vector<AppExecFwk::ExtensionAbilityInfo> abilityInfo;
    int32_t installUserId = userId;
    int32_t u1 = 1;
    AAFwk::Want want;
    want.SetElement(admin);
    if (GetBundleMgr()->QueryExtensionAbilityInfos(want, AppExecFwk::ExtensionAbilityType::ENTERPRISE_ADMIN,
        AppExecFwk::ExtensionAbilityInfoFlag::GET_EXTENSION_INFO_WITH_PERMISSION, u1, abilityInfo)) {
        if (!abilityInfo.empty()) {
            EDMLOGI("EnableAdmin: ability in u1");
            installUserId = u1;
        }
    }
    CreateLogDirIfNeed(EDM_LOG_PATH + "/" + std::to_string(installUserId) + "/" + admin.GetBundleName());
#endif
    HandleEdmEnabled();
    EDMLOGI("EnableAdmin suc.:%{public}s type:%{public}d", admin.GetBundleName().c_str(), static_cast<uint32_t>(type));
    OnAdminEnabled(admin.GetBundleName(), admin.GetAbilityName(), IEnterpriseAdmin::COMMAND_ON_ADMIN_ENABLED, userId);
    std::shared_ptr<Admin> superAdmin = AdminManager::GetInstance()->GetSuperAdmin();
    if (superAdmin != nullptr && type == AdminType::NORMAL) {
        OnAdminEnabled(superAdmin->adminInfo_, IEnterpriseAdmin::COMMAND_ON_DEVICE_ADMIN_ENABLED, userId,
            admin.GetBundleName());
    }
    EdmDataAbilityUtils::UpdateSettingsData(KEY_EDM_DISPLAY, "true");
    std::shared_ptr<Admin> deviceAdmin = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(), userId);
    if (deviceAdmin && deviceAdmin->IsDisallowedUninstall()) {
        if (deviceAdmin->IsAllowedAcrossAccountSetPolicy()) {
            AddDisallowUninstallApp(admin.GetBundleName());
        } else {
            AddDisallowUninstallAppForAccount(admin.GetBundleName(), userId);
        }
    }
    EDMLOGD("ReportEdmEventManagerAdmin EnableAdmin");
    HiSysEventAdapter::ReportEdmEventManagerAdmin(admin.GetBundleName().c_str(),
        static_cast<int32_t>(AdminAction::ENABLE), static_cast<int32_t>(type), "",
        static_cast<int32_t>(enableSource));
#ifdef FEATURE_PHONE_PAD_ONLY
    if (type == AdminType::BYOD && deviceAdmin != nullptr && deviceAdmin->adminInfo_.keepAlive_) {
        EdmEventData eventData;
        eventData.eventId.code = static_cast<uint32_t>(ManagedEvent::BMS_READY);
        PluginManager::GetInstance()->DispatchPluginEvent(EdmInterfaceCode::MANAGE_FREEZE_EXEMPTED_APPS,
            eventData, false, false);
    }
#endif
}

ErrCode EnterpriseDeviceMgrAbility::RemoveAdminAndAdminPolicy(const std::string &adminName, int32_t userId,
    AdminType adminType)
{
    EDMLOGD("RemoveAdminAndAdminPolicy:admin: %{public}s.", adminName.c_str());
#ifdef FEATURE_PHONE_PAD_ONLY
    SystemTimerManager::GetInstance()->OnAdminRemove(adminName);
#endif
    ErrCode removeAdminPolicyRet = RemoveAdminPolicy(adminName, userId);
    if (FAILED(removeAdminPolicyRet)) {
        EDMLOGE("Remove admin %{public}s policy fail.", adminName.c_str());
        return removeAdminPolicyRet;
    }

    ErrCode removeAdminRet = RemoveAdmin(adminName, userId, adminType);
    if (FAILED(removeAdminRet)) {
        EDMLOGE("Remove admin %{public}s fail.", adminName.c_str());
        return removeAdminRet;
    }
#ifdef FEATURE_PHONE_PAD_ONLY
    auto notifyManager = SensitiveCallNotifyManager::GetInstance();
    if (notifyManager != nullptr) {
        notifyManager->ClearByAdmin(adminName, userId);
    } else {
        EDMLOGE("RemoveAdminAndAdminPolicy: SensitiveCallNotifyManager instance is null, skip ClearByAdmin.");
    }
    AppServiceConnectionManager::GetInstance().OnAdminRemoved(adminName);
#endif
    if (!AdminManager::GetInstance()->IsSuperAdminExist()) {
        ClearEnterpriseDisplayInfo();
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::RemoveAdmin(const std::string &adminName, int32_t userId, AdminType adminType)
{
    auto ret = AdminManager::GetInstance()->DeleteAdmin(adminName, userId, adminType);
    if (ret != ERR_OK && ret != ERR_EDM_UNKNOWN_ADMIN) {
        return ERR_EDM_DEL_ADMIN_FAILED;
    }
    adminConnectMap_.erase(adminName);
#ifdef FEATURE_PHONE_PAD_ONLY
    if (adminType == AdminType::BYOD) {
        EdmEventData eventData;
        eventData.eventId.code = static_cast<uint32_t>(ManagedEvent::BMS_READY);
        PluginManager::GetInstance()->DispatchPluginEvent(EdmInterfaceCode::MANAGE_FREEZE_EXEMPTED_APPS,
            eventData, false, false);
    }
#endif
    MdmEventRelayer::GetInstance().OnAdminRemoved(adminName, userId);
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::RemoveAdminPolicy(const std::string &adminName, int32_t userId)
{
    if (!policyMgr_) {
        EDMLOGE("RemoveAdminPolicy: policyMgr_ is not initialized");
        return ERR_EDM_DEL_ADMIN_FAILED;
    }
    std::unordered_map<std::string, std::string> policyItems;
    policyMgr_->GetAllPolicyByAdmin(adminName, policyItems, userId);
    for (const auto &policyItem : policyItems) {
        std::string policyItemName = policyItem.first;
        std::string policyItemValue = policyItem.second;
        EDMLOGD("RemoveAdminPolicy:policyName:%{public}s", policyItemName.c_str());
        if (FAILED(PluginManager::GetInstance()->RemoveAdminItem(adminName, policyItemName, policyItemValue, userId))) {
            return ERR_EDM_DEL_ADMIN_FAILED;
        }
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::RemoveSubSuperAdminAndAdminPolicy(const std::string &bundleName,
    AdminType adminType)
{
    std::vector<int32_t> userIds;
    policyMgr_->GetPolicyUserIds(userIds);
    return RemoveSubOrSuperAdminAndAdminPolicy(bundleName, userIds, adminType);
}

ErrCode EnterpriseDeviceMgrAbility::RemoveSuperAdminAndAdminPolicy(const std::string &bundleName)
{
    std::vector<int32_t> userIds;
    policyMgr_->GetPolicyUserIds(userIds);
    // remove sub-super admin
    std::vector<std::string> subAdmins;
    AdminManager::GetInstance()->GetSubSuperAdminsByParentName(bundleName, subAdmins);
    for (auto const &subAdminName : subAdmins) {
        if (RemoveSubOrSuperAdminAndAdminPolicy(subAdminName, userIds, AdminType::SUB_SUPER_ADMIN) != ERR_OK) {
            return ERR_EDM_DEL_ADMIN_FAILED;
        }
    }
    // remove super admin on other userid
    return RemoveSubOrSuperAdminAndAdminPolicy(bundleName, userIds, AdminType::ENT);
}

ErrCode EnterpriseDeviceMgrAbility::RemoveSubOrSuperAdminAndAdminPolicy(const std::string &bundleName,
    const std::vector<int32_t> &nonDefaultUserIds, AdminType adminType)
{
    // remove super admin on other userid
    for (auto const &userId : nonDefaultUserIds) {
        if (RemoveAdminAndAdminPolicy(bundleName, userId, adminType) != ERR_OK) {
            return ERR_EDM_DEL_ADMIN_FAILED;
        }
    }
    // remove super admin default userid
    return RemoveAdminAndAdminPolicy(bundleName, EdmConstants::DEFAULT_USER_ID, adminType);
}

ErrCode EnterpriseDeviceMgrAbility::DisableAdmin(const AppExecFwk::ElementName &admin, int32_t userId)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::DisableAdmin");
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    std::shared_ptr<Admin> deviceAdmin = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(), userId);
    if (deviceAdmin == nullptr) {
        EDMLOGE("DisableAdmin: %{public}s is not activated", admin.GetBundleName().c_str());
        return EdmReturnErrCode::DISABLE_ADMIN_FAILED;
    }
    auto ret = CheckDisableAdmin(deviceAdmin, deviceAdmin->GetAdminType());
    if (FAILED(ret)) {
        return ret;
    }
    if (deviceAdmin->IsAllowedAcrossAccountSetPolicy()) {
        userId = EdmConstants::DEFAULT_USER_ID;
    }
    return DoDisableAdmin(deviceAdmin, userId, deviceAdmin->GetAdminType());
}

ErrCode EnterpriseDeviceMgrAbility::DisableSuperAdmin(const std::string &bundleName)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::DisableSuperAdmin bundle name = %{public}s", bundleName.c_str());
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    return DoDisableAdmin(bundleName, EdmConstants::DEFAULT_USER_ID, AdminType::ENT);
}

// LCOV_EXCL_START
ErrCode EnterpriseDeviceMgrAbility::CheckDisableAdmin(std::shared_ptr<Admin> admin, AdminType adminType)
{
    bool isDebug = GetPermissionChecker()->CheckIsDebug();
    if (isDebug) {
        if (!admin->adminInfo_.isDebug_) {
            EDMLOGE("CheckDisableAdmin shell command can only remove debug super admin.");
            return EdmReturnErrCode::DISABLE_ADMIN_FAILED;
        }
        return ERR_OK;
    }
    if (admin->adminInfo_.adminType_ != adminType) {
        EDMLOGW("DoDisableAdmin: only remove the certain admin.");
        return EdmReturnErrCode::DISABLE_ADMIN_FAILED;
    }
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    std::string requiredPermission = EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN;
    if (GetPermissionChecker()->VerifyCallingPermission(tokenId, requiredPermission)) {
        return ERR_OK;
    }
    if (GetPermissionChecker()->GetHapTokenBundleName(tokenId) != admin->adminInfo_.packageName_) {
        EDMLOGW("CheckDisableAdmin can only disable self.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    requiredPermission = admin->GetDisableSelfPermission();
    if (requiredPermission == EdmPermission::PERMISSION_DENIED) {
        EDMLOGE("CheckDisableAdmin this admin does not disable self.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId, requiredPermission)) {
        EDMLOGE("CheckDisableAdmin VerifyCallingPermission failed.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

// non-thread-safe function
ErrCode EnterpriseDeviceMgrAbility::DoDisableAdmin(const std::string &bundleName, int32_t userId, AdminType adminType)
{
    std::shared_ptr<Admin> deviceAdmin = AdminManager::GetInstance()->GetAdminByPkgName(bundleName, userId);
    if (deviceAdmin == nullptr) {
        EDMLOGE("DisableAdmin: %{public}s is not activated", bundleName.c_str());
        return EdmReturnErrCode::DISABLE_ADMIN_FAILED;
    }
    auto ret = CheckDisableAdmin(deviceAdmin, adminType);
    if (FAILED(ret)) {
        return ret;
    }
    if (deviceAdmin->IsAllowedAcrossAccountSetPolicy()) {
        return DoDisableAdmin(deviceAdmin, EdmConstants::DEFAULT_USER_ID, adminType);
    }
    return DoDisableAdmin(deviceAdmin, userId, adminType);
}

// LCOV_EXCL_START
void EnterpriseDeviceMgrAbility::OnAdminDisabled(std::shared_ptr<Admin> admin, int32_t userId, AdminType adminType)
{
    OnAdminEnabled(admin->adminInfo_.packageName_, admin->adminInfo_.className_,
        IEnterpriseAdmin::COMMAND_ON_ADMIN_DISABLED, userId);
    auto superAdmin = AdminManager::GetInstance()->GetSuperAdmin();
    if (superAdmin != nullptr && adminType == AdminType::NORMAL) {
        OnAdminEnabled(superAdmin->adminInfo_, IEnterpriseAdmin::COMMAND_ON_DEVICE_ADMIN_DISABLED,
            userId, admin->adminInfo_.packageName_);
    }
#ifndef FEATURE_PC_ONLY
    if (!admin->adminInfo_.isDebug_ &&
        admin->adminInfo_.enableSource_ == EnableSource::DEPLOY &&
        !GetPermissionChecker()->CheckIsNativeCall()) {
        ExtInfoManager::GetInstance()->NotifyAdminDisabled(
            static_cast<int32_t>(admin->adminInfo_.adminType_),
            admin->adminInfo_.packageName_);
    }
#endif
}

ErrCode EnterpriseDeviceMgrAbility::DoDisableAdmin(std::shared_ptr<Admin> admin, int32_t userId, AdminType adminType)
{
    if (admin->IsSuperAdmin() && FAILED(RemoveSuperAdminAndAdminPolicy(admin->adminInfo_.packageName_))) {
        EDMLOGW("DoDisableAdmin: remove admin failed.");
        return EdmReturnErrCode::DISABLE_ADMIN_FAILED;
    }
    if (!admin->IsSuperAdmin() && admin->IsAllowedAcrossAccountSetPolicy() &&
        FAILED(RemoveSubSuperAdminAndAdminPolicy(admin->adminInfo_.packageName_, adminType))) {
        EDMLOGW("DoDisableAdmin: remove admin failed.");
        return EdmReturnErrCode::DISABLE_ADMIN_FAILED;
    }
    if (!admin->IsAllowedAcrossAccountSetPolicy() &&
        FAILED(RemoveAdminAndAdminPolicy(admin->adminInfo_.packageName_, userId, adminType))) {
        EDMLOGW("DoDisableAdmin: disable normal or byod admin failed.");
        return EdmReturnErrCode::DISABLE_ADMIN_FAILED;
    }
    if (!AdminManager::GetInstance()->IsAdminExist()) {
        system::SetParameter(PARAM_EDM_ENABLE, "false");
        NotifyAdminEnabled(false);
        DelayUnloadManager::GetInstance()->TryStartDelayUnload();
        EdmDataAbilityUtils::UpdateSettingsData(KEY_EDM_DISPLAY, "false");
    }
    OnAdminDisabled(admin, userId, adminType);
    if (admin->IsDisallowedUninstall()) {
        if (admin->IsAllowedAcrossAccountSetPolicy()) {
            DelDisallowUninstallApp(admin->adminInfo_.packageName_);
        } else {
            DelDisallowUninstallAppForAccount(admin->adminInfo_.packageName_, userId);
        }
    }
#if defined(FEATURE_PC_ONLY) && defined(LOG_SERVICE_PLUGIN_EDM_ENABLE)
    DeleteLogDirIfNeed(admin->adminInfo_.packageName_);
#endif
    EDMLOGD("ReportEdmEventManagerAdmin DisableAdmin");
    HiSysEventAdapter::ReportEdmEventManagerAdmin(admin->adminInfo_.packageName_.c_str(),
        static_cast<int32_t>(AdminAction::DISABLE), static_cast<int32_t>(adminType));
    return ERR_OK;
}
// LCOV_EXCL_STOP

ErrCode EnterpriseDeviceMgrAbility::IsSuperAdmin(const std::string &bundleName, bool &isSuper)
{
    isSuper = AdminManager::GetInstance()->IsSuperAdmin(bundleName);
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::IsSelfSuperAdmin(bool &isSuper)
{
    isSuper = false;
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    std::string callingBundleName = GetPermissionChecker()->GetHapTokenBundleName(tokenId);
    isSuper = AdminManager::GetInstance()->IsSuperAdmin(callingBundleName);
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::IsFeatureSupported(int32_t feature, bool &supported)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::IsFeatureSupported feature %{public}d", feature);
    supported = std::find(FEATURE_SUPPORTED_LIST.begin(), FEATURE_SUPPORTED_LIST.end(), feature)
        != FEATURE_SUPPORTED_LIST.end();
    if (!supported) {
        return false;
    }
    if (feature == static_cast<int32_t>(ManagedFeature::X_KEY)) {
        std::string deviceType = system::GetParameter(PARAM_QUICKACCESS_FUNCTION_TYPE,
            DEFAULT_QUICKACCESS_FUNCTION_TYPE);
        supported = (deviceType != DEFAULT_QUICKACCESS_FUNCTION_TYPE);
    } else if (feature == static_cast<int32_t>(ManagedFeature::SUPER_PRIVACY)) {
        std::string deviceType = system::GetParameter(PARAM_SUPERPRIVACY_FEATUREENABLED,
            DEFAULT_QUICKACCESS_FUNCTION_TYPE);
        supported = (deviceType != DEFAULT_SUPERPRIVACY_FEATUREENABLED);
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::DisableDeviceAdmin(const AppExecFwk::ElementName &admin)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::DisableDeviceAdmin");
    std::shared_ptr<Admin> deviceAdmin = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(),
        EdmConstants::DEFAULT_USER_ID);
    if (deviceAdmin == nullptr) {
        EDMLOGE("DisableDeviceAdmin: %{public}s is not activated", admin.GetBundleName().c_str());
        return EdmReturnErrCode::DISABLE_ADMIN_FAILED;
    }
    ErrCode ret = CheckDisableDeviceAdmin(deviceAdmin);
    if (FAILED(ret)) {
        return ret;
    }
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    return DoDisableAdmin(deviceAdmin, EdmConstants::DEFAULT_USER_ID, AdminType::NORMAL);
}

ErrCode EnterpriseDeviceMgrAbility::CheckDisableDeviceAdmin(std::shared_ptr<Admin> deviceAdmin)
{
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    std::string callingBundleName = GetPermissionChecker()->GetHapTokenBundleName(tokenId);
    std::shared_ptr<Admin> superAdmin = AdminManager::GetInstance()->GetAdminByPkgName(callingBundleName,
        EdmConstants::DEFAULT_USER_ID);
    if (superAdmin == nullptr) {
        EDMLOGE("DisableDeviceAdmin the admin is not a super admin");
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!superAdmin->HasPermissionToCallServiceCode(EdmInterfaceCode::DISABLE_DEVICE_ADMIN)) {
        EDMLOGE("DisableDeviceAdmin: the admin has no permission");
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_DEVICE_ADMIN)) {
        EDMLOGE("CheckDisableDeviceAdmin: check permission failed");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    AdminType adminType = deviceAdmin->GetAdminType();
    if (adminType != AdminType::NORMAL) {
        EDMLOGE("CheckDisableDeviceAdmin: this admin is not device admin");
        return EdmReturnErrCode::DISABLE_ADMIN_FAILED;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::IsByodAdmin(const AppExecFwk::ElementName &admin, bool &isByod)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::IsByodAdmin calling.");
    isByod = false;
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId, EdmPermission::PERMISSION_GET_ADMINPROVISION_INFO)) {
        EDMLOGE("IsByodAdmin::VerifyCallingPermission check permission failed.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    Security::AccessToken::HapTokenInfo hapTokenInfo;
    std::string bundleName = admin.GetBundleName();
    if (FAILED(Security::AccessToken::AccessTokenKit::GetHapTokenInfo(tokenId, hapTokenInfo)) ||
        hapTokenInfo.bundleName != bundleName) {
        EDMLOGE("IsByodAdmin::calling bundleName is not input bundleName.");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    isByod = AdminManager::GetInstance()->IsByodAdmin(bundleName, GetCurrentUserId());
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::IsAdminEnabled(
    const AppExecFwk::ElementName &admin, int32_t userId, bool &isEnabled)
{
    std::shared_ptr<Admin> existAdmin = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(), userId);
    if (existAdmin != nullptr) {
        EDMLOGD("IsAdminEnabled: get admin successed");
        isEnabled = true;
    } else {
        isEnabled = false;
    }
    return ERR_OK;
}

int32_t EnterpriseDeviceMgrAbility::GetCurrentUserId()
{
    std::vector<int32_t> ids;
    ErrCode ret = GetOsAccountMgr()->QueryActiveOsAccountIds(ids);
    if (FAILED(ret) || ids.empty()) {
        EDMLOGE("EnterpriseDeviceMgrAbility GetCurrentUserId failed");
        return -1;
    }
    EDMLOGD("EnterpriseDeviceMgrAbility GetCurrentUserId");
    return (ids.at(0));
}

ErrCode EnterpriseDeviceMgrAbility::HandleDevicePolicy(uint32_t code, AppExecFwk::ElementName &admin,
    MessageParcel &data, MessageParcel &reply, int32_t userId)
{
    std::string policyName = PluginManager::GetInstance()->GetPolicyName(code);
    if (policyName.empty()) {
        EDMLOGW("HandleDevicePolicy: get plugin failed, code:%{public}d", code);
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
#ifndef EDM_FUZZ_TEST
    bool isUserExist = false;
    GetOsAccountMgr()->IsOsAccountExists(userId, isUserExist);
    std::string permissionTag = data.ReadString();
    if (!isUserExist && permissionTag == EdmConstants::PERMISSION_TAG_VERSION_23) {
        EDMLOGE("HandleDevicePolicy: user %{public}d not exist", userId);
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    if (!isUserExist) {
        EDMLOGE("HandleDevicePolicy: user %{public}d not exist", userId);
        return EdmReturnErrCode::PARAM_ERROR;
    }
    ErrCode systemCalling = GetPermissionChecker()->CheckSystemCalling(
        PluginManager::GetInstance()->GetPluginType(code, FuncOperateType::SET), "");
    if (FAILED(systemCalling)) {
        return systemCalling;
    }
    EDMLOGI("HandleDevicePolicy: HandleDevicePolicy");
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    // 若PERMISSION_MANAGE_EDM_POLICY权限校验通过则直接进行业务处理；
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId, EdmPermission::PERMISSION_MANAGE_EDM_POLICY)) {
        std::shared_lock<std::shared_mutex> autoLock(adminLock_);
        std::shared_ptr<Admin> deviceAdmin = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(),
            GetCurrentUserId());
        if (deviceAdmin == nullptr) {
            EDMLOGE("HandleDevicePolicy: %{public}s is not activated", admin.GetBundleName().c_str());
            return EdmReturnErrCode::ADMIN_INACTIVE;
        }
        int uid = IPCSkeleton::GetCallingUid();
        if (uid != EdmConstants::EDM_UID) {
            std::string setPermission = PluginManager::GetInstance()->GetPermission(code, FuncOperateType::SET,
                GetPermissionChecker()->AdminTypeToPermissionType(deviceAdmin->GetAdminType()), permissionTag);
            EDMLOGD("HandleDevicePolicy: HandleDevicePolicy GetPermission = %{public}s", setPermission.c_str());
            ErrCode checkAdminPermission = GetPermissionChecker()->CheckHandlePolicyPermission(FuncOperateType::SET,
                deviceAdmin, policyName, setPermission, userId);
            if (FAILED(checkAdminPermission)) {
                return checkAdminPermission;
            }
        }
    }
#endif
    ErrCode ret = PluginManager::GetInstance()->UpdateDevicePolicy(code, admin.GetBundleName(), data, reply, userId);
    std::string enterpriseConfigEnable = system::GetParameter(PARAM_EDM_ENTERPRISE_CONFIG_ENABLE, "false");
    if (ret == ERR_OK && enterpriseConfigEnable == "false") {
        EDMLOGD("HandleDevicePolicy success, set PARAM_EDM_ENTERPRISE_CONFIG_ENABLE true.");
        system::SetParameter(PARAM_EDM_ENTERPRISE_CONFIG_ENABLE, "true");
    }
    ReportInfo info = ReportInfo(FuncCodeUtils::GetOperateType(code), policyName, std::to_string(ret));
    SecurityReport::ReportSecurityInfo(admin.GetBundleName(), admin.GetAbilityName(), info, false);
    return ret;
}

ErrCode EnterpriseDeviceMgrAbility::HandleDevicePolicyNew(uint32_t code, MessageParcel &data,
    MessageParcel &reply, int32_t userId)
{
#ifdef FEATURE_PHONE_PAD_ONLY
    if (IsSystemTimerFuncCode(code)) {
        return HandleSystemTimerPolicyNew(code, data, reply, userId);
    }
#endif
    std::string policyName = PluginManager::GetInstance()->GetPolicyName(code);
    if (policyName.empty()) {
        EDMLOGW("HandleDevicePolicyNew: get plugin failed, code:%{public}d", code);
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    std::string bundleName;
    int uid = IPCSkeleton::GetCallingUid();
    GetBundleMgr()->GetNameForUid(uid, bundleName);
    EDMLOGI("HandleDevicePolicyNew: policyName=%{public}s, bundleName=%{public}s", policyName.c_str(),
        bundleName.c_str());
#ifndef EDM_FUZZ_TEST
    bool isUserExist = false;
    GetOsAccountMgr()->IsOsAccountExists(userId, isUserExist);
    if (!isUserExist) {
        EDMLOGE("HandleDevicePolicyNew: user %{public}d not exist", userId);
        return EdmReturnErrCode::UID_INVALID;
    }
    ErrCode systemCalling = GetPermissionChecker()->CheckSystemCalling(
        PluginManager::GetInstance()->GetPluginType(code, FuncOperateType::SET), "");
    if (FAILED(systemCalling)) {
        return systemCalling;
    }
    ErrCode permissionRet = CheckHandleDevicePolicyNewPermission(code, bundleName, policyName, userId);
    if (FAILED(permissionRet)) {
        return permissionRet;
    }
#endif
    ErrCode ret = PluginManager::GetInstance()->UpdateDevicePolicy(code, bundleName, data, reply, userId);
    std::string enterpriseConfigEnable = system::GetParameter(PARAM_EDM_ENTERPRISE_CONFIG_ENABLE, "false");
    if (ret == ERR_OK && enterpriseConfigEnable == "false") {
        system::SetParameter(PARAM_EDM_ENTERPRISE_CONFIG_ENABLE, "true");
    }
    ReportInfo info = ReportInfo(FuncCodeUtils::GetOperateType(code), policyName, std::to_string(ret));
    SecurityReport::ReportSecurityInfo(bundleName, WITHOUT_PERMISSION_TAG, info, false);
    return ret;
}

ErrCode EnterpriseDeviceMgrAbility::CheckHandleDevicePolicyNewPermission(uint32_t code,
    const std::string &bundleName, const std::string &policyName, int32_t userId)
{
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (GetPermissionChecker()->VerifyCallingPermission(tokenId, EdmPermission::PERMISSION_MANAGE_EDM_POLICY)) {
        return ERR_OK;
    }
    std::shared_lock<std::shared_mutex> autoLock(adminLock_);
    std::shared_ptr<Admin> deviceAdmin = AdminManager::GetInstance()->GetAdminByPkgName(bundleName,
        GetCurrentUserId());
    if (deviceAdmin == nullptr) {
        EDMLOGE("CheckHandleDevicePolicyNewPermission: %{public}s is not activated", bundleName.c_str());
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    int uid = IPCSkeleton::GetCallingUid();
    if (uid == EdmConstants::EDM_UID) {
        return ERR_OK;
    }
    std::string setPermission = PluginManager::GetInstance()->GetPermission(code, FuncOperateType::SET,
        GetPermissionChecker()->AdminTypeToPermissionType(deviceAdmin->GetAdminType()),
        EdmConstants::PERMISSION_TAG_VERSION_12);
    EDMLOGD("CheckHandleDevicePolicyNewPermission: GetPermission = %{public}s", setPermission.c_str());
    ErrCode checkAdminPermission = GetPermissionChecker()->CheckHandlePolicyPermission(FuncOperateType::SET,
        deviceAdmin, policyName, setPermission, userId);
    if (FAILED(checkAdminPermission)) {
        return checkAdminPermission;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::GetDevicePolicy(uint32_t code, MessageParcel &data, MessageParcel &reply,
    int32_t userId, int32_t hasUserId)
{
    std::string permissionTag = data.ReadString();
    if (hasUserId != 0) {
        bool isUserExist = false;
        GetOsAccountMgr()->IsOsAccountExists(userId, isUserExist);
        if (!isUserExist && permissionTag == EdmConstants::PERMISSION_TAG_VERSION_23) {
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
        if (!isUserExist) {
            EDMLOGW("GetDevicePolicy: IsOsAccountExists failed");
            return EdmReturnErrCode::PARAM_ERROR;
        }
    }

    ErrCode errCode = PluginPolicyReader::GetInstance()->GetPolicyByCode(policyMgr_, code, data, reply, userId,
        permissionTag);
    if (errCode == EdmReturnErrCode::INTERFACE_UNSUPPORTED) {
        EDMLOGW("GetDevicePolicy: GetPolicyByCode INTERFACE_UNSUPPORTED");
        return errCode;
    }
    if (errCode == ERR_CANNOT_FIND_QUERY_FAILED) {
        return GetDevicePolicyFromPlugin(code, data, reply, userId, permissionTag);
    }
    EDMLOGI("policy query get finished");
    return errCode;
}

#ifndef FEATURE_PC_ONLY
// Best-effort sensitive-call notification hook for policy query. Extracted from
// GetDevicePolicyNew to keep nesting depth within limits; uses early returns.
void EnterpriseDeviceMgrAbility::NotifySensitivePolicyQuery(uint32_t code)
{
    int uid = IPCSkeleton::GetCallingUid();
    std::string bundleName;
    if (GetBundleMgr()->GetNameForUid(uid, bundleName) != ERR_OK || bundleName.empty()) {
        return;
    }
    auto sensitiveId = SensitiveApiWhitelist::MakePolicyId(FuncCodeUtils::GetPolicyCode(code));
    if (!SensitiveApiWhitelist::IsSensitive(sensitiveId)) {
        return;
    }
    auto notifyManager = SensitiveCallNotifyManager::GetInstance();
    if (notifyManager == nullptr) {
        EDMLOGE("NotifySensitivePolicyQuery: SensitiveCallNotifyManager instance is null, skip notify.");
        return;
    }
    notifyManager->CheckAndNotify(sensitiveId, bundleName);
}
#endif

ErrCode EnterpriseDeviceMgrAbility::GetDevicePolicyNew(uint32_t code, MessageParcel &data, MessageParcel &reply,
    int32_t userId)
{
    bool isUserExist = false;
    GetOsAccountMgr()->IsOsAccountExists(userId, isUserExist);
    if (!isUserExist) {
        EDMLOGW("GetDevicePolicyNew: IsOsAccountExists failed");
        return EdmReturnErrCode::UID_INVALID;
    }
    int32_t queryPolicy = static_cast<int32_t>(QueryPolicy::SELF);
    data.ReadInt32(queryPolicy);
    ErrCode errCode = PluginPolicyReader::GetInstance()->GetPolicyByCodeNew(policyMgr_, code, data, reply, userId,
        queryPolicy);
    if (errCode == EdmReturnErrCode::INTERFACE_UNSUPPORTED) {
        EDMLOGW("GetDevicePolicyNew: GetPolicyByCode INTERFACE_UNSUPPORTED");
        return errCode;
    }
    if (errCode == ERR_CANNOT_FIND_QUERY_FAILED) {
        errCode = GetDevicePolicyFromPluginNew(code, data, reply, userId, queryPolicy);
    }
#ifdef FEATURE_PHONE_PAD_ONLY
    if (errCode == ERR_OK) {
        NotifySensitivePolicyQuery(code);
    }
#endif
    EDMLOGI("policy query get finished");
    return errCode;
}

ErrCode EnterpriseDeviceMgrAbility::EnableSelfDeviceAdmin(const AppExecFwk::ElementName &admin,
    const std::string &credential)
{
#if defined(FEATURE_PC_ONLY)
    EDMLOGI("EnterpriseDeviceMgrAbility::EnableSelfDeviceAdmin calling.");
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId,
        EdmPermission::PERMISSION_ENTERPRISE_ACTIVATE_DEVICE_ADMIN)) {
        EDMLOGE("EnableSelfDeviceAdmin::VerifyCallingPermission check permission failed.");
        DelayUnloadManager::GetInstance()->TryStartDelayUnload();
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    MessageParcel data;
    data.WriteString(admin.GetBundleName());
    data.WriteString(admin.GetAbilityName());
    data.WriteString(credential);
    MessageParcel reply;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::ENABLE_SELF_DEVICE_ADMIN);
    ErrCode ret = PluginManager::GetInstance()->UpdateDevicePolicy(funcCode, admin.GetBundleName(),
        data, reply, EdmConstants::DEFAULT_USER_ID);
    if (ret == ERR_OK) {
        EDMLOGI("EnterpriseDeviceMgrAbility::EnableSelfDeviceAdmin success, start to notification.");
        WantAgentInfo wantAgentInfo;
        NotificationInfo notificationInfo = {.title = EdmConstants::DEVICE_MANAGEMENT_TEXT,
            .body = EdmConstants::MANAGEMENT_NOTIFICATION_TIPS};
        EdmBundleManagerImpl bundleManager;
        std::string icon = bundleManager.GetIconByBundleName(admin.GetBundleName());
        IconInfo iconInfo = {.icon = icon, .xAxis = ICON_AXIS, .yAxis = ICON_AXIS};
        NotificationManager notificationManager;
        notificationManager.SendSystemNotification(notificationInfo, iconInfo, wantAgentInfo);
    } else {
        DelayUnloadManager::GetInstance()->TryStartDelayUnload();
    }
    return ret;
#else
    EDMLOGW("EnterpriseDeviceMgrAbility::EnableSelfDeviceAdmin Unsupported Capabilities.");
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
#endif
}

ErrCode EnterpriseDeviceMgrAbility::UninstallSelf()
{
    EDMLOGI("EnterpriseDeviceMgrAbility::UninstallSelf");
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    Security::AccessToken::HapTokenInfo hapTokenInfo;
    if (FAILED(Security::AccessToken::AccessTokenKit::GetHapTokenInfo(tokenId, hapTokenInfo))) {
        EDMLOGE("UninstallSelf: GetHapTokenInfo failed.");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    const std::string bundleName = hapTokenInfo.bundleName;
    const int32_t userId = hapTokenInfo.userID;
    EDMLOGI("UninstallSelf: bundleName %{public}s, userId %{public}d, appIndex %{public}d.",
        bundleName.c_str(), userId, hapTokenInfo.instIndex);

    ErrCode ret = ERR_OK;
    {
        std::unique_lock<std::shared_mutex> autoLock(adminLock_);
        std::shared_ptr<Admin> admin = AdminManager::GetInstance()->GetAdminByPkgName(bundleName, userId);
        if (admin == nullptr) {
            EDMLOGE("UninstallSelf: %{public}s is not an activated admin.", bundleName.c_str());
            return EdmReturnErrCode::ADMIN_INACTIVE;
        }
        if (!GetPermissionChecker()->VerifyCallingPermission(tokenId,
            EdmPermission::PERMISSION_ENTERPRISE_DEACTIVATE_DEVICE_ADMIN)) {
            EDMLOGE("UninstallSelf: VerifyCallingPermission failed.");
            return EdmReturnErrCode::PERMISSION_DENIED;
        }
        if (!admin->HasPermissionToCallServiceCode(EdmInterfaceCode::UNINSTALL_SELF)) {
            EDMLOGE("UninstallSelf: the admin has no permission to call this service code.");
            return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
        }
        int32_t disableUserId = admin->IsAllowedAcrossAccountSetPolicy() ?
                EdmConstants::DEFAULT_USER_ID : userId;
        ret = DoDisableAdmin(admin, disableUserId, admin->GetAdminType());
        if (FAILED(ret)) {
            EDMLOGE("UninstallSelf: DoDisableAdmin failed, ret %{public}d.", ret);
            ret = EdmReturnErrCode::DISABLE_ADMIN_FAILED;
        }
    }

    ret = UninstallSelfByBundle(bundleName, AppExecFwk::Constants::ALL_USERID);
    EDMLOGI("UninstallSelfByBundle: ret %{public}d.", ret);
    return ret;
}

ErrCode EnterpriseDeviceMgrAbility::UninstallOnceByBundle(const std::string &bundleName, int32_t userId)
{
    sptr<UninstallSelfCallback> callback = new (std::nothrow) UninstallSelfCallback();
    if (callback == nullptr) {
        EDMLOGE("UninstallOnceByBundle: create UninstallSelfCallback failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    sptr<IRemoteObject> remoteObject = EdmSysManager::GetRemoteObjectOfSystemAbility(
        OHOS::BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    if (remoteObject == nullptr) {
        EDMLOGE("UninstallOnceByBundle: get BundleMgrService remote object failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    sptr<AppExecFwk::IBundleMgr> iBundleMgr = iface_cast<AppExecFwk::IBundleMgr>(remoteObject);
    if (iBundleMgr == nullptr) {
        EDMLOGE("UninstallOnceByBundle: iface_cast IBundleMgr failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    sptr<AppExecFwk::IBundleInstaller> installer = iBundleMgr->GetBundleInstaller();
    if (installer == nullptr || installer->AsObject() == nullptr) {
        EDMLOGE("UninstallOnceByBundle: get BundleInstaller failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    AppExecFwk::InstallParam installParam;
    installParam.userId = userId;
    if (!installer->Uninstall(bundleName, installParam, callback)) {
        EDMLOGE("UninstallOnceByBundle: bundleName:%{public}s uninstall failed", bundleName.c_str());
        return EdmReturnErrCode::UNINSTALL_SELF_FAILED;
    }
    int32_t resultCode = 0;
    std::string resultMsg;
    if (!callback->WaitFinished(resultCode, resultMsg)) {
        EDMLOGE("UninstallOnceByBundle: wait uninstall finished timeout, bundleName:%{public}s",
            bundleName.c_str());
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    if (resultCode == ERR_OK) {
        return ERR_OK;
    }
    if (resultCode == ERR_APPEXECFWK_UNINSTALL_SYSTEM_APP_ERROR) {
        EDMLOGE("UninstallOnceByBundle: uninstall system app failed, resultCode:%{public}d", resultCode);
        return EdmReturnErrCode::UNINSTALL_SELF_FAILED;
    }
    if (resultCode == ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_UNINSTALL ||
        resultCode == ERR_APPEXECFWK_UNINSTALL_STATE_NOT_ALLOW ||
        resultCode == ERR_APPEXECFWK_UNINSTALL_CONTROLLED ||
        resultCode == ERR_APPEXECFWK_UNINSTALL_DISPOSED_RULE_FAILED) {
        EDMLOGE("UninstallOnceByBundle: uninstall not allowed, resultCode:%{public}d", resultCode);
        return EdmReturnErrCode::UNINSTALL_SELF_FAILED;
    }
    EDMLOGE("UninstallOnceByBundle: uninstall failed, resultCode:%{public}d", resultCode);
    return EdmReturnErrCode::UNINSTALL_SELF_FAILED;
}

ErrCode EnterpriseDeviceMgrAbility::UninstallSelfByBundle(const std::string &bundleName, int32_t userId)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::UninstallSelfByBundle: %{public}s", bundleName.c_str());
    constexpr int32_t maxRetry = 1;
    ErrCode lastRet = EdmReturnErrCode::UNINSTALL_SELF_FAILED;
    for (int32_t i = 0; i <= maxRetry; ++i) {
        lastRet = UninstallOnceByBundle(bundleName, userId);
        if (lastRet == ERR_OK) {
            return ERR_OK;
        }
    }
    return lastRet;
}

ErrCode EnterpriseDeviceMgrAbility::GetDevicePolicyFromPlugin(uint32_t code, MessageParcel &data, MessageParcel &reply,
    int32_t userId, const std::string &permissionTag)
{
    std::string policyName = PluginManager::GetInstance()->GetPolicyName(code);
    if (policyName.empty()) {
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    ErrCode systemCallingCheck = GetPermissionChecker()->CheckSystemCalling(
        PluginManager::GetInstance()->GetPluginType(code, FuncOperateType::GET), permissionTag);
    if (FAILED(systemCallingCheck)) {
        return systemCallingCheck;
    }
    AppExecFwk::ElementName elementName;
    // has admin
    if (data.ReadInt32() == 0) {
            std::unique_ptr<AppExecFwk::ElementName> admin(data.ReadParcelable<AppExecFwk::ElementName>());
        if (!admin) {
            EDMLOGW("GetDevicePolicy: ReadParcelable failed");
            return EdmReturnErrCode::PARAM_ERROR;
        }
#ifndef EDM_FUZZ_TEST
        std::shared_lock<std::shared_mutex> autoLock(adminLock_);
        std::shared_ptr<Admin> deviceAdmin = AdminManager::GetInstance()->GetAdminByPkgName(admin->GetBundleName(),
            GetCurrentUserId());
        if (deviceAdmin == nullptr) {
            EDMLOGE("GetDevicePolicyFromPlugin: %{public}s is not activated", admin->GetBundleName().c_str());
            return EdmReturnErrCode::ADMIN_INACTIVE;
        }
        std::string getPermission = PluginManager::GetInstance()->GetPermission(code, FuncOperateType::GET,
            GetPermissionChecker()->AdminTypeToPermissionType(deviceAdmin->GetAdminType()), permissionTag);
        ErrCode ret = GetPermissionChecker()->CheckHandlePolicyPermission(FuncOperateType::GET,
            deviceAdmin, policyName, getPermission, userId);
        if (FAILED(ret)) {
            return ret;
        }
#endif
        elementName.SetBundleName(admin->GetBundleName());
        elementName.SetAbilityName(admin->GetAbilityName());
    } else {
        std::string getPermission = PluginManager::GetInstance()->GetPermission(code, FuncOperateType::GET,
            IPlugin::PermissionType::SUPER_DEVICE_ADMIN, permissionTag);
        std::string getPermissionByod = PluginManager::GetInstance()->GetPermission(code, FuncOperateType::GET,
            IPlugin::PermissionType::BYOD_DEVICE_ADMIN, permissionTag);
        if (!(PermissionChecker::GetInstance()->CheckElementNullPermission(code, getPermission) ||
            PermissionChecker::GetInstance()->CheckElementNullPermission(code, getPermissionByod))) {
            EDMLOGE("GetDevicePolicy: permission check failed");
            return EdmReturnErrCode::PERMISSION_DENIED;
        }
    }
    ErrCode getRet = PluginManager::GetInstance()->GetPolicy(code, elementName.GetBundleName(), data, reply, userId);
    ReportInfo info = ReportInfo(FuncCodeUtils::GetOperateType(code), policyName, std::to_string(getRet));
    SecurityReport::ReportSecurityInfo(elementName.GetBundleName(), elementName.GetAbilityName(), info, true);
    return getRet;
}

ErrCode EnterpriseDeviceMgrAbility::GetDevicePolicyFromPluginNew(uint32_t code, MessageParcel &data,
    MessageParcel &reply, int32_t userId, int32_t queryPolicy)
{
    std::string policyName = PluginManager::GetInstance()->GetPolicyName(code);
    if (policyName.empty()) {
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    std::string bundleName;
    std::string abilityName;
    if (queryPolicy == static_cast<int32_t>(QueryPolicy::SELF)) {
        int uid = IPCSkeleton::GetCallingUid();
        GetBundleMgr()->GetNameForUid(uid, bundleName);
        std::shared_lock<std::shared_mutex> autoLock(adminLock_);
        std::shared_ptr<Admin> deviceAdmin = AdminManager::GetInstance()->GetAdminByPkgName(bundleName,
            GetCurrentUserId());
        if (deviceAdmin == nullptr) {
            EDMLOGE("GetDevicePolicyFromPluginNew: %{public}s is not activated", bundleName.c_str());
            return EdmReturnErrCode::ADMIN_INACTIVE;
        }
#ifndef EDM_FUZZ_TEST
        std::string getPermission = PluginManager::GetInstance()->GetPermission(code, FuncOperateType::GET,
            GetPermissionChecker()->AdminTypeToPermissionType(deviceAdmin->GetAdminType()), WITHOUT_PERMISSION_TAG);
        ErrCode ret = GetPermissionChecker()->CheckHandlePolicyPermission(FuncOperateType::GET,
            deviceAdmin, policyName, getPermission, userId);
        if (FAILED(ret)) {
            return ret;
        }
#endif
        abilityName = deviceAdmin->adminInfo_.className_;
    } else {
        std::string getPermission = PluginManager::GetInstance()->GetPermission(code, FuncOperateType::GET,
            IPlugin::PermissionType::SUPER_DEVICE_ADMIN, WITHOUT_PERMISSION_TAG);
        std::string getPermissionByod = PluginManager::GetInstance()->GetPermission(code, FuncOperateType::GET,
            IPlugin::PermissionType::BYOD_DEVICE_ADMIN, WITHOUT_PERMISSION_TAG);
        ErrCode superRet = GetPermissionChecker()->CheckElementNullPermissionNew(code, getPermission);
        ErrCode byodRet = GetPermissionChecker()->CheckElementNullPermissionNew(code, getPermissionByod);
        if (FAILED(superRet) && FAILED(byodRet)) {
            EDMLOGE("GetDevicePolicy: permission check failed");
            return superRet;
        }
        ErrCode permRet = CheckAllQueryPermission(policyName);
        if (FAILED(permRet)) {
            return permRet;
        }
    }
    ErrCode getRet = PluginManager::GetInstance()->GetPolicy(code, bundleName, data, reply, userId);
    ReportInfo info = ReportInfo(FuncCodeUtils::GetOperateType(code), policyName, std::to_string(getRet));
    SecurityReport::ReportSecurityInfo(bundleName, abilityName, info, true);
    return getRet;
}

ErrCode EnterpriseDeviceMgrAbility::CheckAllQueryPermission(const std::string &policyName)
{
    int uid = IPCSkeleton::GetCallingUid();
    std::string callerBundle;
    GetBundleMgr()->GetNameForUid(uid, callerBundle);
    std::shared_lock<std::shared_mutex> autoLock(adminLock_);
    std::shared_ptr<Admin> deviceAdmin = AdminManager::GetInstance()->GetAdminByPkgName(callerBundle,
        GetCurrentUserId());
    if (deviceAdmin != nullptr &&
        !deviceAdmin->HasPermissionToHandlePolicy(policyName, FuncOperateType::GET)) {
        EDMLOGE("GetDevicePolicy: admin does not have permission to get policy ALL");
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::CheckAndGetAdminProvisionInfo(uint32_t code, MessageParcel &data,
    MessageParcel &reply, int32_t userId)
{
    std::unique_ptr<AppExecFwk::ElementName> admin(data.ReadParcelable<AppExecFwk::ElementName>());
    if (!admin) {
        EDMLOGW("CheckAndGetAdminProvisionInfo: ReadParcelable failed");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    EDMLOGD("CheckAndGetAdminProvisionInfo bundleName: %{public}s, abilityName : %{public}s ",
        admin->GetBundleName().c_str(), admin->GetAbilityName().c_str());

    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId, EdmPermission::PERMISSION_GET_ADMINPROVISION_INFO)) {
        EDMLOGE("CheckAndGetAdminProvisionInfo::VerifyCallingPermission check permission failed.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    Security::AccessToken::HapTokenInfo hapTokenInfo;
    if (FAILED(Security::AccessToken::AccessTokenKit::GetHapTokenInfo(tokenId, hapTokenInfo)) ||
        hapTokenInfo.bundleName != admin->GetBundleName()) {
        EDMLOGE("CheckAndGetAdminProvisionInfo::calling bundleName is not input bundleName.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::vector<AppExecFwk::ExtensionAbilityInfo> abilityInfo;
    AAFwk::Want want;
    want.SetElement(*admin);
    if (!GetBundleMgr()->QueryExtensionAbilityInfos(want, AppExecFwk::ExtensionAbilityType::ENTERPRISE_ADMIN,
        AppExecFwk::ExtensionAbilityInfoFlag::GET_EXTENSION_INFO_WITH_PERMISSION, userId, abilityInfo) ||
        abilityInfo.empty()) {
        EDMLOGW("CheckAndGetAdminProvisionInfo: QueryExtensionAbilityInfos failed");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::string policyName = PluginManager::GetInstance()->GetPolicyName(code);
    if (policyName.empty()) {
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    if (AdminManager::GetInstance()->IsAdminExist()) {
        EDMLOGE("CheckAndGetAdminProvisionInfo::device exist admin.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    ErrCode getRet = ExtInfoManager::GetInstance()->GetExtInfo(ExtInfoType::ADMIN_PROVISIONING_INFO, reply);
    ReportInfo info = ReportInfo(FuncCodeUtils::GetOperateType(code), policyName, std::to_string(getRet));
    SecurityReport::ReportSecurityInfo(admin->GetBundleName(), admin->GetAbilityName(), info, false);
    return getRet;
}

ErrCode EnterpriseDeviceMgrAbility::ReportAgInstallStatus(const std::string &bundleName,
    const std::string &mediaBundleName, int32_t status)
{
    EDMLOGI("EnterpriseMgrAbility::ReportAgInstallStatus start, bundleName %{public}s status %{public}d",
        bundleName.c_str(), status);
#ifndef EDM_FUZZ_TEST
    if (IPCSkeleton::GetCallingUid() != EdmConstants::EDM_UID && getuid() != EdmConstants::EDM_UID) {
        EDMLOGE("ReportAgInstallStatus::VerifyCallingPermission check permission failed.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
#endif
    /*
     * Both a market install and an inhouse task report their result here, and the plugin is asked
     * first: it holds the package handles an inhouse task kept alive, and only it knows whether
     * this bundle was one of its tasks. That answer picks the app-level callback, the two being
     * deliberately separate so an app can tell the two kinds of install apart.
     */
    bool inhouseTask = PluginManager::GetInstance()->NotifyInstallTaskFinished(
        PolicyName::POLICY_INSTALL_INHOUSE_APPS, bundleName, status);
    std::vector<std::shared_ptr<Admin>> admins;
    int32_t currentUserId = GetCurrentUserId();
    if (currentUserId < 0) {
        return ERR_OK;
    }
    AdminManager::GetInstance()->GetAdmins(admins, currentUserId);
    std::shared_ptr<EnterpriseConnManager> manager = DelayedSingleton<EnterpriseConnManager>::GetInstance();
    for (const auto& admin : admins) {
        if (admin->adminInfo_.packageName_ != mediaBundleName) {
            continue;
        }
        EDMLOGI("ReportAgInstallStatus packageName:%{public}s", admin->adminInfo_.packageName_.c_str());
        std::shared_ptr<ICallbackStrategy> strategy;
        if (inhouseTask) {
            // names the user the install was for, the same value bundle events report as accountId
            strategy = std::make_shared<InhouseAppsInstallStatusChangedStrategy>(bundleName, currentUserId, status);
        } else {
            strategy = std::make_shared<MarketAppsInstallStatusChangedStrategy>(bundleName, status);
        }
        bool ret = manager->ExecuteCallback(admin->adminInfo_.packageName_, admin->adminInfo_.className_, currentUserId,
            strategy);
        if (!ret) {
            EDMLOGW("EnterpriseDeviceMgrAbility::ReportAgInstallStatus ExecuteCallback failed.");
        }
        if (status == 0) {
            InstalledBundleInfoUtil::GetInstance()->AddInstalledBundleInfo(
                mediaBundleName, bundleName, InstalledBundleType::AG);
        }
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::GetEnabledAdmin(AdminType adminType, std::vector<std::string> &enabledAdminList)
{
    std::shared_lock<std::shared_mutex> autoLock(adminLock_);
    std::vector<std::string> superList;
    std::vector<std::string> normalList;
    std::vector<std::string> byodList;
    switch (adminType) {
        case AdminType::NORMAL:
            AdminManager::GetInstance()->GetEnabledAdmin(AdminType::NORMAL, normalList, GetCurrentUserId());
            AdminManager::GetInstance()->GetEnabledAdmin(AdminType::ENT, superList, EdmConstants::DEFAULT_USER_ID);
            break;
        case AdminType::ENT:
            AdminManager::GetInstance()->GetEnabledAdmin(AdminType::ENT, superList, EdmConstants::DEFAULT_USER_ID);
            break;
        case AdminType::BYOD:
            AdminManager::GetInstance()->GetEnabledAdmin(AdminType::BYOD, byodList, EdmConstants::DEFAULT_USER_ID);
            break;
        case AdminType::UNKNOWN:
            break;
        default:
            return ERR_EDM_PARAM_ERROR;
    }
    if (!superList.empty()) {
        enabledAdminList.insert(enabledAdminList.begin(), superList.begin(), superList.end());
    }
    if (!normalList.empty()) {
        enabledAdminList.insert(enabledAdminList.begin(), normalList.begin(), normalList.end());
    }
    if (!byodList.empty()) {
        enabledAdminList.insert(enabledAdminList.begin(), byodList.begin(), byodList.end());
    }
    for (const auto &enabledAdmin : enabledAdminList) {
        EDMLOGD("GetEnabledAdmin: %{public}s", enabledAdmin.c_str());
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::GetEnterpriseInfo(const AppExecFwk::ElementName &admin, EntInfo &entInfo)
{
    std::shared_lock<std::shared_mutex> autoLock(adminLock_);
    auto adminItem = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(),  GetCurrentUserId());
    if (adminItem == nullptr) {
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    entInfo = adminItem->adminInfo_.entInfo_;
    EDMLOGD(
        "EnterpriseDeviceMgrAbility::GetEnterpriseInfo: entInfo->enterpriseName %{public}s, "
        "entInfo->description:%{public}s",
        entInfo.enterpriseName.c_str(), entInfo.description.c_str());
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::SetEnterpriseInfo(const AppExecFwk::ElementName &admin, const EntInfo &entInfo)
{
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    int32_t userId = GetCurrentUserId();
    std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(), userId);
    if (adminItem == nullptr) {
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!GetPermissionChecker()->CheckCallerPermission(adminItem->adminInfo_.packageName_,
        EdmPermission::PERMISSION_SET_ENTERPRISE_INFO)) {
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    if (adminItem->IsAllowedAcrossAccountSetPolicy()) {
        userId = EdmConstants::DEFAULT_USER_ID;
    }
    ErrCode code = AdminManager::GetInstance()->SetEntInfo(adminItem, entInfo, userId);
    return (code != ERR_OK) ? EdmReturnErrCode::ADMIN_INACTIVE : ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::SetAdminRunningMode(const AppExecFwk::ElementName &admin, uint32_t runningMode)
{
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    int32_t userId = GetCurrentUserId();
    std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(), userId);
    if (adminItem == nullptr) {
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN)) {
        EDMLOGW("EnterpriseDeviceMgrAbility::SetAdminRunningMode check permission failed");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    if (!CheckRunningMode(runningMode)) {
        return EdmReturnErrCode::PARAM_ERROR;
    }
    adminItem->adminInfo_.runningMode_ = static_cast<RunningMode>(runningMode);
    return AdminManager::GetInstance()->SetAdminValue(EdmConstants::DEFAULT_USER_ID, adminItem->adminInfo_);
}

bool EnterpriseDeviceMgrAbility::CheckRunningMode(uint32_t runningMode)
{
    if (runningMode >= static_cast<uint32_t>(RunningMode::DEFAULT) &&
        runningMode <= static_cast<uint32_t>(RunningMode::MULTI_USER)) {
        return true;
    }
    return false;
}

ErrCode EnterpriseDeviceMgrAbility::SubscribeManagedEvent(const AppExecFwk::ElementName &admin,
    const std::vector<uint32_t> &events)
{
    int32_t userId = EdmConstants::DEFAULT_USER_ID;
    {
        std::unique_lock<std::shared_mutex> autoLock(adminLock_);
        RETURN_IF_FAILED(VerifyManagedEvent(admin, events));
        std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(),
            GetCurrentUserId());
        if (adminItem != nullptr && !adminItem->IsAllowedAcrossAccountSetPolicy()) {
            userId = GetCurrentUserId();
        }
        AdminManager::GetInstance()->SaveSubscribeEvents(events, admin.GetBundleName(), userId);
        for (uint32_t event : events) {
            MdmEventRelayer::GetInstance().OnAdminSubscribe(admin.GetBundleName(), userId,
                static_cast<ManagedEvent>(event));
        }
    }
#ifdef FEATURE_PHONE_PAD_ONLY
    auto notifyManager = SensitiveCallNotifyManager::GetInstance();
    if (notifyManager == nullptr) {
        EDMLOGE("SubscribeManagedEvent: SensitiveCallNotifyManager instance is null, skip notify.");
    } else {
        for (uint32_t event : events) {
            auto sensitiveId = SensitiveApiWhitelist::MakeEventId(event);
            if (SensitiveApiWhitelist::IsSensitive(sensitiveId)) {
                notifyManager->CheckAndNotify(sensitiveId, admin.GetBundleName());
            }
        }
    }
#endif
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::UnsubscribeManagedEvent(const AppExecFwk::ElementName &admin,
    const std::vector<uint32_t> &events)
{
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    RETURN_IF_FAILED(VerifyManagedEvent(admin, events));
    int32_t userId = EdmConstants::DEFAULT_USER_ID;
    std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(),
        GetCurrentUserId());
    if (adminItem != nullptr && !adminItem->IsAllowedAcrossAccountSetPolicy()) {
        userId = GetCurrentUserId();
    }
    AdminManager::GetInstance()->RemoveSubscribeEvents(events, admin.GetBundleName(), userId);
    for (uint32_t event : events) {
        MdmEventRelayer::GetInstance().OnAdminUnsubscribe(admin.GetBundleName(), userId,
            static_cast<ManagedEvent>(event));
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::SubscribeSmsEvent()
{
    return HandleSmsEvent(true);
}

ErrCode EnterpriseDeviceMgrAbility::UnsubscribeSmsEvent()
{
    return HandleSmsEvent(false);
}

ErrCode EnterpriseDeviceMgrAbility::HandleSmsEvent(bool subscribe)
{
#ifndef TELEPHONY_EDM_ENABLE
    EDMLOGE("HandleSmsEvent: sms event not supported, TELEPHONY_EDM_ENABLE is off.");
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
#endif
    AppExecFwk::ElementName admin;
    ErrCode ret = GetCallingSda(admin, static_cast<uint32_t>(EdmInterfaceCode::SUBSCRIBE_SMS_EVENT));
    RETURN_IF_FAILED(ret);
    if (!GetPermissionChecker()->CheckCallerPermission(admin.GetBundleName(),
        EdmPermission::PERMISSION_ENTERPRISE_RECEIVE_SMS)) {
        EDMLOGE("HandleSmsEvent: %{public}s has no permission to receive sms.", admin.GetBundleName().c_str());
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    int32_t userId = EdmConstants::DEFAULT_USER_ID;
    {
        std::unique_lock<std::shared_mutex> autoLock(adminLock_);
        std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(),
            GetCurrentUserId());
        if (adminItem != nullptr && !adminItem->IsAllowedAcrossAccountSetPolicy()) {
            userId = GetCurrentUserId();
        }
        if (subscribe) {
            AdminManager::GetInstance()->SaveSubscribeEvents(
                {static_cast<uint32_t>(ManagedEvent::SMS_RECEIVED)}, admin.GetBundleName(), userId);
            MdmEventRelayer::GetInstance().OnAdminSubscribe(admin.GetBundleName(), userId,
                ManagedEvent::SMS_RECEIVED);
        } else {
            AdminManager::GetInstance()->RemoveSubscribeEvents(
                {static_cast<uint32_t>(ManagedEvent::SMS_RECEIVED)}, admin.GetBundleName(), userId);
            MdmEventRelayer::GetInstance().OnAdminUnsubscribe(admin.GetBundleName(), userId,
                ManagedEvent::SMS_RECEIVED);
        }
    }
#ifdef TELEPHONY_EDM_ENABLE
    if (subscribe) {
        auto sensitiveId = SensitiveApiWhitelist::MakeEventId(static_cast<uint32_t>(ManagedEvent::SMS_RECEIVED));
        if (SensitiveApiWhitelist::IsSensitive(sensitiveId)) {
            auto notifyManager = SensitiveCallNotifyManager::GetInstance();
            if (notifyManager != nullptr) {
                notifyManager->CheckAndNotify(sensitiveId, admin.GetBundleName());
            } else {
                EDMLOGE("HandleSmsEvent: SensitiveCallNotifyManager instance is null, skip notify.");
            }
        }
    }
#endif
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::SubscribeNotificationEvent()
{
    return HandleNotificationEvent(true);
}

ErrCode EnterpriseDeviceMgrAbility::UnsubscribeNotificationEvent()
{
    return HandleNotificationEvent(false);
}

ErrCode EnterpriseDeviceMgrAbility::HandleNotificationEvent(bool subscribe)
{
    AppExecFwk::ElementName admin;
    auto interfaceCode = subscribe ? EdmInterfaceCode::SUBSCRIBE_NOTIFICATION_EVENT
        : EdmInterfaceCode::UNSUBSCRIBE_NOTIFICATION_EVENT;
    ErrCode ret = GetCallingSda(admin, static_cast<uint32_t>(interfaceCode));
    RETURN_IF_FAILED(ret);
    if (!GetPermissionChecker()->CheckCallerPermission(admin.GetBundleName(),
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_NOTIFICATION)) {
        EDMLOGE("HandleNotificationEvent: %{public}s has no permission to manage notification.",
            admin.GetBundleName().c_str());
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    int32_t userId = EdmConstants::DEFAULT_USER_ID;
    {
        std::unique_lock<std::shared_mutex> autoLock(adminLock_);
        std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(),
            GetCurrentUserId());
        if (adminItem != nullptr && !adminItem->IsAllowedAcrossAccountSetPolicy()) {
            userId = GetCurrentUserId();
        }
        if (subscribe) {
            AdminManager::GetInstance()->SaveSubscribeEvents(
                {static_cast<uint32_t>(ManagedEvent::NOTIFICATION_RECEIVED)}, admin.GetBundleName(), userId);
            MdmEventRelayer::GetInstance().OnAdminSubscribe(admin.GetBundleName(), userId,
                ManagedEvent::NOTIFICATION_RECEIVED);
        } else {
            AdminManager::GetInstance()->RemoveSubscribeEvents(
                {static_cast<uint32_t>(ManagedEvent::NOTIFICATION_RECEIVED)}, admin.GetBundleName(), userId);
            MdmEventRelayer::GetInstance().OnAdminUnsubscribe(admin.GetBundleName(), userId,
                ManagedEvent::NOTIFICATION_RECEIVED);
        }
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::GetCallingSda(AppExecFwk::ElementName &admin, uint32_t interfaceCode)
{
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    std::string callingBundleName = GetPermissionChecker()->GetHapTokenBundleName(tokenId);
    if (callingBundleName.empty()) {
        EDMLOGE("GetCallingSda: get calling bundle name failed.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(callingBundleName,
        EdmConstants::DEFAULT_USER_ID);
    if (adminItem == nullptr) {
        EDMLOGE("GetCallingSda: %{public}s is not activated.", callingBundleName.c_str());
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!adminItem->HasPermissionToCallServiceCode(interfaceCode)) {
        EDMLOGE("GetCallingSda: %{public}s has no permission to call service code %{public}u.",
            callingBundleName.c_str(), interfaceCode);
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    admin.SetBundleName(callingBundleName);
    admin.SetAbilityName(adminItem->adminInfo_.className_);
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::VerifyManagedEvent(const AppExecFwk::ElementName &admin,
    const std::vector<uint32_t> &events)
{
    std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(),
        GetCurrentUserId());
    if (adminItem == nullptr) {
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!adminItem->HasPermissionToCallServiceCode(EdmInterfaceCode::SUBSCRIBE_MANAGED_EVENT)) {
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    if (!GetPermissionChecker()->CheckCallerPermission(adminItem->adminInfo_.packageName_,
        EdmPermission::PERMISSION_ENTERPRISE_SUBSCRIBE_MANAGED_EVENT)) {
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    if (events.empty()) {
        return EdmReturnErrCode::MANAGED_EVENTS_INVALID;
    }
    if (!adminItem->HasPermissionSubscribeManagedEvents(events)) {
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    auto iter =
        std::find_if(events.begin(), events.end(), [this](uint32_t event) { return !CheckManagedEvent(event); });
    if (iter != std::end(events)) {
        return EdmReturnErrCode::MANAGED_EVENTS_INVALID;
    }
    return ERR_OK;
}

bool EnterpriseDeviceMgrAbility::CheckManagedEvent(uint32_t event)
{
    if (event >= static_cast<uint32_t>(ManagedEvent::BUNDLE_ADDED) &&
        event <= static_cast<uint32_t>(ManagedEvent::PASSWORD_FAILED)) {
        return true;
    }
    return false;
}

// LCOV_EXCL_START
ErrCode EnterpriseDeviceMgrAbility::AuthorizeAdmin(const AppExecFwk::ElementName &admin, const std::string &bundleName)
{
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(),
        GetCurrentUserId());
    if (adminItem == nullptr) {
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!adminItem->HasPermissionToCallServiceCode(EdmInterfaceCode::AUTHORIZE_ADMIN)) {
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    if (!GetPermissionChecker()->VerifyCallingPermission(IPCSkeleton::GetCallingTokenID(),
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN)) {
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    std::shared_ptr<Admin> subAdmin = AdminManager::GetInstance()->GetAdminByPkgName(bundleName, GetCurrentUserId());
    if (subAdmin && subAdmin->adminInfo_.adminType_ != AdminType::SUB_SUPER_ADMIN) {
        EDMLOGW("AuthorizeAdmin: %{public}s is an admin, but not sub super admin.", bundleName.c_str());
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    /* Get all request and registered permissions */
    std::vector<std::string> permissionList;
    if (FAILED(GetPermissionChecker()->GetAllPermissionsByAdmin(bundleName, EdmConstants::DEFAULT_USER_ID,
        permissionList))) {
        EDMLOGW("AuthorizeAdmin: GetAllPermissionsByAdmin failed.");
        return EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED;
    }
    std::string abilityName = GetExtensionEnterpriseAdminName(bundleName, EdmConstants::DEFAULT_USER_ID);
    AdminInfo subAdminInfo = {.packageName_ = bundleName, .className_ = abilityName,
        .permission_ = permissionList, .parentAdminName_ = admin.GetBundleName(),
        .adminType_ = AdminType::SUB_SUPER_ADMIN, .isDebug_ = adminItem->adminInfo_.isDebug_};
    ErrCode ret = AdminManager::GetInstance()->SetAdminValue(EdmConstants::DEFAULT_USER_ID, subAdminInfo);
    if (ret != ERR_OK) {
        return ret;
    }
    OnAdminEnabled(bundleName, abilityName, IEnterpriseAdmin::COMMAND_ON_ADMIN_ENABLED,
        EdmConstants::DEFAULT_USER_ID);
    EDMLOGD("ReportEdmEventManagerAdmin AuthorizeAdmin");
    HiSysEventAdapter::ReportEdmEventManagerAdmin(bundleName, static_cast<int32_t>(AdminAction::ENABLE),
        static_cast<int32_t>(AdminType::SUB_SUPER_ADMIN), admin.GetBundleName().c_str(),
        static_cast<int32_t>(EnableSource::SUPER_ADMIN));
    return ret;
}
// LCOV_EXCL_STOP

std::string EnterpriseDeviceMgrAbility::GetExtensionEnterpriseAdminName(const std::string &bundleName, int32_t userId)
{
    AppExecFwk::BundleInfo bundleInfo;
    bool ret = GetBundleMgr()->GetBundleInfoV9(bundleName,
        static_cast<uint32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) |
        static_cast<uint32_t>(AppExecFwk::GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_EXTENSION_ABILITY),
        bundleInfo, userId);
    if (!ret) {
        return "";
    }
    for (const auto &hapModuleInfo : bundleInfo.hapModuleInfos) {
        for (const auto &extensionInfo : hapModuleInfo.extensionInfos) {
            if (extensionInfo.type == AppExecFwk::ExtensionAbilityType::ENTERPRISE_ADMIN) {
                return extensionInfo.name;
            }
        }
    }
    return "";
}

ErrCode EnterpriseDeviceMgrAbility::GetSuperAdmin(std::string &bundleName, std::string &abilityName)
{
    std::shared_lock<std::shared_mutex> autoLock(adminLock_);
    auto superAdmin = AdminManager::GetInstance()->GetSuperAdmin();
    if (superAdmin == nullptr) {
        bundleName = "";
        abilityName = "";
    } else {
        bundleName = superAdmin->adminInfo_.packageName_;
        abilityName = superAdmin->adminInfo_.className_;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::GetEnterpriseManagedTips(std::string &tips)
{
    std::shared_lock<std::shared_mutex> autoLock(adminLock_);
    if (!GetPermissionChecker()->CheckIsSystemApp()) {
        EDMLOGW("EnterpriseDeviceMgrAbility::GetEnterpriseManagedTips check permission failed");
        return EdmReturnErrCode::SYSTEM_API_DENIED;
    }
    tips = LanguageManager::GetEnterpriseManagedTips();
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::CheckEnterpriseDisplayInfoCaller(uint32_t interfaceCode)
{
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    std::string callingBundleName = GetPermissionChecker()->GetHapTokenBundleName(tokenId);
    if (callingBundleName.empty()) {
        EDMLOGE("CheckEnterpriseDisplayInfoCaller get calling bundle name failed.");
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    int32_t userId = GetCurrentUserId();
    if (userId < 0) {
        EDMLOGE("CheckEnterpriseDisplayInfoCaller get current user id failed.");
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    std::shared_ptr<Admin> admin = AdminManager::GetInstance()->GetAdminByPkgName(callingBundleName, userId);
    if (admin == nullptr) {
        EDMLOGE("CheckEnterpriseDisplayInfoCaller %{public}s is not an active admin.", callingBundleName.c_str());
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!admin->HasPermissionToCallServiceCode(interfaceCode)) {
        EDMLOGE("CheckEnterpriseDisplayInfoCaller %{public}s is not allowed to call the interface.",
            callingBundleName.c_str());
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SETTINGS)) {
        EDMLOGE("CheckEnterpriseDisplayInfoCaller %{public}s has no permission.", callingBundleName.c_str());
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::SetEnterpriseDisplayInfo(const std::string &displayInfo)
{
    EDMLOGD("EnterpriseDeviceMgrAbility::SetEnterpriseDisplayInfo");
    ErrCode ret = ERR_OK;
    {
        std::unique_lock<std::shared_mutex> autoLock(adminLock_);
        ret = CheckEnterpriseDisplayInfoCaller(
            static_cast<uint32_t>(EdmInterfaceCode::SET_ENTERPRISE_DISPLAY_INFO));
    }
    if (FAILED(ret)) {
        return ret;
    }
    if (!displayInfo.empty()) {
        ret = LanguageManager::ValidateEnterpriseDisplayInfo(displayInfo);
        if (FAILED(ret)) {
            EDMLOGE("EnterpriseDeviceMgrAbility::SetEnterpriseDisplayInfo validate failed.");
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
    }
    ret = EdmDataAbilityUtils::UpdateSettingsData(EdmConstants::ENTERPRISE_DISPLAY_INFO, displayInfo);
    if (FAILED(ret)) {
        EDMLOGE("EnterpriseDeviceMgrAbility::SetEnterpriseDisplayInfo update settings data failed. %{public}d", ret);
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    EDMLOGI("EnterpriseDeviceMgrAbility::SetEnterpriseDisplayInfo success, length %{public}zu", displayInfo.size());
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::GetEnterpriseDisplayInfo(std::string &displayInfo)
{
    EDMLOGD("EnterpriseDeviceMgrAbility::GetEnterpriseDisplayInfo");
    ErrCode ret = ERR_OK;
    {
        std::shared_lock<std::shared_mutex> autoLock(adminLock_);
        ret = CheckEnterpriseDisplayInfoCaller(
            static_cast<uint32_t>(EdmInterfaceCode::GET_ENTERPRISE_DISPLAY_INFO));
    }
    if (FAILED(ret)) {
        return ret;
    }
    ret = EdmDataAbilityUtils::GetStringFromSettingsDataShare(EdmConstants::ENTERPRISE_DISPLAY_INFO, displayInfo);
    if (FAILED(ret)) {
        EDMLOGE("EnterpriseDeviceMgrAbility::GetEnterpriseDisplayInfo get settings data failed. %{public}d", ret);
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}

void EnterpriseDeviceMgrAbility::ClearEnterpriseDisplayInfo()
{
    // The caller must hold adminLock_ before invoking this method.
    ErrCode ret = EdmDataAbilityUtils::UpdateSettingsData(EdmConstants::ENTERPRISE_DISPLAY_INFO, "");
    if (FAILED(ret)) {
        EDMLOGE("ClearEnterpriseDisplayInfo failed. %{public}d", ret);
        return;
    }
    EDMLOGI("ClearEnterpriseDisplayInfo success.");
}

bool EnterpriseDeviceMgrAbility::CheckDelegatedBundle(const std::string &bundleName, int32_t userId)
{
    if (!GetBundleMgr()->IsBundleInstalled(bundleName, userId)) {
        EDMLOGE("SetDelegatedPolicies the delegated application does not installed.");
        return false;
    }
    std::string appDistributionType = GetBundleMgr()->GetApplicationInfo(bundleName, userId);
    if (appDistributionType != APP_TYPE_ENTERPRISE_MDM && appDistributionType != APP_TYPE_ENTERPRISE_NORMAL) {
        EDMLOGE("SetDelegatedPolicies get appDistributionType %{public}s.", appDistributionType.c_str());
        return false;
    }
    return true;
}

ErrCode EnterpriseDeviceMgrAbility::DisableVirtualAdmin(const std::string &bundleName, const std::string &parentName)
{
    EDMLOGW("SetDelegatedPolicies remove delegated policies.");
    ErrCode res = RemoveSubSuperAdminAndAdminPolicy(bundleName, AdminType::VIRTUAL_ADMIN);
    if (res == ERR_OK) {
        HiSysEventAdapter::ReportEdmEventManagerAdmin(bundleName, static_cast<int32_t>(AdminAction::DISABLE),
            static_cast<int32_t>(AdminType::VIRTUAL_ADMIN), parentName);
    }
    return res;
}

ErrCode EnterpriseDeviceMgrAbility::SetDelegatedPolicies(const std::string &bundleName,
    const std::vector<std::string> &policies, int32_t userId)
{
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN)) {
        EDMLOGE("EnterpriseDeviceMgrAbility::SetDelegatedPolicies check permission failed");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    std::vector<std::string> setPolicies = policies;
    if (setPolicies.size() > EdmConstants::POLICIES_MAX_SIZE) {
            EDMLOGE("SetDelegatedPolicies: policies size exceeds limit, size:%{public}zu", setPolicies.size());
            return EdmReturnErrCode::PARAM_ERROR;
    }
    for (const std::string &policy : setPolicies) {
        if (!GetPermissionChecker()->IsAllowDelegatedPolicy(policy)) {
            EDMLOGE("SetDelegatedPolicies: policy %{public}s is not allowed to delegate", policy.c_str());
            return EdmReturnErrCode::PARAM_ERROR;
        }
    }
    std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(bundleName, userId);
    if (adminItem != nullptr) {
        EDMLOGE("SetDelegatedPolicies: admin %{public}s already exists", bundleName.c_str());
        return EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED;
    }
    if (!CheckDelegatedBundle(bundleName, userId)) {
        EDMLOGE("SetDelegatedPolicies: CheckDelegatedBundle failed, bundleName:%{public}s", bundleName.c_str());
        return EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED;
    }
    if (std::find(setPolicies.begin(), setPolicies.end(), POLICY_ALLOW_ALL) != setPolicies.end()) {
        setPolicies = { POLICY_ALLOW_ALL };
    }
    int uid = IPCSkeleton::GetCallingUid();
    std::string callingBundleName;
    if (GetExternalManagerFactory()->CreateBundleManager()->GetNameForUid(uid, callingBundleName) != ERR_OK) {
        EDMLOGE("SetDelegatedPolicies CheckCallingUid failed: get bundleName for uid %{public}d fail.", uid);
        return ERR_EDM_PERMISSION_ERROR;
    }
    /* Get all request and registered permissions */
    std::vector<std::string> permissionList;
    if (FAILED(GetPermissionChecker()->GetAllPermissionsByAdmin(bundleName, userId, permissionList))) {
        return EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED;
    }
    AdminInfo virtualAdminInfo = {.packageName_ = bundleName,
        .permission_ = permissionList, .parentAdminName_ = callingBundleName, .accessiblePolicies_ = setPolicies,
        .adminType_ = AdminType::VIRTUAL_ADMIN, .isDebug_ = false};
    HandleEdmEnabled();
    return AdminManager::GetInstance()->SetAdminValue(userId, virtualAdminInfo);
}

ErrCode EnterpriseDeviceMgrAbility::SetDelegatedPolicies(const AppExecFwk::ElementName &parentAdmin,
    const std::string &bundleName, const std::vector<std::string> &policies)
{
    if (policies.size() > EdmConstants::POLICIES_MAX_SIZE) {
        EDMLOGE("SetDelegatedPolicies: policies size exceeds limit, size:%{public}zu", policies.size());
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    std::string parentAdminName = parentAdmin.GetBundleName();
    std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(parentAdminName,
        GetCurrentUserId());
    if (adminItem == nullptr) {
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!adminItem->HasPermissionToCallServiceCode(EdmInterfaceCode::SET_DELEGATED_POLICIES)) {
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    if (!GetPermissionChecker()->CheckCallerPermission(parentAdminName,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_DELEGATED_POLICY)) {
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    if (parentAdminName == bundleName) {
        EDMLOGE("SetDelegatedPolicies does not delegated policies to self.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    if (policies.empty()) {
        return DisableVirtualAdmin(bundleName, parentAdminName);
    }
    ErrCode ret = CheckDelegatedPolicies(adminItem->GetAdminType(), policies);
    if (FAILED(ret)) {
        return ret;
    }
    if (!CheckDelegatedBundle(bundleName, GetCurrentUserId())) {
        return EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED;
    }
    /* Get all request and registered permissions */
    std::vector<std::string> permissionList;
    if (FAILED(GetPermissionChecker()->GetAllPermissionsByAdmin(bundleName, GetCurrentUserId(), permissionList))) {
        return EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED;
    }
    AdminInfo virtualAdminInfo = {.packageName_ = bundleName, .permission_ = permissionList,
        .parentAdminName_ = parentAdminName, .accessiblePolicies_ = policies, .adminType_ = AdminType::VIRTUAL_ADMIN,
        .isDebug_ = adminItem->adminInfo_.isDebug_};
    ret = AdminManager::GetInstance()->SetAdminValue(GetCurrentUserId(), virtualAdminInfo);
    if (ret == ERR_OK) {
        HiSysEventAdapter::ReportEdmEventManagerAdmin(bundleName, static_cast<int32_t>(AdminAction::ENABLE),
            static_cast<int32_t>(AdminType::VIRTUAL_ADMIN), parentAdminName);
    }
    return ret;
}

ErrCode EnterpriseDeviceMgrAbility::GetDelegatedPolicies(const AppExecFwk::ElementName &parentAdmin,
    const std::string &bundleName, std::vector<std::string> &policies)
{
    std::shared_lock<std::shared_mutex> autoLock(adminLock_);
    std::string parentAdminName = parentAdmin.GetBundleName();
    std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(parentAdminName,
        GetCurrentUserId());
    if (adminItem == nullptr) {
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!adminItem->HasPermissionToCallServiceCode(EdmInterfaceCode::GET_DELEGATED_POLICIES)) {
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    if (!GetPermissionChecker()->CheckCallerPermission(parentAdminName,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_DELEGATED_POLICY)) {
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    return AdminManager::GetInstance()->GetPoliciesByVirtualAdmin(bundleName, parentAdminName, policies);
}

ErrCode EnterpriseDeviceMgrAbility::GetDelegatedBundleNames(const AppExecFwk::ElementName &parentAdmin,
    const std::string &policyName, std::vector<std::string> &bundleNames)
{
    if (!GetPermissionChecker()->IsAllowDelegatedPolicy(policyName)) {
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::string parentAdminName = parentAdmin.GetBundleName();
    std::shared_lock<std::shared_mutex> autoLock(adminLock_);
    std::shared_ptr<Admin> adminItem = AdminManager::GetInstance()->GetAdminByPkgName(parentAdminName,
        GetCurrentUserId());
    if (adminItem == nullptr) {
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!adminItem->HasPermissionToCallServiceCode(EdmInterfaceCode::GET_DELEGATED_BUNDLE_NAMES)) {
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    if (!GetPermissionChecker()->CheckCallerPermission(parentAdminName,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_DELEGATED_POLICY)) {
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    AdminManager::GetInstance()->GetVirtualAdminsByPolicy(policyName, parentAdminName, bundleNames);
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::CheckDelegatedPolicies(AdminType adminType,
    const std::vector<std::string> &policies)
{
    for (const std::string &policy : policies) {
        if (!GetPermissionChecker()->IsAllowDelegatedPolicy(policy)) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        auto permission = PluginManager::GetInstance()->GetPluginPermissionByPolicyName(policy,
            GetPermissionChecker()->AdminTypeToPermissionType(adminType));
        if (permission.empty() || permission == NONE_PERMISSION_MATCH) {
            EDMLOGE("CheckDelegatedPolicies get plugin access permission failed.");
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
        if (!GetPermissionChecker()->VerifyCallingPermission(IPCSkeleton::GetCallingTokenID(), permission)) {
            return EdmReturnErrCode::PERMISSION_DENIED;
        }
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::UnloadInstallMarketAppsPlugin()
{
    EDMLOGI("EnterpriseDeviceMgrAbility::UnloadInstallMarketAppsPlugin on start.");
#ifndef EDM_FUZZ_TEST
    if (IPCSkeleton::GetCallingUid() != EdmConstants::EDM_UID) {
        EDMLOGW("EnterpriseDeviceMgrAbility::UnloadInstallMarketAppsPlugin check permission failed");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
#endif
    PluginManager::GetInstance()->SetPluginUnloadFlag(INSTALL_MARKET_APPS_PLUGIN_CODE, true);
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::GetAdmins(std::vector<std::shared_ptr<AAFwk::Want>> &wants)
{
    std::vector<std::shared_ptr<Admin>> admins;
    AdminManager::GetInstance()->GetAdmins(admins, GetCurrentUserId());
    for (auto admin : admins) {
        std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
        want->SetParam("bundleName", admin->adminInfo_.packageName_);
        want->SetParam("abilityName", admin->adminInfo_.className_);
        want->SetParam("adminType", static_cast<int32_t>(admin->adminInfo_.adminType_));
        want->SetParam("isDebug", admin->adminInfo_.isDebug_);
        want->SetParam("enableSource", static_cast<int32_t>(admin->adminInfo_.enableSource_));
        wants.push_back(want);
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::GetAdminInfos(std::vector<std::shared_ptr<AAFwk::Want>> &wants)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::GetAdminInfos calling.");
    wants.clear();
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_DEVICE_ADMIN)) {
        EDMLOGE("GetAdminInfos: check permission failed.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    std::string callingBundleName = GetPermissionChecker()->GetHapTokenBundleName(tokenId);
    std::shared_ptr<Admin> adminInfo = AdminManager::GetInstance()->GetAdminByPkgName(
        callingBundleName, EdmConstants::DEFAULT_USER_ID);
    if (adminInfo == nullptr) {
        EDMLOGE("GetAdminInfos: %{public}s is not activated.", callingBundleName.c_str());
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (adminInfo->GetAdminType() != AdminType::ENT) {
        EDMLOGE("GetAdminInfos: %{public}s is not sda.", callingBundleName.c_str());
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }

    std::vector<std::shared_ptr<Admin>> admins;
    AdminManager::GetInstance()->GetAdmins(admins, EdmConstants::DEFAULT_USER_ID);
    for (auto adminItem : admins) {
        if (adminItem->adminInfo_.adminType_ != AdminType::NORMAL &&
            adminItem->adminInfo_.adminType_ != AdminType::ENT) {
            continue;
        }
        std::shared_ptr<AAFwk::Want> want = std::make_shared<AAFwk::Want>();
        want->SetParam("bundleName", adminItem->adminInfo_.packageName_);
        want->SetParam("abilityName", adminItem->adminInfo_.className_);
        want->SetParam("adminType", static_cast<int32_t>(adminItem->adminInfo_.adminType_));
        wants.push_back(want);
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::SetBundleInstallPolicies(const std::vector<std::string> &bundles, int32_t userId,
    int32_t policyType)
{
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    if (policyType < 0 || policyType > MAX_POLICY_TYPE) {
        EDMLOGE("SetBundleInstallPolicies policy type is abnormal, value : %{public}d.", policyType);
        return EdmReturnErrCode::PARAM_ERROR;
    }
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (GetPermissionChecker()->VerifyCallingPermission(tokenId,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN) && IPCSkeleton::GetCallingUid() == EDC_UID) {
        auto ruleMap = std::vector<AppExecFwk::AppInstallControlRuleType> {
            AppExecFwk::AppInstallControlRuleType::UNSPECIFIED,
            AppExecFwk::AppInstallControlRuleType::DISALLOWED_UNINSTALL,
            AppExecFwk::AppInstallControlRuleType::ALLOWED_INSTALL,
            AppExecFwk::AppInstallControlRuleType::DISALLOWED_INSTALL,
        };
        AppExecFwk::AppInstallControlRuleType rule = ruleMap[policyType];
        std::vector<std::string> data = bundles;
        return GetBundleMgr()->AddAppInstallControlRule(data, rule, userId);
    }
    return EdmReturnErrCode::PERMISSION_DENIED;
}

ErrCode EnterpriseDeviceMgrAbility::StartAbilityByAdmin(const AppExecFwk::ElementName &admin, const AAFwk::Want &want)
{
    int32_t userId = GetCurrentUserId();
    if (userId < 0) {
        EDMLOGE("EnterpriseDeviceMgrAbility::StartAbilityByAdmin Fail, get user id fail.");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }

    auto ret = CheckStartAbility(userId, admin, want.GetElement().GetBundleName());
    if (FAILED(ret)) {
        EDMLOGE("EnterpriseDeviceMgrAbility::CheckStartAbility fail ret: %{public}d", ret);
        return ret;
    }

    std::shared_ptr<AbilityController> controller = AbilityControllerFactory::CreateAbilityController(want, userId);
    if (controller == nullptr) {
        EDMLOGE("Query the ability failed.");
        return EdmReturnErrCode::ABILITY_NOT_EXIST;
    }

    if (!controller->VerifyPermission(admin.GetBundleName())) {
        EDMLOGE("StartAbilityByAdmin verify ability permission failed.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    return controller->StartAbilityByAdmin(want, userId);
}

ErrCode EnterpriseDeviceMgrAbility::NotifyUnmountExternalStorageDeviceInfo(
    const ExternalStorageDeviceInfo &deviceInfo)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::NotifyUnmountExternalStorageDeviceInfo "
        "type=%{public}d devicePath=%{public}s volumeId=%{public}s mountStatus=%{public}d "
        "vendorId=%{public}d productId=%{public}d",
        deviceInfo.type, deviceInfo.devicePath.c_str(), deviceInfo.volumeId.c_str(),
        deviceInfo.mountStatus, deviceInfo.vendorId, deviceInfo.productId);
    Security::AccessToken::ATokenTypeEnum tokenType =
        Security::AccessToken::AccessTokenKit::GetTokenTypeFlag(IPCSkeleton::GetCallingTokenID());
    if (tokenType != Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE) {
        EDMLOGE("NotifyUnmountExternalStorageDeviceInfo: caller token is not native, permission denied");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    if (IPCSkeleton::GetCallingUid() != EdmConstants::DISK_MANAGER_UID) {
        EDMLOGE("NotifyUnmountExternalStorageDeviceInfo: caller uid not disk_manager, permission denied");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    EdmEventData edmData;
    edmData.eventId = EventId{static_cast<uint32_t>(ManagedEvent::UNMOUNT_EXTERNAL_STORAGE_DEVICE)};
    edmData.externalStorageDeviceInfo = deviceInfo;
    EventSubscriptionManager::GetInstance().DispatchEvent(edmData);
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::ConnectAppServiceExtensionAbilityByOsAccount(
    const AAFwk::Want &want, int32_t accountId, const sptr<IRemoteObject> &connectionCallback, int32_t &connectionId)
{
    EDMLOGI("ConnectAppServiceExtensionAbilityByOsAccount accountId=%{public}d", accountId);
    connectionId = -1;
    std::string bundleName;
    auto permissionCheckRet = CheckConnectCallerPermission(bundleName);
    if (permissionCheckRet != ERR_OK) {
        return permissionCheckRet;
    }
    auto osAccountRet = CheckConnectOsAccount(accountId);
    if (FAILED(osAccountRet)) {
        return osAccountRet;
    }
    sptr<IEdmConnectionCallback> connectionCallbackImpl = iface_cast<IEdmConnectionCallback>(connectionCallback);
    if (connectionCallbackImpl == nullptr) {
        EDMLOGE("iface_cast IEdmConnectionCallback failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    auto controller = AbilityControllerFactory::CreateAbilityController(want, accountId);
    if (controller == nullptr) {
        EDMLOGE("CreateAbilityController failed");
        return EdmReturnErrCode::ABILITY_NOT_EXIST;
    }
    auto permRet = controller->VerifyConnectPermission(bundleName);
    if (FAILED(permRet)) {
        EDMLOGE("VerifyConnectPermission failed ret=%{public}d", permRet);
        return permRet;
    }
    return controller->ConnectAbility(want, accountId, connectionCallbackImpl, bundleName, connectionId);
}

ErrCode EnterpriseDeviceMgrAbility::DisconnectAppServiceExtensionAbility(int32_t connectionId)
{
    EDMLOGI("DisconnectAppServiceExtensionAbility connectionId=%{public}d", connectionId);
    std::string bundleName;
    auto ret = CheckConnectCallerPermission(bundleName);
    if (ret != ERR_OK) {
        return ret;
    }
    return AppServiceConnectionManager::GetInstance().DisconnectAppServiceExtensionAbility(connectionId);
}

ErrCode EnterpriseDeviceMgrAbility::CheckConnectCallerPermission(std::string &bundleName)
{
    int32_t uid = IPCSkeleton::GetCallingUid();
    if (GetBundleMgr()->GetNameForUid(uid, bundleName) != ERR_OK || bundleName.empty()) {
        EDMLOGE("GetCallingBundleName failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    auto deviceAdmin = AdminManager::GetInstance()->GetAdminByPkgName(bundleName, GetCurrentUserId());
    if (deviceAdmin == nullptr) {
        EDMLOGE("admin not active: %{public}s", bundleName.c_str());
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }
    if (!deviceAdmin->HasPermissionToCallServiceCode(EdmInterfaceCode::CONNECT_APP_SERVICE_EXTENSION_ABILITY)) {
        return EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED;
    }
    auto tokenId = IPCSkeleton::GetCallingTokenID();
    if (!GetPermissionChecker()->VerifyCallingPermission(
        tokenId, EdmPermission::PERMISSION_ENTERPRISE_INTERACT_ACROSS_LOCAL_ACCOUNTS)) {
        EDMLOGE("permission denied: %{public}s", bundleName.c_str());
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::CheckConnectOsAccount(int32_t accountId)
{
    bool isExist = false;
    auto osAccountMgr = GetOsAccountMgr();
    if (osAccountMgr == nullptr) {
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    osAccountMgr->IsOsAccountExists(accountId, isExist);
    if (!isExist) {
        EDMLOGE("os account not exist: %{public}d", accountId);
        return EdmReturnErrCode::UID_INVALID;
    }
    int32_t callerUserId = -1;
    if (!osAccountMgr->GetCallingUserId(callerUserId)) {
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    OHOS::AccountSA::OsAccountType callerType;
    OHOS::AccountSA::OsAccountType targetType;
    if (!osAccountMgr->GetOsAccountType(callerUserId, callerType) ||
        !osAccountMgr->GetOsAccountType(accountId, targetType)) {
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    if ((callerType == OHOS::AccountSA::OsAccountType::PRIVATE ||
        targetType == OHOS::AccountSA::OsAccountType::PRIVATE) && callerUserId != accountId) {
        EDMLOGE("private space connection not allowed, caller=%{public}d target=%{public}d", callerUserId, accountId);
        return EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_PRIVATE_SPACE_NOT_ALLOWED;
    }
    return ERR_OK;
}

ErrCode EnterpriseDeviceMgrAbility::CheckStartAbility(int32_t currentUserId, const AppExecFwk::ElementName &admin,
    const std::string &bundleName)
{
    // 校验是否激活
    std::shared_ptr<Admin> existAdmin =
        AdminManager::GetInstance()->GetAdminByPkgName(admin.GetBundleName(), currentUserId);
    if (existAdmin == nullptr) {
        EDMLOGE("CheckStartAbility Fail, not find admin.");
        return EdmReturnErrCode::ADMIN_INACTIVE;
    }

    // 校验调用方和传入的admin是否一致
    if (FAILED(GetPermissionChecker()->CheckCallingUid(existAdmin->adminInfo_.packageName_))) {
        EDMLOGE("CheckCallingUid Fail.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }

    // 校验被拉起方是否是系统应用
    bool isSystemApp = true;
    ErrCode ret = GetBundleMgr()->IsSystemApp(bundleName, currentUserId, isSystemApp);
    if (FAILED(ret)) {
        EDMLOGE("Call IsSystemApp Fail.");
        return ret;
    }

    if (isSystemApp) {
        EDMLOGE("Not support start system app.");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }

    // 校验API权限
    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    if (!GetPermissionChecker()->VerifyCallingPermission(tokenId,
        EdmPermission::PERMISSION_ENTERPRISE_START_ABILITIES)) {
        EDMLOGE("CheckStartAbility check permission failed");
        return EdmReturnErrCode::PERMISSION_DENIED;
    }
    return ERR_OK;
}

#if defined(FEATURE_PC_ONLY) && defined(LOG_SERVICE_PLUGIN_EDM_ENABLE)
void EnterpriseDeviceMgrAbility::CreateLogDirIfNeed(const std::string &path)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::CreateLogDirIfNeed.");
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) && !ec) {
        if (!std::filesystem::create_directories(path, ec)) {
            EDMLOGE("EnterpriseDeviceMgrAbility::CreateLogDirIfNeed fail. ec = %{public}d, %{public}s",
                ec.value(), ec.message().c_str());
        }
    }
}

void EnterpriseDeviceMgrAbility::DeleteLogDirIfNeed(const std::string &adminName)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::DeleteLogDirIfNeed.");
    std::error_code ec;
    if (!std::filesystem::exists(EDM_LOG_PATH, ec) || ec) {
        return;
    }
    for (const auto& entry : std::filesystem::directory_iterator(EDM_LOG_PATH, ec)) {
        if (ec) {
            continue;
        }
        if (!std::filesystem::is_directory(entry, ec) || ec) {
            continue;
        }
        std::string targetPath = entry.path().string() + "/" + adminName;
        if (std::filesystem::exists(targetPath, ec) && !ec) {
            std::filesystem::remove_all(targetPath, ec);
            if (ec) {
                EDMLOGE("EnterpriseDeviceMgrAbility::DeleteLogDirIfNeed fail. ec = %{public}d, %{public}s",
                    ec.value(), ec.message().c_str());
            }
        }
    }
}

void EnterpriseDeviceMgrAbility::DeleteSubUserLogDirIfNeed(int32_t userId)
{
    EDMLOGI("EnterpriseDeviceMgrAbility::DeleteSubUserLogDirIfNeed.");
    if (userId < 0) {
        return;
    }
    std::error_code ec;
    if (!std::filesystem::exists(EDM_LOG_PATH, ec) || ec) {
        return;
    }
    std::string path = EDM_LOG_PATH + "/" + std::to_string(userId);
    if (std::filesystem::exists(path, ec) && !ec) {
        std::filesystem::remove_all(path, ec);
        if (ec) {
            EDMLOGE("EnterpriseDeviceMgrAbility::DeleteLogDirIfNeed fail. ec = %{public}d, %{public}s",
                ec.value(), ec.message().c_str());
        }
    }
}
#endif

bool EnterpriseDeviceMgrAbility::IsInMaintenanceMode()
{
    std::string isMaintenanceMode = system::GetParameter(PARAM_MAINTENANCE_MODE, "false");
    if (isMaintenanceMode == "true") {
        EDMLOGE("EnterpriseDeviceMgrAbility::IsInMaintenanceMode device is in maintenance mode.");
        return true;
    }
    return false;
}

ErrCode EnterpriseDeviceMgrAbility::EnableAdminPreCheck(AdminType type, EnableSource enableSource)
{
    if (type != AdminType::NORMAL && type != AdminType::ENT && type != AdminType::BYOD) {
        EDMLOGE("EnterpriseDeviceMgrAbility::EnableAdmin admin type is invalid.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    if (IsInMaintenanceMode()) {
        return EdmReturnErrCode::ENABLE_ADMIN_FAILED;
    }
    if (enableSource < EnableSource::DEPLOY ||
        enableSource > EnableSource::INTRANET_DEPLOY) {
        return EdmReturnErrCode::PARAM_ERROR;
    }
#ifdef FEATURE_PHONE_PAD_ONLY
    if (enableSource != EnableSource::DEPLOY &&
        enableSource != EnableSource::INTRANET_DEPLOY) {
        return EdmReturnErrCode::PARAM_ERROR;
    }
#endif
    return ERR_OK;
}

void EnterpriseDeviceMgrAbility::CheckAndReportInstalledBundleInfoOnStart()
{
    EDMLOGI("EnterpriseDeviceMgrAbility::CheckAndReportInstalledBundleInfoOnStart");
    if (!InstalledBundleInfoUtil::GetInstance()->HasInstalledBundleInfo()) {
        return;
    }
    InstalledBundleInfoUtil::GetInstance()->ReportAndClear();
}

#ifdef FEATURE_PHONE_PAD_ONLY
bool EnterpriseDeviceMgrAbility::IsSystemTimerFuncCode(uint32_t code)
{
    uint32_t policyCode = FUNC_TO_POLICY(code);
    return policyCode == static_cast<uint32_t>(EdmInterfaceCode::SYSTEM_TIMER_OPERATION);
}

ErrCode EnterpriseDeviceMgrAbility::HandleSystemTimerPolicyNew(uint32_t code, MessageParcel &data,
    MessageParcel &reply, int32_t userId)
{
    EDMLOGI("HandleSystemTimerPolicyNew: code=%{public}u", code);
    std::string bundleName;
    int uid = IPCSkeleton::GetCallingUid();
    if (GetExternalManagerFactory()->CreateBundleManager()->GetNameForUid(uid, bundleName) != ERR_OK) {
        EDMLOGE("CheckCallingUid failed: get bundleName for uid %{public}d fail.", uid);
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
#ifndef EDM_FUZZ_TEST
    EDMLOGI("HandleSystemTimerPolicyNew: bundleName=%{public}s", bundleName.c_str());
    std::unique_lock<std::shared_mutex> autoLock(adminLock_);
    ErrCode permRet = GetPermissionChecker()->CheckSystemTimerPermission(bundleName, GetCurrentUserId());
    if (FAILED(permRet)) {
        return permRet;
    }
#endif
    return SystemTimerManager::GetInstance()->HandleTimerOperation(
        code, bundleName, data, reply, userId);
}
#endif
} // namespace EDM
} // namespace OHOS
