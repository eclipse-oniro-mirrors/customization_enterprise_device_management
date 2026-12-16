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

#include "plugin_manager.h"

#include <dirent.h>
#include <dlfcn.h>
#include <string_ex.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <iostream>
#include <set>
#include <vector>

#include "array_string_serializer.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "edm_event_data.h"
#include "bundle_constants.h"
#include "func_code_utils.h"
#include "policy_manager.h"
#include "subscription_handle.h"

namespace OHOS {
namespace EDM {
#if defined(_ARM64_) || defined(_X86_64_)
const char* const PLUGIN_DIR = "/system/lib64/edm_plugin/";
#else
const char* const PLUGIN_DIR = "/system/lib/edm_plugin/";
#endif

std::shared_ptr<PluginManager> PluginManager::instance_;
std::once_flag PluginManager::instanceFlag_;
std::shared_timed_mutex PluginManager::mutexLock_;
std::shared_timed_mutex PluginManager::soPinMutex_;
constexpr int32_t TIMER_TIMEOUT = 180000; // 3 * 60 * 1000;
constexpr int32_t LOCK_TIMEOUT = 1000; // 1 * 1000;

namespace {
bool PolicyDataContainsBundle(const std::string &policyData, const std::string &bundleName)
{
    if (policyData.empty()) {
        return false;
    }
    std::vector<std::string> apps;
    if (!ArrayStringSerializer::GetInstance()->Deserialize(policyData, apps)) {
        return false;
    }
    return std::find(apps.begin(), apps.end(), bundleName) != apps.end();
}

bool MergedPolicyMatches(PolicyManager &policyMgr, const std::string &policyName,
    const std::string &expectedMergedPolicy, int32_t userId)
{
    std::string currentMergedPolicy;
    ErrCode ret = policyMgr.GetPolicy("", policyName, currentMergedPolicy, userId);
    if (expectedMergedPolicy.empty()) {
        return ret == ERR_EDM_POLICY_NOT_FIND || (SUCCEEDED(ret) && currentMergedPolicy.empty());
    }
    return SUCCEEDED(ret) && currentMergedPolicy == expectedMergedPolicy;
}
} // namespace

std::vector<uint32_t> PluginManager::deviceCoreSoCodes_ = {
    EdmInterfaceCode::DISALLOW_ADD_LOCAL_ACCOUNT, EdmInterfaceCode::ALLOWED_INSTALL_BUNDLES,
    EdmInterfaceCode::DISALLOW_MODIFY_DATETIME, EdmInterfaceCode::DISALLOWED_INSTALL_BUNDLES,
    EdmInterfaceCode::SCREEN_OFF_TIME, EdmInterfaceCode::DISALLOWED_UNINSTALL_BUNDLES,
    EdmInterfaceCode::UNINSTALL, EdmInterfaceCode::DISABLED_PRINTER,
    EdmInterfaceCode::DISABLED_HDC, EdmInterfaceCode::INSTALL,
    EdmInterfaceCode::POWER_POLICY, EdmInterfaceCode::NTP_SERVER,
    EdmInterfaceCode::LOCK_SCREEN, EdmInterfaceCode::SHUTDOWN, EdmInterfaceCode::DISABLE_SCREEN_LOCK,
    EdmInterfaceCode::REBOOT, EdmInterfaceCode::DISALLOW_ADD_OS_ACCOUNT_BY_USER,
    EdmInterfaceCode::ADD_OS_ACCOUNT, EdmInterfaceCode::GET_BLUETOOTH_INFO,
    EdmInterfaceCode::DISABLE_MICROPHONE, EdmInterfaceCode::DISABLE_BLUETOOTH,
    EdmInterfaceCode::ALLOWED_BLUETOOTH_DEVICES, EdmInterfaceCode::INACTIVE_USER_FREEZE,
    EdmInterfaceCode::SNAPSHOT_SKIP,
    EdmInterfaceCode::DISABLE_CAMERA, EdmInterfaceCode::DISALLOWED_CAMERA_FOR_ACCOUNT,
    EdmInterfaceCode::DOMAIN_ACCOUNT_POLICY,
    EdmInterfaceCode::DISABLE_MAINTENANCE_MODE, EdmInterfaceCode::SWITCH_BLUETOOTH,
    EdmInterfaceCode::GET_BUNDLE_INFO_LIST, EdmInterfaceCode::DISABLE_BACKUP_AND_RESTORE,
    EdmInterfaceCode::DISALLOWED_BLUETOOTH_DEVICES, EdmInterfaceCode::DISABLE_USER_MTP_CLIENT,
    EdmInterfaceCode::DISABLE_MTP_CLIENT, EdmInterfaceCode::DISABLE_MTP_SERVER,
    EdmInterfaceCode::SET_KIOSK_FEATURE, EdmInterfaceCode::DISALLOWED_BLUETOOTH_PROTOCOLS,
    EdmInterfaceCode::DISABLE_REMOTE_DESK, EdmInterfaceCode::DISABLE_REMOTE_DIAGNOSIS,
    EdmInterfaceCode::DISALLOW_POWER_LONG_PRESS, EdmInterfaceCode::DISABLE_SET_BIOMETRICS_AND_SCREENLOCK,
    EdmInterfaceCode::DISABLE_SET_DEVICE_NAME, EdmInterfaceCode::SET_AUTO_UNLOCK_AFTER_REBOOT,
    EdmInterfaceCode::ALLOWED_KIOSK_APPS, EdmInterfaceCode::DISALLOWED_SUDO,
    EdmInterfaceCode::ALLOWED_INSTALL_APP_TYPE, EdmInterfaceCode::DISABLE_PRIVATE_SPACE,
    EdmInterfaceCode::SET_INSTALL_LOCAL_ENTERPRISE_APP_ENABLED, EdmInterfaceCode::DISALLOWED_NEARLINK_PROTOCOLS,
    EdmInterfaceCode::DISALLOWED_EXPORT_RECOVERY_KEY, EdmInterfaceCode::DISALLOWED_USB_STORAGE_DEVICE_WRITE,
    EdmInterfaceCode::DISABLED_PRINT, EdmInterfaceCode::DISALLOWED_DISTRIBUTED_TRANSMISSION,
    EdmInterfaceCode::DISALLOWED_DISTRIBUTED_TRANSMISSION_FULL,
    EdmInterfaceCode::ALLOWED_COLLABORATION_SERVICE_BUNDLES,
    EdmInterfaceCode::DISABLED_APP_CLONE, EdmInterfaceCode::DISABLED_HDC_REMOTE,
    EdmInterfaceCode::DISALLOW_UNMUTE_DEVICE, EdmInterfaceCode::DISABLE_RUNNING_BINARY_APP,
    EdmInterfaceCode::DISALLOW_VIRTUAL_SERVICE, EdmInterfaceCode::SET_EYE_COMFORT_MODE,
    EdmInterfaceCode::SET_DEFAULT_INPUT_METHOD, EdmInterfaceCode::DISALLOW_MODIFY_WALLPAPER,
    EdmInterfaceCode::INSTALL_ENTERPRISE_RE_SIGNATURE_CERTIFICATE,
    EdmInterfaceCode::DISALLOWED_FILEBOOST_OPEN, EdmInterfaceCode::SET_ABILITY_ENABLED,
    EdmInterfaceCode::SET_DEVICE_NAME, EdmInterfaceCode::SET_FLOATING_NAVIGATION,
    EdmInterfaceCode::INSTALL_LOCAL_ENTERPRISE_APP_ENABLED_FOR_ACCOUNT, EdmInterfaceCode::DISALLOWED_MULTI_WINDOW,
    EdmInterfaceCode::DISALLOW_CORE_DUMP, EdmInterfaceCode::UNLOCK_POLICY,
    EdmInterfaceCode::GET_APPLICATION_WINDOW_STATES, EdmInterfaceCode::DEVICE_SECURITY_LEVEL_POLICY,
    EdmInterfaceCode::GET_ALL_MAIN_WINDOW_STATES,
    EdmInterfaceCode::ENTERPRISE_RESET_POLICY,
    EdmInterfaceCode::MANAGE_NORMAL_OS_ACCOUNT, EdmInterfaceCode::PUBLISH_FORM_TO_DESKTOP,
    EdmInterfaceCode::ACTIVATE_NORMAL_OS_ACCOUNT, EdmInterfaceCode::DISALLOWED_FREE_WINDOW,
    EdmInterfaceCode::DISALLOW_RS232, EdmInterfaceCode::REMOVE_NOTIFICATION,
    EdmInterfaceCode::DISALLOWED_DEVICE_SUDO,
    EdmInterfaceCode::DISALLOW_CONTROL_CENTER,
    EdmInterfaceCode::DISALLOW_NOTIFICATION_CENTER,
    EdmInterfaceCode::DISALLOW_RECENT_TASKS,
    EdmInterfaceCode::DISALLOW_MULTI_WINDOW_DOCK,
    EdmInterfaceCode::DISALLOW_X_KEY,
    EdmInterfaceCode::EXEMPTION_RESOURCE,
    EdmInterfaceCode::DISABLE_SATA_ODD_BURN,
    EdmInterfaceCode::VOLUME_DEGREE,
    EdmInterfaceCode::DEFAULT_APPLICATION,
    EdmInterfaceCode::REMOVE_ALL_NOTIFICATIONS,
    EdmInterfaceCode::DISALLOW_PARENT_CONTROL,
    EdmInterfaceCode::POWER_MODE_SETTINGS,
    EdmInterfaceCode::DISALLOWED_INSTALL_APPS,
    EdmInterfaceCode::ALLOWED_INSTALL_APPS,
    EdmInterfaceCode::CONTROL_PANEL_RESTRICTED,
    EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST,
    EdmInterfaceCode::CONTROL_PANEL_TOP_TOGGLE_LIST,
    EdmInterfaceCode::DISALLOW_SCREEN_SHOT_FOR_ACCOUNT,
    EdmInterfaceCode::DISALLOW_SCREEN_RECORD_FOR_ACCOUNT,
    EdmInterfaceCode::DISALLOW_SYSTEM_SHARING_PANEL,
    EdmInterfaceCode::DISALLOW_COLLABORATION_REMOTE_SHARE,
    EdmInterfaceCode::DISALLOW_COMPANION_AI,
    EdmInterfaceCode::INSTALL_EXISTED,
    EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS,
};

std::vector<uint32_t> PluginManager::communicationSoCodes_ = {
    EdmInterfaceCode::IS_WIFI_ACTIVE, EdmInterfaceCode::GET_NETWORK_INTERFACES,
    EdmInterfaceCode::GET_IP_ADDRESS, EdmInterfaceCode::GET_MAC,
    EdmInterfaceCode::SET_WIFI_PROFILE, EdmInterfaceCode::DISABLED_NETWORK_INTERFACE,
    EdmInterfaceCode::IPTABLES_RULE, EdmInterfaceCode::SET_BROWSER_POLICIES,
    EdmInterfaceCode::GLOBAL_PROXY, EdmInterfaceCode::USB_READ_ONLY,
    EdmInterfaceCode::FIREWALL_RULE, EdmInterfaceCode::DOMAIN_FILTER_RULE,
    EdmInterfaceCode::DISABLE_USB, EdmInterfaceCode::ALLOWED_USB_DEVICES,
    EdmInterfaceCode::DISABLE_WIFI, EdmInterfaceCode::DISALLOWED_TETHERING,
    EdmInterfaceCode::DISALLOWED_USB_DEVICES, EdmInterfaceCode::MANAGED_BROWSER_POLICY,
    EdmInterfaceCode::ALLOWED_WIFI_LIST, EdmInterfaceCode::DISALLOWED_WIFI_LIST,
    EdmInterfaceCode::DISALLOWED_SMS, EdmInterfaceCode::DISALLOWED_MMS,
    EdmInterfaceCode::DISALLOWED_ADVANCED_MESSAGE,
    EdmInterfaceCode::SWITCH_WIFI, EdmInterfaceCode::DISALLOW_MODIFY_APN,
    EdmInterfaceCode::DISABLE_SAMBA_CLIENT, EdmInterfaceCode::DISABLE_SAMBA_SERVER,
    EdmInterfaceCode::TURNONOFF_MOBILE_DATA, EdmInterfaceCode::SET_APN_INFO,
    EdmInterfaceCode::DISALLOWED_SIM, EdmInterfaceCode::DISALLOWED_MOBILE_DATA,
    EdmInterfaceCode::SWITCH_DATACARD_DISABLE,
    EdmInterfaceCode::DISALLOW_MODIFY_ETHERNET_IP, EdmInterfaceCode::DISALLOWED_AIRPLANE_MODE,
    EdmInterfaceCode::TELEPHONY_CALL_POLICY, EdmInterfaceCode::DISALLOWED_TELEPHONY_CALL,
    EdmInterfaceCode::TELEPHONY_SMS_POLICY,
    EdmInterfaceCode::DISALLOW_VPN, EdmInterfaceCode::DISALLOWED_EXTERNAL_STORAGE_CARD,
    EdmInterfaceCode::DISALLOWED_RANDOM_MAC_ADDRESS, EdmInterfaceCode::HANG_UP_CALLING,
    EdmInterfaceCode::SET_NETWORK_INTERFACE_CONFIG, EdmInterfaceCode::DISALLOW_USB_SERIAL,
    EdmInterfaceCode::MANAGE_SIM, EdmInterfaceCode::SET_DEFAULT_DATA_SIM,
    EdmInterfaceCode::DISALLOWED_P2P, EdmInterfaceCode::QUERY_TRAFFIC_STATS,
    EdmInterfaceCode::DISALLOWED_TRAFFIC_REDIRECTION,
    EdmInterfaceCode::DISALLOWED_PACKET_FILTERING,
    EdmInterfaceCode::DISALLOWED_PERMISSIVE_USB_DEVICES,
    EdmInterfaceCode::GET_USB_SERIAL_NUMBER,
    EdmInterfaceCode::ALLOWED_ODD_BURN_USB_DEVICES,
    EdmInterfaceCode::ALLOWED_ODD_BURN_USB_DEVICES_FOR_ACCOUNT,
    EdmInterfaceCode::EXTERNAL_STORAGE_INTERCEPT_ENABLE,
    EdmInterfaceCode::EXTERNAL_STORAGE_DEVICE_MOUNT_POLICY,
    EdmInterfaceCode::GET_EXTERNAL_STORAGE_DEVICE_INFOS,
    EdmInterfaceCode::GET_CALL_LOGS,
    EdmInterfaceCode::GET_SMS_MESSAGES,
    EdmInterfaceCode::ALLOWED_HOTSPOT_CLIENT_LIST,
    EdmInterfaceCode::CLEAR_DNS_CACHE,
    EdmInterfaceCode::USB_INTERCEPT_ENABLE,
    EdmInterfaceCode::GET_USB_DEVICE_INFOS,
    EdmInterfaceCode::SET_USB_DEVICE_STATES,
    EdmInterfaceCode::NETWORK_INTERFACE_STATE,
};

std::vector<uint32_t> PluginManager::sysServiceSoCodes_ = {
    EdmInterfaceCode::SET_DATETIME, EdmInterfaceCode::RESET_FACTORY,
    EdmInterfaceCode::DISALLOW_RUNNING_BUNDLES, EdmInterfaceCode::INSTALL_CERTIFICATE,
    EdmInterfaceCode::LOCATION_POLICY, EdmInterfaceCode::MANAGE_AUTO_START_APPS,
    EdmInterfaceCode::FINGERPRINT_AUTH, EdmInterfaceCode::PASSWORD_POLICY,
    EdmInterfaceCode::CLIPBOARD_POLICY, EdmInterfaceCode::MANAGE_KEEP_ALIVE_APPS,
    EdmInterfaceCode::CLEAR_UP_APPLICATION_DATA, EdmInterfaceCode::DISALLOWED_NOTIFICATION,
    EdmInterfaceCode::PERMISSION_MANAGED_STATE, EdmInterfaceCode::ALLOW_RUNNING_BUNDLES,
    EdmInterfaceCode::MANAGE_FREEZE_EXEMPTED_APPS, EdmInterfaceCode::MANAGE_USER_NON_STOP_APPS,
    EdmInterfaceCode::ALLOWED_NOTIFICATION_BUNDLES, EdmInterfaceCode::QUERY_BUNDLE_STATS_INFOS,
    EdmInterfaceCode::DISALLOWED_PERMISSION, EdmInterfaceCode::ALLOWED_PERMISSION_BUNDLE,
    EdmInterfaceCode::USER_EXT_SESSION, EdmInterfaceCode::USER_EXT_CREDENTIAL,
    EdmInterfaceCode::PASSWORD_LAST_CHANGED_TIME, EdmInterfaceCode::FONT_MANAGER,
    EdmInterfaceCode::ALLOWED_PRINTER_IP_ADDRESS_FOR_DEVICE,
    EdmInterfaceCode::ALLOWED_PRINTER_IP_ADDRESS_FOR_ACCOUNT,
    EdmInterfaceCode::GET_CREDENTIAL_ID,
    EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS,
    EdmInterfaceCode::ENABLED_NOTIFICATION_BUNDLES,
    EdmInterfaceCode::INSTALL_DEVICE_CERTIFICATE,
};

std::vector<uint32_t> PluginManager::needExtraSoCodes_ = {
    EdmInterfaceCode::GET_DEVICE_SERIAL, EdmInterfaceCode::GET_DEVICE_NAME,
    EdmInterfaceCode::GET_DEVICE_INFO, EdmInterfaceCode::OPERATE_DEVICE,
    EdmInterfaceCode::SET_OTA_UPDATE_POLICY, EdmInterfaceCode::NOTIFY_UPGRADE_PACKAGES,
    EdmInterfaceCode::GET_EXT_INFO, EdmInterfaceCode::SET_WALL_PAPER,
    EdmInterfaceCode::INSTALL_MARKET_APPS, EdmInterfaceCode::SET_KEY_CODE_POLICYS,
    EdmInterfaceCode::DISABLED_ACTIVATION_LOCK, EdmInterfaceCode::SET_SWITCH_STATUS,
    EdmInterfaceCode::HIDDEN_SETTINGS_MENU, EdmInterfaceCode::ADD_DOCK_APP,
    EdmInterfaceCode::ENABLE_SELF_DEVICE_ADMIN, EdmInterfaceCode::OTA_UPDATE_NONCE,
    EdmInterfaceCode::DISALLOWED_UINPUT, EdmInterfaceCode::LOCAL_HOTA_DOMAIN,
    EdmInterfaceCode::GET_PATCH_INFO, EdmInterfaceCode::DISALLOW_POWER_SAVING_MODE,
    EdmInterfaceCode::GET_SHARED_PATH_LIST, EdmInterfaceCode::DISALLOW_APP_LOCK,
    EdmInterfaceCode::DISALLOW_SAFE_MODE, EdmInterfaceCode::DISALLOWED_RUNNING_APPS
};

std::vector<uint32_t> PluginManager::watermarkSoCodes_ = {
    EdmInterfaceCode::WATERMARK_IMAGE, EdmInterfaceCode::SCREEN_WATERMARK_IMAGE,
};

PluginManager::PluginManager()
{
    EDMLOGI("PluginManager::PluginManager.");
}

PluginManager::~PluginManager()
{
    EDMLOGI("PluginManager::~PluginManager.");
#if !defined(EDM_FUZZ_TEST) && !defined(EDM_UT_TEST)
    NotifyUnloadAllPlugin();
#endif
}

std::shared_ptr<PluginManager> PluginManager::GetInstance()
{
    std::call_once(instanceFlag_, []() {
        if (instance_ == nullptr) {
            instance_.reset(new (std::nothrow) PluginManager());
        }
        IPluginManager::pluginManagerInstance_ = instance_.get();
    });
    return instance_;
}

std::shared_ptr<IPlugin> PluginManager::GetPluginByFuncCode(std::uint32_t funcCode)
{
    EDMLOGI("PluginManager::GetPluginByFuncCode %{public}u", funcCode);
    auto loadRet = LoadPluginByFuncCode(funcCode);
    if (loadRet != ERR_OK) {
        return nullptr;
    }
    FuncCodeUtils::PrintFuncCode(funcCode);
    FuncFlag flag = FuncCodeUtils::GetSystemFlag(funcCode);
    if (flag == FuncFlag::POLICY_FLAG) {
        std::uint32_t code = FuncCodeUtils::GetPolicyCode(funcCode);
        EDMLOGI("PluginManager::code %{public}u", code);
        auto it = pluginsCode_.find(code);
        if (it != pluginsCode_.end()) {
            return it->second;
        }
    }
    EDMLOGI("GetPluginByFuncCode::return nullptr");
    return nullptr;
}

std::shared_ptr<IPlugin> PluginManager::GetPluginByPolicyName(const std::string &policyName)
{
    auto it = pluginsName_.find(policyName);
    if (it != pluginsName_.end()) {
        return it->second;
    }
    return nullptr;
}

std::shared_ptr<IPlugin> PluginManager::GetPluginByCode(std::uint32_t code)
{
    EDMLOGI("PluginManager::code %{public}u", code);
    auto it = pluginsCode_.find(code);
    if (it != pluginsCode_.end()) {
        return it->second;
    }
    EDMLOGI("GetPluginByCode::return nullptr");
    return nullptr;
}

std::shared_ptr<IPluginExecuteStrategy> PluginManager::CreateExecuteStrategy(ExecuteStrategy strategy)
{
    if (strategy == ExecuteStrategy::ENHANCE) {
        return enhanceStrategy_;
    }
    if (strategy == ExecuteStrategy::REPLACE) {
        return replaceStrategy_;
    }
    return singleStrategy_;
}

bool PluginManager::AddPlugin(std::shared_ptr<IPlugin> plugin)
{
    if (plugin == nullptr) {
        return false;
    }
    EDMLOGI("AddPlugin %{public}d", plugin->GetCode());
    std::vector<IPlugin::PolicyPermissionConfig> configs = plugin->GetAllPermission();
    if (configs.empty()) {
        return false;
    }
    pluginsCode_.insert(std::make_pair(plugin->GetCode(), plugin));
    pluginsName_.insert(std::make_pair(plugin->GetPolicyName(), plugin));
    if (extensionPluginMap_.find(plugin->GetCode()) != extensionPluginMap_.end()) {
        EDMLOGI("PluginManager::AddPlugin %{public}d add extension plugin %{public}d", plugin->GetCode(),
            extensionPluginMap_[plugin->GetCode()]);
        plugin->SetExtensionPlugin(GetPluginByCode(extensionPluginMap_[plugin->GetCode()]));
    }
    if (executeStrategyMap_.find(plugin->GetCode()) != executeStrategyMap_.end()) {
        plugin->SetExecuteStrategy(CreateExecuteStrategy(executeStrategyMap_[plugin->GetCode()]));
    } else {
        plugin->SetExecuteStrategy(CreateExecuteStrategy(ExecuteStrategy::SINGLE));
    }
    return true;
}

bool PluginManager::AddExtensionPlugin(std::shared_ptr<IPlugin> extensionPlugin, uint32_t basicPluginCode,
    ExecuteStrategy strategy)
{
    if (AddPlugin(extensionPlugin)) {
        auto basicPlugin = GetPluginByCode(basicPluginCode);
        if (basicPlugin != nullptr) {
            EDMLOGI("PluginManager::AddExtensionPlugin %{public}d add extension plugin %{public}d", basicPluginCode,
                extensionPlugin->GetCode());
            basicPlugin->SetExtensionPlugin(extensionPlugin);
            basicPlugin->SetExecuteStrategy(CreateExecuteStrategy(strategy));
        }
        extensionPlugin->SetBasicPluginCode(basicPluginCode);
        extensionPlugin->SetPluginType(IPlugin::PluginType::EXTENSION);
        extensionPluginMap_.insert(std::make_pair(basicPluginCode, extensionPlugin->GetCode()));
        executeStrategyMap_.insert(std::make_pair(basicPluginCode, strategy));
        return true;
    }
    return false;
}

void PluginManager::LoadAllPlugin()
{
    LoadPlugin(SONAME::DEVICE_CORE_PLUGIN_SO);
    LoadPlugin(SONAME::COMMUNICATION_PLUGIN_SO);
    LoadPlugin(SONAME::SYS_SERVICE_PLUGIN_SO);
    LoadPlugin(SONAME::NEED_EXTRA_PLUGIN_SO);
    LoadExtraPlugin();
}

void PluginManager::LoadExtraPlugin()
{
    EDMLOGI("PluginManager::LoadExtraPlugin start.");
    DIR *dir = opendir(PLUGIN_DIR);
    if (dir == nullptr) {
        EDMLOGE("PluginManager::LoadPlugin open edm_plugin dir fail.");
        return;
    }
    struct dirent *entry;
    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_type == DT_REG && IsExtraPlugin(entry->d_name)) {
            LoadPlugin(entry->d_name);
        }
    }
    closedir(dir);
}

bool PluginManager::IsExtraPlugin(const std::string &soName)
{
    return soName != SONAME::DEVICE_CORE_PLUGIN_SO
        && soName != SONAME::COMMUNICATION_PLUGIN_SO
        && soName != SONAME::SYS_SERVICE_PLUGIN_SO
        && soName != SONAME::NEED_EXTRA_PLUGIN_SO
        && soName != SONAME::WATERMARK_PLUGIN_SO
        && soName != SONAME::OLD_EDM_PLUGIN_SO;
}

ErrCode PluginManager::LoadPluginByFuncCode(uint32_t funcCode)
{
    std::uint32_t code = FuncCodeUtils::GetPolicyCode(funcCode);
    return LoadPluginByCode(code);
}

ErrCode PluginManager::LoadPluginByCode(uint32_t code)
{
    if (code > EdmInterfaceCode::POLICY_CODE_END) {
        LoadExtraPlugin();
        return ERR_OK;
    }
    std::string soName;
    if (!GetSoNameByCode(code, soName)) {
        EDMLOGE("PluginManager::LoadPluginByCode soname not found");
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    if (soName == SONAME::NEED_EXTRA_PLUGIN_SO) {
        LoadExtraPlugin();
    }
    LoadPlugin(soName);
    return ERR_OK;
}

void PluginManager::LoadPlugin(const std::string &soName)
{
    if (soName.empty()) {
        EDMLOGE("PluginManager::LoadPlugin soName empty");
        return;
    }
    EDMLOGI("PluginManager::LoadPlugin soName %{public}s", soName.c_str());
    auto soLoadIter = soLoadStateMap_.find(soName);
    if (soLoadIter == soLoadStateMap_.end()) {
        soLoadStateMap_[soName] = std::make_shared<SoLoadState>();
    }
    std::shared_ptr<SoLoadState> loadStatePtr = soLoadStateMap_[soName];
    loadStatePtr->lastCallTime = std::chrono::system_clock::now();
    if (loadStatePtr->pluginHasInit) {
        std::unique_lock<std::mutex> lock(loadStatePtr->waitMutex);
        loadStatePtr->notifySignal = true;
        loadStatePtr->waitSignal.notify_one();
    } else {
        EDMLOGI("PluginManager::DlopenPlugin soName %{public}s", soName.c_str());
        DlopenPlugin(PLUGIN_DIR + soName, loadStatePtr);
        loadStatePtr->pluginHasInit = true;
#ifndef EDM_UT_TEST
        std::thread timerThread([=]() {
            this->UnloadPluginTask(soName, loadStatePtr);
        });
        timerThread.detach();
#endif
    }
}

void PluginManager::UnloadPluginTask(const std::string &soName, std::shared_ptr<SoLoadState> loadStatePtr)
{
    while (loadStatePtr->pluginHasInit) {
        bool wokenByNotify = false;
        {
            std::unique_lock<std::mutex> lock(loadStatePtr->waitMutex);
            loadStatePtr->notifySignal = false;
            wokenByNotify = loadStatePtr->waitSignal.wait_for(lock, std::chrono::milliseconds(TIMER_TIMEOUT),
                [=] { return loadStatePtr->notifySignal; });
        }
        if (wokenByNotify) {
            continue;
        }
        std::unique_lock<std::shared_timed_mutex> pinLock(soPinMutex_, std::defer_lock);
        if (!pinLock.try_lock_for(std::chrono::milliseconds(LOCK_TIMEOUT))) {
            EDMLOGW("UnloadPluginTask: acquire soPinMutex_ timeout, skip unloading %{public}s", soName.c_str());
            continue;
        }
        std::unique_lock<std::shared_timed_mutex> lock(mutexLock_, std::defer_lock);
        if (!lock.try_lock_for(std::chrono::milliseconds(LOCK_TIMEOUT))) {
            EDMLOGW("UnloadPluginTask: acquire mutexLock_ timeout, skip unloading %{public}s", soName.c_str());
            continue;
        }
        auto now = std::chrono::system_clock::now();
        auto diffTime = std::chrono::duration_cast<std::chrono::milliseconds>(now - loadStatePtr->lastCallTime).count();
        if (diffTime >= std::chrono::milliseconds(TIMER_TIMEOUT).count()) {
            if (UnloadPlugin(soName)) {
                loadStatePtr->pluginHasInit = false;
            }
        }
    }
}

void PluginManager::DlopenPlugin(const std::string &pluginPath, std::shared_ptr<SoLoadState> loadStatePtr)
{
    void *handle = dlopen(pluginPath.c_str(), RTLD_LAZY);
    if (!handle) {
        EDMLOGE("PluginManager::open plugin so fail. %{public}s.", dlerror());
        return;
    }
    loadStatePtr->pluginHandles = handle;
}

bool PluginManager::GetSoNameByCode(std::uint32_t code, std::string &soName)
{
    auto deviceCoreIter = std::find(deviceCoreSoCodes_.begin(), deviceCoreSoCodes_.end(), code);
    if (deviceCoreIter != deviceCoreSoCodes_.end()) {
        soName = SONAME::DEVICE_CORE_PLUGIN_SO;
        return true;
    }
    auto communicationIter = std::find(communicationSoCodes_.begin(), communicationSoCodes_.end(), code);
    if (communicationIter != communicationSoCodes_.end()) {
        soName = SONAME::COMMUNICATION_PLUGIN_SO;
        return true;
    }
    auto sysServiceIter = std::find(sysServiceSoCodes_.begin(), sysServiceSoCodes_.end(), code);
    if (sysServiceIter != sysServiceSoCodes_.end()) {
        soName = SONAME::SYS_SERVICE_PLUGIN_SO;
        return true;
    }
    auto needExtraIter = std::find(needExtraSoCodes_.begin(), needExtraSoCodes_.end(), code);
    if (needExtraIter != needExtraSoCodes_.end()) {
        soName = SONAME::NEED_EXTRA_PLUGIN_SO;
        return true;
    }
    auto watermarkIter = std::find(watermarkSoCodes_.begin(), watermarkSoCodes_.end(), code);
    if (watermarkIter != watermarkSoCodes_.end()) {
        soName = SONAME::WATERMARK_PLUGIN_SO;
        return true;
    }
    return false;
}

// LCOV_EXCL_START
bool PluginManager::UnloadPlugin(const std::string &soName)
{
    EDMLOGI("PluginManager::UnloadPlugin soName: %{public}s.", soName.c_str());
    std::vector<uint32_t>* targetVec = nullptr;
    std::vector<uint32_t> extraPluginCodeList;
    if (soName == SONAME::DEVICE_CORE_PLUGIN_SO) {
        targetVec = &deviceCoreSoCodes_;
    } else if (soName == SONAME::COMMUNICATION_PLUGIN_SO) {
        targetVec = &communicationSoCodes_;
    } else if (soName == SONAME::SYS_SERVICE_PLUGIN_SO) {
        targetVec = &sysServiceSoCodes_;
    } else if (soName == SONAME::NEED_EXTRA_PLUGIN_SO) {
        targetVec = &needExtraSoCodes_;
    } else if (soName == SONAME::WATERMARK_PLUGIN_SO) {
        targetVec = &watermarkSoCodes_;
    } else {
        targetVec = &extraPluginCodeList;
        GetExtraPluginCodeList(targetVec);
        if (ExtraHasPersistPlugin(*targetVec)) {
            return false;
        }
        extensionPluginMap_.clear();
        executeStrategyMap_.clear();
    }
    if (HasPersistPlugin(*targetVec)) {
        return false;
    }

    for (const auto& code : *targetVec) {
        RemovePlugin(GetPluginByCode(code));
    }
    if (soLoadStateMap_.find(soName) == soLoadStateMap_.end()) {
        EDMLOGE("PluginManager::UnloadPlugin this so:%{public}s not find", soName.c_str());
        return true;
    }
    std::shared_ptr<SoLoadState> loadStatePtr = soLoadStateMap_[soName];
#ifndef EDM_UT_TEST
    if (loadStatePtr == nullptr || loadStatePtr->pluginHandles == nullptr) {
        EDMLOGE("PluginManager::UnloadPlugin %{public}s handle nullptr", soName.c_str());
        return true;
    }
    int result = dlclose(loadStatePtr->pluginHandles);
    if (result != 0) {
        EDMLOGE("PluginManager::UnloadPlugin %{public}s close lib failed: %{public}s.", soName.c_str(), dlerror());
    } else {
        EDMLOGI("PluginManager::UnloadPlugin %{public}s close lib success", soName.c_str());
    }
#endif
    soLoadStateMap_.erase(soName);
    return true;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
bool PluginManager::ExtraHasPersistPlugin(std::vector<uint32_t> targetVec)
{
    for (const auto& code : targetVec) {
        auto plugin = GetPluginByCode(code);
        if (plugin != nullptr && !plugin->GetPluginUnloadFlag()) {
            EDMLOGW("PluginManager::UnloadPlugin this plugin:%{public}d need persist", code);
            return true;
        }
    }
    return false;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
bool PluginManager::HasPersistPlugin(std::vector<uint32_t> targetVec)
{
    for (const auto& code : targetVec) {
        std::uint32_t extensionCode;
        auto it = extensionPluginMap_.find(code);
        if (it != extensionPluginMap_.end()) {
            extensionCode = it->second;
            auto extensionPlugin = GetPluginByCode(extensionCode);
            if (extensionPlugin != nullptr && !extensionPlugin->GetPluginUnloadFlag()) {
                EDMLOGW("PluginManager::UnloadPlugin this extension plugin:%{public}d need persist", extensionCode);
                return true;
            }
        }

        auto plugin = GetPluginByCode(code);
        if (plugin != nullptr && !plugin->GetPluginUnloadFlag()) {
            EDMLOGW("PluginManager::UnloadPlugin this plugin:%{public}d need persist", code);
            return true;
        }
    }
    return false;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void PluginManager::GetExtraPluginCodeList(std::vector<uint32_t>* targetVec)
{
    for (const auto& it : pluginsCode_) {
        if (it.first > EdmInterfaceCode::POLICY_CODE_END) {
            targetVec->push_back(it.first);
        }
    }
    for (const auto& it : extensionPluginMap_) {
        targetVec->push_back(it.second);
    }
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void PluginManager::RemovePlugin(std::shared_ptr<IPlugin> plugin)
{
    if (plugin == nullptr) {
        return;
    }
    extensionPluginMap_.erase(plugin->GetCode());
    plugin->ResetExtensionPlugin();
    std::vector<IPlugin::PolicyPermissionConfig> configs = plugin->GetAllPermission();
    if (configs.empty()) {
        return;
    }
    pluginsCode_.erase(plugin->GetCode());
    pluginsName_.erase(plugin->GetPolicyName());
    auto basicPlugin = GetPluginByCode(plugin->GetBasicPluginCode());
    if (basicPlugin != nullptr) {
        basicPlugin->ResetExtensionPlugin();
    }
    plugin.reset();
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void PluginManager::NotifyUnloadAllPlugin()
{
    std::unique_lock<std::shared_timed_mutex> lock(mutexLock_);
    for (const auto& it : soLoadStateMap_) {
        auto state = it.second;
        if (state != nullptr && state->pluginHasInit) {
            state->pluginHasInit = false;
            std::unique_lock<std::mutex> lock(state->waitMutex);
            state->notifySignal = true;
            state->lastCallTime = std::chrono::system_clock::time_point(std::chrono::milliseconds(0));
            state->waitSignal.notify_one();
        }
    }
}
// LCOV_EXCL_STOP

void PluginManager::DumpPluginConfig(IPlugin::PolicyPermissionConfig config)
{
    std::string permissionStr;
    permissionStr.append("Type Permissions:");
    for (const auto &typePermission : config.typePermissions) {
        permissionStr.append("PermissionType: ");
        if (typePermission.first == IPlugin::PermissionType::NORMAL_DEVICE_ADMIN) {
            permissionStr.append("NORMAL_DEVICE_ADMIN:");
        }
        if (typePermission.first == IPlugin::PermissionType::SUPER_DEVICE_ADMIN) {
            permissionStr.append("SUPER_DEVICE_ADMIN:");
        }
        if (typePermission.first == IPlugin::PermissionType::BYOD_DEVICE_ADMIN) {
            permissionStr.append("BYOD_DEVICE_ADMIN:");
        }
        permissionStr.append(typePermission.second);
    }
    permissionStr.append("Tag Permissions:");
    for (const auto &tagPermission : config.tagPermissions) {
        permissionStr.append("ApiTag: ");
        permissionStr.append(tagPermission.first);
        for (const auto &tag : tagPermission.second) {
            if (tag.first == IPlugin::PermissionType::NORMAL_DEVICE_ADMIN) {
                permissionStr.append("NORMAL_DEVICE_ADMIN:");
            }
            if (tag.first == IPlugin::PermissionType::SUPER_DEVICE_ADMIN) {
                permissionStr.append("SUPER_DEVICE_ADMIN:");
            }
            if (tag.first == IPlugin::PermissionType::BYOD_DEVICE_ADMIN) {
                permissionStr.append("BYOD_DEVICE_ADMIN:");
            }
            permissionStr.append(tag.second);
        }
    }
    EDMLOGI("Config permission:%{public}s", permissionStr.c_str());
}

void PluginManager::DumpPlugin()
{
    DumpPluginInner(pluginsCode_, pluginsName_);
}

void PluginManager::DumpPluginInner(std::map<std::uint32_t, std::shared_ptr<IPlugin>> pluginsCode,
    std::map<std::string, std::shared_ptr<IPlugin>> pluginsName)
{
    for (auto it = pluginsCode.begin(); it != pluginsCode.end(); it++) {
        std::vector<IPlugin::PolicyPermissionConfig> configs = it->second->GetAllPermission();
        EDMLOGI("PluginManager::Dump plugins_code.code:%{public}u,name:%{public}s", it->first,
            it->second->GetPolicyName().c_str());
        for (auto &config : configs) {
            DumpPluginConfig(config);
        }
    }
    for (auto it = pluginsName.begin(); it != pluginsName.end(); it++) {
        std::vector<IPlugin::PolicyPermissionConfig> configs = it->second->GetAllPermission();
        EDMLOGI("PluginManager::Dump plugins_name.name:%{public}s,code:%{public}u", it->first.c_str(),
            it->second->GetCode());
        for (auto &config : configs) {
            DumpPluginConfig(config);
        }
    }
}

ErrCode PluginManager::UpdateDevicePolicy(uint32_t code, const std::string &bundleName,
    MessageParcel &data, MessageParcel &reply, int32_t userId)
{
    std::shared_ptr<IPlugin> plugin;
    {
        std::unique_lock<std::shared_timed_mutex> lock(mutexLock_);
        plugin = GetPluginByFuncCode(code);
        if (plugin == nullptr) {
            EDMLOGW("UpdateDevicePolicy: get plugin by funcCode failed: %{public}d.", code);
            return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
        }
    }
    std::shared_lock<std::shared_timed_mutex> pinLock(soPinMutex_);
    std::unique_lock<std::mutex> codeLock;
    if (plugin->NeedSavePolicy()) {
        int32_t groupId = ConflictGroupRegistry::GetInstance().GetConflictGroupId(FuncCodeUtils::GetPolicyCode(code));
        codeLock = std::unique_lock<std::mutex>(policyStripes_[groupId]);
    }
    std::string policyName = plugin->GetPolicyName();
    std::string oldCombinePolicy;
    PolicyManager::GetInstance()->GetPolicy("", policyName, oldCombinePolicy, userId);
    HandlePolicyData handlePolicyData{"", "", false, bundleName};
    PolicyManager::GetInstance()->GetPolicy(bundleName, policyName, handlePolicyData.policyData, userId);
    plugin->GetOthersMergePolicyData(bundleName, userId, handlePolicyData.mergePolicyData);
    ErrCode ret = plugin->GetExecuteStrategy()->OnSetExecute(code, data, reply, handlePolicyData, userId);
    if (FAILED(ret)) {
        EDMLOGW("UpdateDevicePolicy: OnHandlePolicy failed");
        return ret;
    }
    EDMLOGI("UpdateDevicePolicy: isChanged:%{public}d, needSave:%{public}d", handlePolicyData.isChanged,
        plugin->NeedSavePolicy());
    bool isGlobalChanged = false;
    if (plugin->NeedSavePolicy() && handlePolicyData.isChanged) {
        PolicyManager::GetInstance()->SetPolicy(bundleName, policyName, handlePolicyData.policyData,
            handlePolicyData.mergePolicyData, userId);
        isGlobalChanged = (oldCombinePolicy != handlePolicyData.mergePolicyData);
        if (handlePolicyData.mergePolicyData.empty()) {
            EDMLOGI("UpdateDevicePolicy: policy cleared, unsubscribe events for %{public}s",
                policyName.c_str());
            plugin->UnsubscribeEvent();
        } else {
            plugin->SubscribeEvent();
        }
    }
    plugin->OnHandlePolicyDone(code, bundleName, isGlobalChanged, userId);
    return ERR_OK;
}

ErrCode PluginManager::GetPolicy(uint32_t funcCode, const std::string &bundleName, MessageParcel &data,
    MessageParcel &reply, int32_t userId)
{
    std::shared_ptr<IPlugin> plugin;
    {
        std::unique_lock<std::shared_timed_mutex> lock(mutexLock_);
        plugin = GetPluginByFuncCode(funcCode);
        if (plugin == nullptr) {
            EDMLOGE("PluginManager::GetPolicy get plugin by funcCode fail: %{public}u.", funcCode);
            return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
        }
    }
    std::shared_lock<std::shared_timed_mutex> pinLock(soPinMutex_);
    std::string policyValue;
    if (plugin->NeedSavePolicy()) {
        PolicyManager::GetInstance()->GetPolicy(bundleName, plugin->GetPolicyName(), policyValue, userId);
    }
    auto ret = plugin->GetExecuteStrategy()->OnGetExecute(funcCode, policyValue, data, reply, userId);
    return ret;
}

// LCOV_EXCL_START
ErrCode PluginManager::RemoveAdminItem(const std::string &adminName, const std::string &policyName,
    const std::string &policyValue, int32_t userId)
{
    std::shared_ptr<IPlugin> plugin;
    {
        std::unique_lock<std::shared_timed_mutex> autoLock(mutexLock_);
        LoadAllPlugin();
        plugin = GetPluginByPolicyName(policyName);
        if (plugin == nullptr) {
            EDMLOGW("RemoveAdminItem: Get plugin by policyName failed: %{public}s", policyName.c_str());
            return ERR_EDM_GET_PLUGIN_MGR_FAILED;
        }
    }
    std::shared_lock<std::shared_timed_mutex> pinLock(soPinMutex_);
    std::unique_lock<std::mutex> codeLock;
    if (plugin->NeedSavePolicy()) {
        int32_t groupId = ConflictGroupRegistry::GetInstance().GetConflictGroupId(plugin->GetCode());
        codeLock = std::unique_lock<std::mutex>(policyStripes_[groupId]);
    }
    auto funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, plugin->GetCode());
    std::string mergedPolicyData;
    plugin->GetOthersMergePolicyData(adminName, userId, mergedPolicyData);
    ErrCode ret = plugin->GetExecuteStrategy()->OnAdminRemoveExecute(funcCode, adminName, policyValue, mergedPolicyData,
        userId);
    if (ret != ERR_OK) {
        EDMLOGW("RemoveAdminItem: OnAdminRemove failed, admin:%{public}s, value:%{public}s, res:%{public}d.",
            adminName.c_str(), policyValue.c_str(), ret);
    }
    if (plugin->NeedSavePolicy()) {
        ErrCode setRet = ERR_OK;
        std::unordered_map<std::string, std::string> adminListMap;
        ret = PolicyManager::GetInstance()->GetAdminByPolicyName(policyName, adminListMap, userId);
        if ((ret == ERR_EDM_POLICY_NOT_FOUND) || adminListMap.empty()) {
            setRet = PolicyManager::GetInstance()->SetPolicy("", policyName, "", "", userId);
        } else {
            setRet = PolicyManager::GetInstance()->SetPolicy(adminName, policyName, "", mergedPolicyData, userId);
        }

        if (FAILED(setRet)) {
            EDMLOGW("RemoveAdminItem: DeleteAdminPolicy failed, admin:%{public}s, policy:%{public}s, res:%{public}d.",
                adminName.c_str(), policyName.c_str(), ret);
            return ERR_EDM_DEL_ADMIN_FAILED;
        }
    }
    plugin->OnAdminRemoveDone(adminName, policyValue, userId);
    std::string currentMerge;
    PolicyManager::GetInstance()->GetPolicy("", policyName, currentMerge, userId);
    if (currentMerge.empty()) {
        EDMLOGI("RemoveAdminItem: policy fully removed, unsubscribe events for %{public}s",
            policyName.c_str());
        plugin->UnsubscribeEvent();
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

ErrCode PluginManager::ReplayDisallowedRunningAppsOnInstall(const std::string &bundleName, int32_t userId)
{
    if (bundleName.empty() || userId < 0) {
        EDMLOGW("ReplayDisallowedRunningAppsOnInstall: invalid param, bundle empty:%{public}d, userId:%{public}d",
            bundleName.empty() ? 1 : 0, userId);
        return ERR_EDM_HANDLE_POLICY_FAILED;
    }
    uint32_t funcCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
    std::shared_ptr<IPlugin> plugin;
    {
        std::unique_lock<std::shared_timed_mutex> lock(mutexLock_);
        plugin = GetPluginByFuncCode(funcCode);
        if (plugin == nullptr) {
            EDMLOGW("ReplayDisallowedRunningAppsOnInstall: get plugin failed, funcCode=%{public}u", funcCode);
            return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
        }
    }
    std::shared_lock<std::shared_timed_mutex> pinLock(soPinMutex_);
    std::unique_lock<std::mutex> codeLock;
    if (plugin->NeedSavePolicy()) {
        int32_t groupId = ConflictGroupRegistry::GetInstance().GetConflictGroupId(
            FuncCodeUtils::GetPolicyCode(funcCode));
        codeLock = std::unique_lock<std::mutex>(policyStripes_[groupId]);
    }
    std::string policyName = plugin->GetPolicyName();
    auto policyMgr = PolicyManager::GetInstance();
    if (policyMgr == nullptr) {
        EDMLOGE("ReplayDisallowedRunningAppsOnInstall: policy manager is null");
        return ERR_EDM_HANDLE_POLICY_FAILED;
    }
    std::string mergedPolicy;
    ErrCode getRet = policyMgr->GetPolicy("", policyName, mergedPolicy, userId);
    if (FAILED(getRet)) {
        EDMLOGI("ReplayDisallowedRunningAppsOnInstall: get merged policy failed, skip. bundle=%{public}s, "
            "userId=%{public}d, ret=%{public}d",
            bundleName.c_str(), userId, getRet);
        return ERR_OK;
    }
    if (!PolicyDataContainsBundle(mergedPolicy, bundleName)) {
        EDMLOGI("ReplayDisallowedRunningAppsOnInstall: bundle not in merged policy, skip. bundle=%{public}s, "
            "userId=%{public}d",
            bundleName.c_str(), userId);
        return ERR_OK;
    }
    auto strategy = plugin->GetExecuteStrategy();
    if (strategy == nullptr) {
        EDMLOGE("ReplayDisallowedRunningAppsOnInstall: execute strategy is null, funcCode=%{public}u", funcCode);
        CleanDisallowedRunningAppsOnReplayFailed(policyName, bundleName, userId);
        return ERR_EDM_HANDLE_POLICY_FAILED;
    }

    MessageParcel data;
    MessageParcel reply;
    std::vector<std::string> replayData = {bundleName};
    if (!data.WriteStringVector(replayData)) {
        EDMLOGE("ReplayDisallowedRunningAppsOnInstall: write parcel failed, bundle=%{public}s", bundleName.c_str());
        CleanDisallowedRunningAppsOnReplayFailed(policyName, bundleName, userId);
        return ERR_EDM_OPERATE_PARCEL;
    }
    HandlePolicyData handlePolicyData{"", "", false, ""};
    ErrCode ret = strategy->OnSetExecute(funcCode, data, reply, handlePolicyData, userId);
    bool resultContainsBundle = PolicyDataContainsBundle(handlePolicyData.policyData, bundleName) ||
        PolicyDataContainsBundle(handlePolicyData.mergePolicyData, bundleName);
    if (SUCCEEDED(ret) && resultContainsBundle) {
        EDMLOGI("ReplayDisallowedRunningAppsOnInstall: replay success. bundle=%{public}s, userId=%{public}d",
            bundleName.c_str(), userId);
        return ERR_OK;
    }
    EDMLOGW("ReplayDisallowedRunningAppsOnInstall: replay failed, start cleanup. bundle=%{public}s, userId=%{public}d, "
        "ret=%{public}d, contains=%{public}d",
        bundleName.c_str(), userId, ret, resultContainsBundle ? 1 : 0);
    CleanDisallowedRunningAppsOnReplayFailed(policyName, bundleName, userId);
    if (FAILED(ret)) {
        return ret;
    }
    return ERR_EDM_HANDLE_POLICY_FAILED;
}

void PluginManager::CleanDisallowedRunningAppsOnReplayFailed(const std::string &policyName,
    const std::string &bundleName, int32_t userId)
{
    auto policyMgr = PolicyManager::GetInstance();
    if (policyMgr == nullptr) {
        EDMLOGE("CleanDisallowedRunningAppsOnReplayFailed: policy manager is null");
        return;
    }
    AdminValueItemsMap adminValues;
    ErrCode getRet = policyMgr->GetAdminByPolicyName(policyName, adminValues, userId);
    if (FAILED(getRet) && getRet != ERR_EDM_POLICY_NOT_FOUND) {
        EDMLOGE("CleanDisallowedRunningAppsOnReplayFailed: get admin policy failed, policy=%{public}s, "
            "userId=%{public}d, ret=%{public}d",
            policyName.c_str(), userId, getRet);
        return;
    }
    if (adminValues.empty()) {
        std::string mergedPolicy;
        if (FAILED(policyMgr->GetPolicy("", policyName, mergedPolicy, userId)) ||
            !PolicyDataContainsBundle(mergedPolicy, bundleName)) {
            EDMLOGI("CleanDisallowedRunningAppsOnReplayFailed: no admin or merged policy contains bundle, "
                "bundle=%{public}s, policy=%{public}s, userId=%{public}d",
                bundleName.c_str(), policyName.c_str(), userId);
            return;
        }
        ErrCode ret = policyMgr->SetPolicy("", policyName, "", "", userId);
        if (FAILED(ret)) {
            EDMLOGE("CleanDisallowedRunningAppsOnReplayFailed: clear merged policy failed, policy=%{public}s, "
                "bundle=%{public}s, userId=%{public}d, ret=%{public}d",
                policyName.c_str(), bundleName.c_str(), userId, ret);
            return;
        }
        EDMLOGI("CleanDisallowedRunningAppsOnReplayFailed: cleared stale merged policy, policy=%{public}s, "
            "bundle=%{public}s, userId=%{public}d",
            policyName.c_str(), bundleName.c_str(), userId);
        return;
    }

    struct PolicyUpdate {
        std::string adminName;
        std::string policyValue;
    };
    auto serializer = ArrayStringSerializer::GetInstance();
    std::vector<PolicyUpdate> updates;
    std::set<std::string> mergedApps;
    for (const auto &entry : adminValues) {
        std::vector<std::string> apps;
        if (!serializer->Deserialize(entry.second, apps)) {
            EDMLOGE("CleanDisallowedRunningAppsOnReplayFailed: deserialize admin policy failed, admin=%{public}s, "
                "policy=%{public}s, userId=%{public}d",
                entry.first.c_str(), policyName.c_str(), userId);
            return;
        }
        auto removeIt = std::remove(apps.begin(), apps.end(), bundleName);
        if (removeIt != apps.end()) {
            apps.erase(removeIt, apps.end());
            std::string newPolicyValue;
            if (!serializer->Serialize(apps, newPolicyValue)) {
                EDMLOGE("CleanDisallowedRunningAppsOnReplayFailed: serialize admin policy failed, admin=%{public}s, "
                    "policy=%{public}s, userId=%{public}d",
                    entry.first.c_str(), policyName.c_str(), userId);
                return;
            }
            updates.push_back(PolicyUpdate{entry.first, newPolicyValue});
        }
        mergedApps.insert(apps.begin(), apps.end());
    }
    std::vector<std::string> mergedList(mergedApps.begin(), mergedApps.end());
    std::string mergedPolicy;
    if (!serializer->Serialize(mergedList, mergedPolicy)) {
        EDMLOGE("CleanDisallowedRunningAppsOnReplayFailed: serialize merged policy failed, policy=%{public}s, "
            "userId=%{public}d",
            policyName.c_str(), userId);
        return;
    }
    if (updates.empty()) {
        std::string currentMerged;
        if (SUCCEEDED(policyMgr->GetPolicy("", policyName, currentMerged, userId)) &&
            currentMerged == mergedPolicy) {
            EDMLOGI("CleanDisallowedRunningAppsOnReplayFailed: no admin policy contains bundle, merged policy "
                "unchanged, bundle=%{public}s, policy=%{public}s, userId=%{public}d",
                bundleName.c_str(), policyName.c_str(), userId);
            return;
        }
        ErrCode ret = policyMgr->SetPolicy("", policyName, "", mergedPolicy, userId);
        if (FAILED(ret)) {
            EDMLOGE("CleanDisallowedRunningAppsOnReplayFailed: update merged policy failed, policy=%{public}s, "
                "bundle=%{public}s, userId=%{public}d, ret=%{public}d",
                policyName.c_str(), bundleName.c_str(), userId, ret);
            return;
        }
        EDMLOGI("CleanDisallowedRunningAppsOnReplayFailed: synced merged policy without bundle, bundle=%{public}s, "
            "policy=%{public}s, userId=%{public}d",
            bundleName.c_str(), policyName.c_str(), userId);
        return;
    }
    for (const auto &update : updates) {
        ErrCode ret = policyMgr->SetPolicy(update.adminName, policyName, update.policyValue, mergedPolicy, userId);
        if (FAILED(ret)) {
            EDMLOGE("CleanDisallowedRunningAppsOnReplayFailed: update policy failed, admin=%{public}s, "
                "policy=%{public}s, bundle=%{public}s, userId=%{public}d, ret=%{public}d",
                update.adminName.c_str(), policyName.c_str(), bundleName.c_str(), userId, ret);
            return;
        }
        if (!MergedPolicyMatches(*policyMgr, policyName, mergedPolicy, userId)) {
            EDMLOGE("CleanDisallowedRunningAppsOnReplayFailed: merged policy sync verify failed, admin=%{public}s, "
                "policy=%{public}s, bundle=%{public}s, userId=%{public}d",
                update.adminName.c_str(), policyName.c_str(), bundleName.c_str(), userId);
            return;
        }
        EDMLOGI("CleanDisallowedRunningAppsOnReplayFailed: removed bundle from admin policy, admin=%{public}s, "
            "policy=%{public}s, bundle=%{public}s, userId=%{public}d",
            update.adminName.c_str(), policyName.c_str(), bundleName.c_str(), userId);
    }
}

void PluginManager::CallOnOtherServiceStart(uint32_t interfaceCode, int32_t systemAbilityId)
{
    EDMLOGI("PluginManager::CallOnOtherServiceStart %{public}d", interfaceCode);
    std::unique_lock<std::shared_timed_mutex> autoLock(mutexLock_);
    auto ret = LoadPluginByCode(interfaceCode);
    if (ret != ERR_OK) {
        return;
    }
    auto plugin = GetPluginByCode(interfaceCode);
    if (plugin == nullptr) {
        EDMLOGE("CallOnOtherServiceStart get Plugin by code fail: %{public}u", interfaceCode);
        return;
    }
    plugin->OnOtherServiceStart(systemAbilityId);
}

// LCOV_EXCL_START
void PluginManager::CallOnHandlePolicy(uint32_t funcCode, const std::string &adminName,
    MessageParcel &data, int32_t userId)
{
    EDMLOGI("PluginManager::CallOnHandlePolicy funcCode=%{public}u admin=%{public}s",
        funcCode, adminName.c_str());
    std::shared_ptr<IPlugin> plugin;
    {
        std::unique_lock<std::shared_timed_mutex> lock(mutexLock_);
        plugin = GetPluginByFuncCode(funcCode);
        if (plugin == nullptr) {
            EDMLOGW("CallOnHandlePolicy: get plugin by funcCode fail: %{public}u", funcCode);
            return;
        }
    }
    std::shared_lock<std::shared_timed_mutex> pinLock(soPinMutex_);
    MessageParcel reply;
    HandlePolicyData handlePolicyData{"", "", false, adminName};
    ErrCode ret = plugin->GetExecuteStrategy()->OnSetExecute(funcCode, data, reply, handlePolicyData, userId);
    if (FAILED(ret)) {
        EDMLOGW("CallOnHandlePolicy: OnHandlePolicy failed, ret=%{public}d", ret);
    }
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void PluginManager::OnInitExecute(uint32_t interfaceCode, const std::vector<std::string> &bundleNames, int32_t userId)
{
    EDMLOGI("PluginManager::OnInitExecute %{public}u", interfaceCode);
    std::unique_lock<std::shared_timed_mutex> autoLock(mutexLock_);
    auto ret = LoadPluginByCode(interfaceCode);
    if (ret != ERR_OK) {
        return;
    }
    auto plugin = GetPluginByCode(interfaceCode);
    if (plugin == nullptr) {
        EDMLOGE("OnInitExecute get Plugin by code fail: %{public}u.", interfaceCode);
        return;
    }
    auto funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, interfaceCode);
    for (const std::string &bundleName : bundleNames) {
        plugin->GetExecuteStrategy()->OnInitExecute(funcCode, bundleName, userId);
    }
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void PluginManager::DispatchForAdmins(const std::shared_ptr<IPlugin> &plugin, const std::string &policyName,
    uint32_t funcCode, const EdmEventData &data, int32_t userId)
{
    AdminValueItemsMap adminValues;
    PolicyManager::GetInstance()->GetAdminByPolicyName(policyName, adminValues, userId);
    for (const auto &adminEntry : adminValues) {
        const std::string &adminName = adminEntry.first;
        std::string oldCombinePolicy;
        PolicyManager::GetInstance()->GetPolicy("", policyName, oldCombinePolicy, userId);
        HandlePolicyData handlePolicyData{"", "", false};
        handlePolicyData.policyData = adminEntry.second;
        plugin->GetOthersMergePolicyData(adminName, userId, handlePolicyData.mergePolicyData);
        plugin->GetExecuteStrategy()->OnPluginEventExecute(adminName, funcCode, handlePolicyData, data, userId);
        if (plugin->NeedSavePolicy()) {
            PolicyManager::GetInstance()->SetPolicy(adminName, policyName, handlePolicyData.policyData,
                handlePolicyData.mergePolicyData, userId);
            if (handlePolicyData.mergePolicyData.empty()) {
                EDMLOGI("DispatchPluginEvent: policy cleared, unsubscribe for %{public}s", policyName.c_str());
                plugin->UnsubscribeEvent();
            }
        }
    }
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void PluginManager::DispatchWithoutAdmins(const std::shared_ptr<IPlugin> &plugin, uint32_t funcCode,
    const std::string &policyName, const EdmEventData &data, int32_t userId)
{
    HandlePolicyData handlePolicyData{"", "", false};
    PolicyManager::GetInstance()->GetPolicy("", policyName, handlePolicyData.mergePolicyData, userId);
    plugin->GetExecuteStrategy()->OnPluginEventExecute("", funcCode, handlePolicyData, data, userId);
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void PluginManager::DispatchPluginEvent(uint32_t policyCode, const EdmEventData &data,
    bool needAdminIteration, bool useEventUserId)
{
    EDMLOGI("PluginManager::DispatchPluginEvent %{public}u needAdminIteration=%{public}d useEventUserId=%{public}d",
        policyCode, needAdminIteration, useEventUserId);
    std::unique_lock<std::shared_timed_mutex> lock(mutexLock_);
    auto loadRet = LoadPluginByCode(policyCode);
    if (loadRet != ERR_OK) {
        EDMLOGE("PluginManager::DispatchPluginEvent load failed policyCode=%{public}u", policyCode);
        return;
    }
    auto it = pluginsCode_.find(policyCode);
    if (it == pluginsCode_.end() || it->second == nullptr) {
        EDMLOGE("PluginManager::DispatchPluginEvent plugin not found policyCode=%{public}u", policyCode);
        return;
    }
    auto plugin = it->second;
    std::string policyName = plugin->GetPolicyName();
    int32_t userId = EdmConstants::DEFAULT_USER_ID;
    if (useEventUserId) {
        userId = data.commonEventData.GetWant().GetIntParam(
            AppExecFwk::Constants::USER_ID, EdmConstants::DEFAULT_USER_ID);
    }
    uint32_t funcCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET), policyCode);
    if (needAdminIteration) {
        DispatchForAdmins(plugin, policyName, funcCode, data, userId);
    } else {
        DispatchWithoutAdmins(plugin, funcCode, policyName, data, userId);
    }
}
// LCOV_EXCL_STOP

void PluginManager::SubscribePluginEvent(uint32_t policyCode)
{
    EDMLOGI("PluginManager::SubscribePluginEvent %{public}u", policyCode);
    std::unique_lock<std::shared_timed_mutex> lock(mutexLock_);
    auto loadRet = LoadPluginByCode(policyCode);
    if (loadRet != ERR_OK) {
        EDMLOGE("PluginManager::SubscribePluginEvent load failed policyCode=%{public}u", policyCode);
        return;
    }
    auto it = pluginsCode_.find(policyCode);
    if (it == pluginsCode_.end() || it->second == nullptr) {
        EDMLOGE("PluginManager::SubscribePluginEvent plugin not found policyCode=%{public}u", policyCode);
        return;
    }
    it->second->SubscribeEvent();
}

ErrCode PluginManager::SetPluginUnloadFlag(uint32_t code, bool unloadFlag)
{
    EDMLOGI("PluginManager::SetPluginUnloadFlag %{public}u", code);
    std::unique_lock<std::shared_timed_mutex> autoLock(mutexLock_);
    auto loadRet = LoadPluginByCode(code);
    if (loadRet != ERR_OK) {
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    auto plugin = GetPluginByCode(code);
    if (plugin == nullptr) {
        EDMLOGE("SetPluginUnloadFlag get Plugin by code fail: %{public}u.", code);
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    plugin->SetPluginUnloadFlag(unloadFlag);
    return ERR_OK;
}

// LCOV_EXCL_START
ErrCode PluginManager::UnloadCollectLogPlugin()
{
    EDMLOGI("PluginManager::UnloadCollectLogPlugin");
    std::unique_lock<std::shared_timed_mutex> autoLock(mutexLock_);
    auto code = EdmInterfaceCode::POLICY_CODE_END + EdmConstants::PolicyCode::START_COLLECT_LOG;
    auto loadRet = LoadPluginByCode(code);
    if (loadRet != ERR_OK) {
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    auto plugin = PluginManager::GetInstance()->GetPluginByCode(code);
    if (plugin == nullptr) {
        EDMLOGE("UnloadCollectLogPlugin get Plugin by code fail: %{public}u.", code);
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    plugin->SetPluginUnloadFlag(true);
    return ERR_OK;
}
// LCOV_EXCL_STOP

std::string PluginManager::GetPermission(uint32_t funcCode, FuncOperateType operateType,
    IPlugin::PermissionType permissionType, const std::string &permissionTag)
{
    std::unique_lock<std::shared_timed_mutex> autoLock(mutexLock_);
    std::shared_ptr<IPlugin> plugin = GetPluginByFuncCode(funcCode);
    if (plugin == nullptr) {
        EDMLOGE("PluginManager::GetPermission get plugin by funcCode fail: %{public}u.", funcCode);
        return NONE_PERMISSION_MATCH;
    }
    return plugin->GetPermission(operateType, permissionType, permissionTag);
}

IPlugin::ApiType PluginManager::GetPluginType(uint32_t funcCode, FuncOperateType operateType)
{
    std::unique_lock<std::shared_timed_mutex> autoLock(mutexLock_);
    std::shared_ptr<IPlugin> plugin = GetPluginByFuncCode(funcCode);
    if (plugin == nullptr) {
        EDMLOGE("PluginManager::GetPluginType get plugin by funcCode fail: %{public}u.", funcCode);
        return IPlugin::ApiType::UNKNOWN;
    }
    return plugin->GetApiType(operateType);
}

std::string PluginManager::GetPolicyName(uint32_t funcCode)
{
    std::unique_lock<std::shared_timed_mutex> autoLock(mutexLock_);
    std::shared_ptr<IPlugin> plugin = GetPluginByFuncCode(funcCode);
    if (plugin == nullptr) {
        EDMLOGE("PluginManager::GetPolicyName get plugin by funcCode fail: %{public}u.", funcCode);
        return "";
    }
    auto ret = plugin->GetPolicyName();
    return ret;
}

// LCOV_EXCL_START
std::string PluginManager::GetPluginPermissionByPolicyName(const std::string &policyName,
    IPlugin::PermissionType permissionType)
{
    std::unique_lock<std::shared_timed_mutex> autoLock(mutexLock_);
    LoadAllPlugin();
    std::shared_ptr<IPlugin> plugin = GetPluginByPolicyName(policyName);
    if (plugin == nullptr) {
        EDMLOGE("GetPluginPermissionByPolicyName get plugin by policy name fail: %{public}s.", policyName.c_str());
        return "";
    }
    auto permission = plugin->GetPermission(FuncOperateType::SET, permissionType);
    if (permission == NONE_PERMISSION_MATCH) {
        permission = plugin->GetPermission(FuncOperateType::SET, permissionType,
            EdmConstants::PERMISSION_TAG_VERSION_12);
    }
    EDMLOGI("GetPluginPermissionByPolicyName get permission %{public}s success", permission.c_str());
    return permission;
}
// LCOV_EXCL_STOP
} // namespace EDM
} // namespace OHOS