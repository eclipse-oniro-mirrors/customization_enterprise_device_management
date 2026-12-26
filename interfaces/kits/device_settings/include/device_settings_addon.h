/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#ifndef INTERFACES_KITS_DEVICE_SETTINGS_INCLUDE_DEVICE_SETTINGS_ADDON_H
#define INTERFACES_KITS_DEVICE_SETTINGS_INCLUDE_DEVICE_SETTINGS_ADDON_H

#include "device_settings_proxy.h"
#include "edm_errors.h"
#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi/native_node_api.h"
#include "napi_edm_common.h"
#include "napi_edm_error.h"
#include "want.h"

namespace OHOS {
namespace EDM {
struct CertBlob {
    std::vector<uint8_t> certArray;
    std::string alias;
};

class DeviceSettingsAddon {
public:
    static napi_value Init(napi_env env, napi_value exports);

private:
    static napi_value SetScreenOffTime(napi_env env, napi_callback_info info);
    static napi_value GetScreenOffTime(napi_env env, napi_callback_info info);
    static napi_value SetPowerPolicy(napi_env env, napi_callback_info info);
    static napi_value GetPowerPolicy(napi_env env, napi_callback_info info);
    static napi_value SetScreenExtendPolicy(napi_env env, napi_callback_info info);
    static void CreateExtendPolicyObject(napi_env env, napi_value value);
    static void NativeGetScreenOffTime(napi_env env, void *data);

    static napi_value InstallUserCertificate(napi_env env, napi_callback_info info);
    static napi_value UninstallUserCertificate(napi_env env, napi_callback_info info);
    static void NativeInstallUserCertificate(napi_env env, void *data);
    static void NativeUninstallUserCertificate(napi_env env, void *data);
    static bool ParseCertBlob(napi_env env, napi_value object, CertBlob &certBlob);
    static bool JsObjToPowerScene(napi_env env, napi_value object, PowerScene &powerScene);
    static bool JsObjToPowerPolicy(napi_env env, napi_value object, PowerPolicy &powerPolicy);
    static void CreatePowerSceneObject(napi_env env, napi_value value);
    static void CreatePowerPolicyActionObject(napi_env env, napi_value value);
    static napi_value ConvertPolicyPolicyToJs(napi_env env, PowerPolicy &powerPolicy);

    static napi_value SetValue(napi_env env, napi_callback_info info);
    static napi_value GetValue(napi_env env, napi_callback_info info);
    static napi_value setValueForAccount(napi_env env, napi_callback_info info);
    static napi_value getValueForAccount(napi_env env, napi_callback_info info);
    static napi_value HandleSetValueForAccountWithAdmin(napi_env env, napi_value *argv, size_t argc);
    static napi_value HandleSetValueForAccountWithoutAdmin(napi_env env, napi_value *argv, size_t argc);
    static napi_value HandleGetValueForAccountWithAdmin(napi_env env, napi_value *argv, size_t argc);
    static napi_value HandleGetValueForAccountWithoutAdmin(napi_env env, napi_value *argv, size_t argc);
    static void CreateSettingsItemObject(napi_env env, napi_value value);
    static bool IsSettingItem(int32_t item);
    static bool IsSettingItemSupportedWithoutAdmin(int32_t item);
    static std::uint32_t GetInterfaceCodeBySettingItem(int32_t item);
    static bool JsStrToPowerScene(napi_env env, std::string jsStr, PowerScene &powerScene);
    static bool JsStrToPowerPolicy(napi_env env, std::string jsStr, PowerPolicy &powerPolicy);
    static int32_t ConvertPowerPolicyToJsStr(
        napi_env env, PowerScene &powerScene, PowerPolicy &powerPolicy, std::string &info);
    static napi_value SetHomeWallPaper(napi_env env, napi_callback_info info);
    static napi_value SetUnlockWallPaper(napi_env env, napi_callback_info info);
    static napi_value SetWallPaper(napi_env env, napi_callback_info info, bool isHomeWallPaper);
    static void NativeSetHomeWallPaper(napi_env env, void* data);
    static void NativeSetUnlockWallPaper(napi_env env, void* data);
    static void NativeSetWallPaper(napi_env env, void* data, bool isHomeWallPaper);
    static void CreateSettingsMenuObject(napi_env env, napi_value value);
    static void SetSettingsMenuProperty(napi_env env, napi_value object, const char *name, SettingsMenu menu);
    static void CreateConnectivityMenus(napi_env env, napi_value object);
    static void CreateCommonSettingMenus(napi_env env, napi_value object);
    static void CreateSystemManageMenus(napi_env env, napi_value object);
    static void CreateNetworkControlMenus(napi_env env, napi_value object);
    static void CreateApplicationMenus(napi_env env, napi_value object);
    static void CreatePcSettingMenus(napi_env env, napi_value object);
    static void CreateMultiUserMenus(napi_env env, napi_value value);
    static napi_value GetHiddenSettingsMenu(napi_env env, napi_callback_info info);
    static napi_value AddHiddenSettingsMenu(napi_env env, napi_callback_info info);
    static napi_value RemoveHiddenSettingsMenu(napi_env env, napi_callback_info info);
    static void CreateSwitchKeyObject(napi_env env, napi_value value);
    static void CreateSwitchStatusObject(napi_env env, napi_value value);
    static napi_value SetSwitchStatus(napi_env env, napi_callback_info info);
    static napi_value GetSwitchStatus(napi_env env, napi_callback_info info);
    static napi_value SetEnterpriseDisplayInfo(napi_env env, napi_callback_info info);
    static napi_value GetEnterpriseDisplayInfo(napi_env env, napi_callback_info info);
    static napi_value SetHotspotPassword(napi_env env, napi_callback_info info);
    static napi_value SetControlPanelRestricted(napi_env env, napi_callback_info info);
    static napi_value GetControlPanelRestricted(napi_env env, napi_callback_info info);
    static napi_value SetControlPanelQuickToggleListForAccount(napi_env env, napi_callback_info info);
    static napi_value GetControlPanelQuickToggleListForAccount(napi_env env, napi_callback_info info);
    static napi_value SetControlPanelTopToggleListForAccount(napi_env env, napi_callback_info info);
    static napi_value GetControlPanelTopToggleListForAccount(napi_env env, napi_callback_info info);
    static void NativeSetControlPanelRestricted(napi_env env, void *data);
    static void NativeGetControlPanelRestricted(napi_env env, void *data);
    static void NativeSetControlPanelQuickToggleListForAccount(napi_env env, void *data);
    static void NativeGetControlPanelQuickToggleListForAccount(napi_env env, void *data);
    static void NativeSetControlPanelTopToggleListForAccount(napi_env env, void *data);
    static void NativeGetControlPanelTopToggleListForAccount(napi_env env, void *data);
    static void CreateControlPanelTopToggleListObject(napi_env env, napi_value value);
    static void CreateControlPanelQuickToggleListObject(napi_env env, napi_value value);
};
} // namespace EDM
} // namespace OHOS

#endif // INTERFACES_KITS_DEVICE_SETTINGS_INCLUDE_DEVICE_SETTINGS_ADDON_H