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
#include "device_settings_addon.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <string_view>
#include <vector>

#include "cJSON.h"
#include "cjson_check.h"
#include "datetime_manager_proxy.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "napi_edm_adapter.h"
#include "switch_param.h"
#ifdef OS_ACCOUNT_EDM_ENABLE
#include "os_account_manager.h"
#endif
#include "override_interface_name.h"

namespace OHOS {
namespace EDM {
namespace {
constexpr uint32_t MAX_CONTROL_PANEL_TOGGLE_LIST_SIZE = 1000;

struct ControlPanelToggleItem {
    const char *name;
    int32_t value;
    std::string_view key;
};

// Keep this table in sync with ControlPanelTopToggleType in the .d.ts declaration.
constexpr std::array<ControlPanelToggleItem, 10> CONTROL_PANEL_TOP_TOGGLES = {{
    {"SUPER_DEVICE", 0, "super_device"},
    {"BRIGHTNESS", 1, "brightness"},
    {"SCENARIO_MODE", 2, "focus_mode"},
    {"VOLUME", 3, "sound"},
    {"VOLUME_BRIGHTNESS_SLIDER", 4, "combined_slider"},
    {"HOTSPOT", 5, "hotspot_tagged"},
    {"MOBILE_DATA", 6, "mobile_data_tagged"},
    {"HARMONY_SHARE", 7, "harmony_share"},
    {"WIRELESS_CAST", 8, "wireless_cast"},
    {"KEYBOARD_MOUSE_SHARING", 9, "key_mouse_share"},
}};

// Keep this table in sync with ControlPanelQuickToggleType in the .d.ts declaration.
constexpr std::array<ControlPanelToggleItem, 48> CONTROL_PANEL_QUICK_TOGGLES = {{
    {"FLASHLIGHT", 0, "flashlight"},
    {"RING_MODE", 1, "ring_mode"},
    {"ROTATION_LOCK", 2, "auto_rotate"},
    {"SCAN", 3, "toggle_scanner"},
    {"HARMONY_SHARE", 4, "harmony_share"},
    {"AIRPLANE_MODE", 5, "air_plane"},
    {"MOBILE_DATA", 6, "mobile_data"},
    {"PERSONAL_HOTSPOT", 7, "hotspot"},
    {"SCREENSHOT", 8, "toggle_screenshot"},
    {"SCREEN_RECORDING", 9, "toggle_screen_recorder"},
    {"WIRELESS_CAST", 10, "wireless_cast"},
    {"LOCATION", 11, "location"},
    {"MUSIC_RECOGNITION", 12, "music_service"},
    {"NFC", 13, "nfc"},
    {"EYE_COMFORT_MODE", 14, "eye_comfort"},
    {"DARK_MODE", 15, "dark_mode"},
    {"SUPER_PRIVACY", 16, "super_privacy"},
    {"SUPER_HUB", 17, "super_hub"},
    {"POWER_SAVING_MODE", 18, "power_save"},
    {"PERFORMANCE_MODE", 19, "performance_mode"},
    {"YOUTH_MODE", 20, "youth_mode"},
    {"EBOOK_MODE", 21, "ebook"},
    {"SOUND_RECORDER", 22, "sound_recorder"},
    {"CALCULATOR", 23, "calculator"},
    {"CLOCK", 24, "clock_timer"},
    {"REMOTE_CONTROL", 25, "remote_control"},
    {"CAMERA", 26, "camera_open"},
    {"WIRELESS_REVERSE_CHARGING", 27, "wltx"},
    {"QUICK_REMIND", 28, "quick_remind"},
    {"CELIA_TRANSLATE", 29, "celia_translate"},
    {"QUICK_NOTE", 30, "quick_note"},
    {"MULTI_WINDOW", 31, "multi_window"},
    {"EXTREME_COOLING", 32, "qingyun_mode"},
    {"CELIA_CAPTIONS", 33, "celia_captions"},
    {"SINGLE_HAND_MODE", 34, "single_handle_switch"},
    {"CELIA_MEETING", 35, "meeting"},
    {"EDUCATION_SPACE", 36, "edu_space"},
    {"COMPUTER_MODE", 37, "computer_mode"},
    {"ANTI_PEEPING", 38, "anti_peeping"},
    {"MICROPHONE", 39, "mic"},
    {"KEYBOARD_MOUSE_SHARING", 40, "key_mouse_share"},
    {"DISPLAY_MODE", 41, "dpin"},
    {"PARTIAL_SCREENSHOT", 42, "toggle_smart_screenshot"},
    {"CLIPBOARD_HISTORY", 43, "history_clipboard"},
    {"ECG_MEASUREMENT", 44, "health_measure"},
    {"HEART_RATE_MEASUREMENT", 45, "heart_rate_measure"},
    {"VIRTUAL_TOUCHPAD", 46, "magic_pad"},
    {"SELECT_TO_SPEAK", 47, "select_reader"},
}};

template <size_t N>
constexpr bool IsSequentialToggleTable(const std::array<ControlPanelToggleItem, N> &table)
{
    for (size_t i = 0; i < N; i++) {
        if (table[i].name == nullptr || table[i].key.empty() || table[i].value != static_cast<int32_t>(i)) {
            return false;
        }
    }
    return true;
}
static_assert(IsSequentialToggleTable(CONTROL_PANEL_TOP_TOGGLES), "invalid top toggle table");
static_assert(IsSequentialToggleTable(CONTROL_PANEL_QUICK_TOGGLES), "invalid quick toggle table");

bool IsValidEnumNumber(napi_env env, napi_value value, int32_t &number)
{
    napi_valuetype type = napi_undefined;
    if (napi_typeof(env, value, &type) != napi_ok || type != napi_number) {
        return false;
    }
    double raw = 0;
    if (napi_get_value_double(env, value, &raw) != napi_ok) {
        return false;
    }
    if (raw < 0 || raw > static_cast<double>(INT32_MAX) || std::floor(raw) != raw) {
        return false;
    }
    number = static_cast<int32_t>(raw);
    return true;
}

template <size_t N>
ErrCode ConvertToggleListToKeys(napi_env env, napi_value argv, MessageParcel &data,
    const std::array<ControlPanelToggleItem, N> &table)
{
    static_assert(N <= 64, "bitmask dedupe supports at most 64 entries");
    bool isArray = false;
    if (napi_is_array(env, argv, &isArray) != napi_ok || !isArray) {
        EDMLOGE("Control panel toggle list is not an array.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    uint32_t length = 0;
    if (napi_get_array_length(env, argv, &length) != napi_ok ||
        length > MAX_CONTROL_PANEL_TOGGLE_LIST_SIZE) {
        EDMLOGE("Control panel toggle list length is invalid.");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    std::vector<std::string> keys;
    keys.reserve(std::min<size_t>(length, N));
    uint64_t seen = 0;
    for (uint32_t i = 0; i < length; i++) {
        napi_value element = nullptr;
        if (napi_get_element(env, argv, i, &element) != napi_ok) {
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
        napi_valuetype valueType = napi_undefined;
        if (napi_typeof(env, element, &valueType) != napi_ok || valueType != napi_number) {
            EDMLOGE("Control panel toggle list element is not a number.");
            return EdmReturnErrCode::PARAM_ERROR;
        }
        int32_t value = 0;
        if (!IsValidEnumNumber(env, element, value) || value < 0 ||
            static_cast<size_t>(value) >= table.size()) {
            EDMLOGE("Control panel toggle list contains invalid enum value.");
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
        uint64_t bit = 1ULL << static_cast<uint32_t>(value);
        if ((seen & bit) != 0) {
            continue;
        }
        seen |= bit;
        keys.emplace_back(table[value].key.data(), table[value].key.size());
    }
    if (!data.WriteStringVector(keys)) {
        EDMLOGE("Control panel toggle list write parcel failed.");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    return ERR_OK;
}

ErrCode ControlPanelTopToggleListToData(napi_env env, napi_value argv, MessageParcel &data,
    const AddonMethodSign &)
{
    return ConvertToggleListToKeys(env, argv, data, CONTROL_PANEL_TOP_TOGGLES);
}

ErrCode ControlPanelQuickToggleListToData(napi_env env, napi_value argv, MessageParcel &data,
    const AddonMethodSign &)
{
    return ConvertToggleListToKeys(env, argv, data, CONTROL_PANEL_QUICK_TOGGLES);
}

template <size_t N>
void ConvertKeysToEnumValues(const std::vector<std::string> &keys,
    const std::array<ControlPanelToggleItem, N> &table, std::vector<int32_t> &values)
{
    values.clear();
    values.reserve(keys.size());
    for (const auto &key : keys) {
        auto it = std::find_if(table.begin(), table.end(), [&key](const ControlPanelToggleItem &item) {
            return item.key == std::string_view(key.data(), key.size());
        });
        if (it == table.end()) {
            EDMLOGW("Unknown control panel toggle key: %{public}s", key.c_str());
            continue;
        }
        values.push_back(it->value);
    }
}

template <size_t N>
void CreateControlPanelToggleObject(napi_env env, napi_value object,
    const std::array<ControlPanelToggleItem, N> &table)
{
    for (const auto &item : table) {
        napi_value value = nullptr;
        NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, item.value, &value));
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, object, item.name, value));
    }
}
} // namespace
} // namespace EDM
} // namespace OHOS

using namespace OHOS::EDM;

const std::vector<SettingsItem> SETTING_ITEM_SUPPORTED_WITHOUT_ADMIN = {
#if defined(FEATURE_PC_ONLY)
    SettingsItem::DEVICE_NAME,
    SettingsItem::SCREEN_OFF_DC,
    SettingsItem::SCREEN_OFF_AC,
    SettingsItem::POWER_POLICY_DC,
    SettingsItem::POWER_POLICY_AC
#else
    SettingsItem::DEVICE_NAME,
    SettingsItem::FLOATING_NAVIGATION
#endif
};

void DeviceSettingsAddon::CreatePowerSceneObject(napi_env env, napi_value value)
{
    napi_value nTimeOut;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, static_cast<uint32_t>(PowerScene::TIME_OUT), &nTimeOut));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "TIME_OUT", nTimeOut));
}

void DeviceSettingsAddon::CreateSettingsItemObject(napi_env env, napi_value value)
{
    napi_value nDeviceName;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, static_cast<uint32_t>(SettingsItem::DEVICE_NAME), &nDeviceName));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "DEVICE_NAME", nDeviceName));

    napi_value nFloatingNavigation;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, static_cast<uint32_t>(SettingsItem::FLOATING_NAVIGATION),
        &nFloatingNavigation));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "FLOATING_NAVIGATION", nFloatingNavigation));

    napi_value nScreenOffDc;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, static_cast<uint32_t>(SettingsItem::SCREEN_OFF_DC),
        &nScreenOffDc));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SCREEN_OFF_DC", nScreenOffDc));

    napi_value nScreenOffAc;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, static_cast<uint32_t>(SettingsItem::SCREEN_OFF_AC),
        &nScreenOffAc));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SCREEN_OFF_AC", nScreenOffAc));

    napi_value nPowerPolicyDc;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, static_cast<uint32_t>(SettingsItem::POWER_POLICY_DC),
        &nPowerPolicyDc));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "POWER_POLICY_DC", nPowerPolicyDc));

    napi_value nPowerPolicyAc;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, static_cast<uint32_t>(SettingsItem::POWER_POLICY_AC),
        &nPowerPolicyAc));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "POWER_POLICY_AC", nPowerPolicyAc));
}

void DeviceSettingsAddon::CreatePowerPolicyActionObject(napi_env env, napi_value value)
{
    napi_value nActionNone;
    NAPI_CALL_RETURN_VOID(env,
        napi_create_uint32(env, static_cast<uint32_t>(PowerPolicyAction::NONE), &nActionNone));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "NONE", nActionNone));
    napi_value nActionAutoSuspend;
    NAPI_CALL_RETURN_VOID(env,
        napi_create_uint32(env, static_cast<uint32_t>(PowerPolicyAction::AUTO_SUSPEND), &nActionAutoSuspend));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "AUTO_SUSPEND", nActionAutoSuspend));
    napi_value nActionForceSuspend;
    NAPI_CALL_RETURN_VOID(env,
        napi_create_uint32(env, static_cast<uint32_t>(PowerPolicyAction::FORCE_SUSPEND), &nActionForceSuspend));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "FORCE_SUSPEND", nActionForceSuspend));
    napi_value nActionHibernate;
    NAPI_CALL_RETURN_VOID(env,
        napi_create_uint32(env, static_cast<uint32_t>(PowerPolicyAction::HIBERNATE), &nActionHibernate));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "HIBERNATE", nActionHibernate));
    napi_value nActionShutDown;
    NAPI_CALL_RETURN_VOID(env,
        napi_create_uint32(env, static_cast<uint32_t>(PowerPolicyAction::SHUTDOWN), &nActionShutDown));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SHUTDOWN", nActionShutDown));
}

void DeviceSettingsAddon::CreateSettingsMenuObject(napi_env env, napi_value value)
{
    napi_value nAccountId;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::ACCOUNT_ID), &nAccountId));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "ACCOUNT_ID", nAccountId));
    napi_value nWifi;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::WIFI), &nWifi));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "WIFI", nWifi));
    napi_value nWifiProxySettings;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::WIFI_PROXY_SETTINGS), &nWifiProxySettings));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "WIFI_PROXY_SETTINGS", nWifiProxySettings));
    napi_value nWifiIpSettings;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::WIFI_IP_SETTINGS), &nWifiIpSettings));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "WIFI_IP_SETTINGS", nWifiIpSettings));
    napi_value nBluetooth;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::BLUETOOTH), &nBluetooth));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "BLUETOOTH", nBluetooth));
    napi_value nNetwork;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::NETWORK), &nNetwork));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "NETWORK", nNetwork));
    napi_value nMobileNetwork;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::MOBILE_NETWORK), &nMobileNetwork));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "MOBILE_NETWORK", nMobileNetwork));
    napi_value nSuperDevice;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::SUPER_DEVICE), &nSuperDevice));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SUPER_DEVICE", nSuperDevice));
    napi_value nMoreConnectivityOptions;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::MORE_CONNECTIVITY_OPTIONS), &nMoreConnectivityOptions));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env,
        value, "MORE_CONNECTIVITY_OPTIONS", nMoreConnectivityOptions));
    napi_value nHomeScreenStyle;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::HOME_SCREEN_STYLE), &nHomeScreenStyle));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "HOME_SCREEN_STYLE", nHomeScreenStyle));
    napi_value nDisplayBrightness;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::DISPLAY_BRIGHTNESS), &nDisplayBrightness));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "DISPLAY_BRIGHTNESS", nDisplayBrightness));
    napi_value nSoundVibration;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::SOUND_VIBRATION), &nSoundVibration));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SOUND_VIBRATION", nSoundVibration));
    napi_value nNotifications;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::NOTIFICATIONS), &nNotifications));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "NOTIFICATIONS", nNotifications));
    napi_value nBiometricsPassword;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::BIOMETRICS_PASSWORD), &nBiometricsPassword));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "BIOMETRICS_PASSWORD", nBiometricsPassword));
    napi_value nAppsAndServices;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::APPS_AND_SERVICES), &nAppsAndServices));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "APPS_AND_SERVICES", nAppsAndServices));
    napi_value nBattery;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::BATTERY), &nBattery));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "BATTERY", nBattery));
    napi_value nStorage;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::STORAGE), &nStorage));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "STORAGE", nStorage));
    napi_value nPrivacyAndSecurity;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::PRIVACY_AND_SECURITY), &nPrivacyAndSecurity));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "PRIVACY_AND_SECURITY", nPrivacyAndSecurity));
    napi_value nDigitalBalance;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::DIGITAL_BALANCE), &nDigitalBalance));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "DIGITAL_BALANCE", nDigitalBalance));
    napi_value nSmartAssistant;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::SMART_ASSISTANT), &nSmartAssistant));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SMART_ASSISTANT", nSmartAssistant));
    napi_value nAccessibility;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::ACCESSIBILITY), &nAccessibility));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "ACCESSIBILITY", nAccessibility));
    napi_value nSystem;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::SYSTEM), &nSystem));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SYSTEM", nSystem));
    napi_value nAboutDevice;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::ABOUT_DEVICE), &nAboutDevice));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "ABOUT_DEVICE", nAboutDevice));
    napi_value nSystemNavigation;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::SYSTEM_NAVIGATION), &nSystemNavigation));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SYSTEM_NAVIGATION", nSystemNavigation));
    napi_value nLanguageRegion;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::LANGUAGE_REGION), &nLanguageRegion));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "LANGUAGE_REGION", nLanguageRegion));
    napi_value nInputMethods;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::INPUT_METHODS), &nInputMethods));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "INPUT_METHODS", nInputMethods));
    napi_value nDateTime;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::DATE_TIME), &nDateTime));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "DATE_TIME", nDateTime));
    napi_value nDataClone;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::DATA_CLONE), &nDataClone));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "DATA_CLONE", nDataClone));
    napi_value nBackupSettings;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::BACKUP_SETTINGS), &nBackupSettings));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "BACKUP_SETTINGS", nBackupSettings));
    napi_value nReset;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::RESET), &nReset));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "RESET", nReset));
    napi_value nSuperhub;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::SUPERHUB), &nSuperhub));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SUPERHUB", nSuperhub));
    napi_value nUserExperience;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::USER_EXPERIENCE), &nUserExperience));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "USER_EXPERIENCE", nUserExperience));
    napi_value nScreenCast;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::SCREEN_CAST), &nScreenCast));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SCREEN_CAST", nScreenCast));
    napi_value nPrintersScanners;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::PRINTERS_SCANNERS), &nPrintersScanners));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "PRINTERS_SCANNERS", nPrintersScanners));
    napi_value nMobileData;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::MOBILE_DATA), &nMobileData));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "MOBILE_DATA", nMobileData));
    napi_value nPersonalHotspot;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::PERSONAL_HOTSPOT), &nPersonalHotspot));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "PERSONAL_HOTSPOT", nPersonalHotspot));
    napi_value nSimManagement;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::SIM_MANAGEMENT), &nSimManagement));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SIM_MANAGEMENT", nSimManagement));
    napi_value nAirplaneMode;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::AIRPLANE_MODE), &nAirplaneMode));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "AIRPLANE_MODE", nAirplaneMode));
    napi_value nManageDataUsage;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::MANAGE_DATA_USAGE), &nManageDataUsage));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "MANAGE_DATA_USAGE", nManageDataUsage));
    napi_value nVpnSettings;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::VPN_SETTINGS), &nVpnSettings));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "VPN_SETTINGS", nVpnSettings));
    napi_value nTextDisplaySize;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::TEXT_DISPLAY_SIZE), &nTextDisplaySize));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "TEXT_DISPLAY_SIZE", nTextDisplaySize));
    napi_value nAppDuplicator;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::APP_DUPLICATOR), &nAppDuplicator));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "APP_DUPLICATOR", nAppDuplicator));
    napi_value nSearch;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(SettingsMenu::SEARCH), &nSearch));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "SEARCH", nSearch));
}

void DeviceSettingsAddon::CreateSwitchKeyObject(napi_env env, napi_value value)
{
    napi_value nNearlink;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, static_cast<int32_t>(SwitchKey::NEARLINK), &nNearlink));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "NEARLINK", nNearlink));
    napi_value nBluetooth;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, static_cast<int32_t>(SwitchKey::BLUETOOTH), &nBluetooth));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "BLUETOOTH", nBluetooth));
    napi_value nWifi;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, static_cast<int32_t>(SwitchKey::WIFI), &nWifi));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "WIFI", nWifi));
    napi_value nNfc;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, static_cast<int32_t>(SwitchKey::NFC), &nNfc));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "NFC", nNfc));
}

void DeviceSettingsAddon::CreateSwitchStatusObject(napi_env env, napi_value value)
{
    napi_value nOn;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, static_cast<int32_t>(SwitchStatus::ON), &nOn));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "ON", nOn));
    napi_value nOff;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, static_cast<int32_t>(SwitchStatus::OFF), &nOff));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "OFF", nOff));
    napi_value nForceOn;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, static_cast<int32_t>(SwitchStatus::FORCE_ON), &nForceOn));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "FORCE_ON", nForceOn));
}

napi_value DeviceSettingsAddon::Init(napi_env env, napi_value exports)
{
    napi_value nTimeOut = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nTimeOut));
    CreatePowerSceneObject(env, nTimeOut);
    napi_value nPolicyAction = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nPolicyAction));
    CreatePowerPolicyActionObject(env, nPolicyAction);
    napi_value nSettingsItem = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nSettingsItem));
    CreateSettingsItemObject(env, nSettingsItem);
    napi_value nPolicySettingsMenu = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nPolicySettingsMenu));
    CreateSettingsMenuObject(env, nPolicySettingsMenu);
    napi_value nSwitchKey = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nSwitchKey));
    CreateSwitchKeyObject(env, nSwitchKey);
    napi_value nSwitchStatus = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nSwitchStatus));
    CreateSwitchStatusObject(env, nSwitchStatus);
    napi_value nControlPanelTopToggleList = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nControlPanelTopToggleList));
    CreateControlPanelTopToggleListObject(env, nControlPanelTopToggleList);
    napi_value nControlPanelQuickToggleList = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nControlPanelQuickToggleList));
    CreateControlPanelQuickToggleListObject(env, nControlPanelQuickToggleList);

    napi_property_descriptor property[] = {
        DECLARE_NAPI_FUNCTION("setScreenOffTime", SetScreenOffTime),
        DECLARE_NAPI_FUNCTION("getScreenOffTime", GetScreenOffTime),
        DECLARE_NAPI_FUNCTION("setPowerPolicy", SetPowerPolicy),
        DECLARE_NAPI_FUNCTION("getPowerPolicy", GetPowerPolicy),
        DECLARE_NAPI_FUNCTION("installUserCertificate", InstallUserCertificate),
        DECLARE_NAPI_FUNCTION("uninstallUserCertificate", UninstallUserCertificate),
        DECLARE_NAPI_PROPERTY("PowerScene", nTimeOut),
        DECLARE_NAPI_PROPERTY("PowerPolicyAction", nPolicyAction),
        DECLARE_NAPI_FUNCTION(OverrideInterfaceName::DeviceSettings::SET_VALUE, SetValue),
        DECLARE_NAPI_FUNCTION("getValue", GetValue),
        DECLARE_NAPI_PROPERTY("SettingsItem", nSettingsItem),
        DECLARE_NAPI_FUNCTION("setValueForAccount", setValueForAccount),
        DECLARE_NAPI_FUNCTION("getValueForAccount", getValueForAccount),
        DECLARE_NAPI_FUNCTION(OverrideInterfaceName::DeviceSettings::SET_HOME_WALLPAPER, SetHomeWallPaper),
        DECLARE_NAPI_FUNCTION(OverrideInterfaceName::DeviceSettings::SET_UNLOCK_WALLPAPER, SetUnlockWallPaper),
        DECLARE_NAPI_PROPERTY("SettingsMenu", nPolicySettingsMenu),
        DECLARE_NAPI_FUNCTION("getHiddenSettingsMenu", GetHiddenSettingsMenu),
        DECLARE_NAPI_FUNCTION("addHiddenSettingsMenu", AddHiddenSettingsMenu),
        DECLARE_NAPI_FUNCTION("removeHiddenSettingsMenu", RemoveHiddenSettingsMenu),
        DECLARE_NAPI_FUNCTION(OverrideInterfaceName::DeviceSettings::SET_SWITCH_STATUS, SetSwitchStatus),
        DECLARE_NAPI_FUNCTION(OverrideInterfaceName::DeviceSettings::GET_SWITCH_STATUS, GetSwitchStatus),
        DECLARE_NAPI_FUNCTION("setEnterpriseDisplayInfo", SetEnterpriseDisplayInfo),
        DECLARE_NAPI_FUNCTION("getEnterpriseDisplayInfo", GetEnterpriseDisplayInfo),
        DECLARE_NAPI_FUNCTION("setControlPanelRestricted", SetControlPanelRestricted),
        DECLARE_NAPI_FUNCTION("getControlPanelRestricted", GetControlPanelRestricted),
        DECLARE_NAPI_FUNCTION("setControlPanelQuickToggleListForAccount", SetControlPanelQuickToggleListForAccount),
        DECLARE_NAPI_FUNCTION("getControlPanelQuickToggleListForAccount", GetControlPanelQuickToggleListForAccount),
        DECLARE_NAPI_FUNCTION("setControlPanelTopToggleListForAccount", SetControlPanelTopToggleListForAccount),
        DECLARE_NAPI_FUNCTION("getControlPanelTopToggleListForAccount", GetControlPanelTopToggleListForAccount),
        DECLARE_NAPI_PROPERTY("SwitchKey", nSwitchKey),
        DECLARE_NAPI_PROPERTY("SwitchStatus", nSwitchStatus),
        DECLARE_NAPI_PROPERTY("ControlPanelTopToggleType", nControlPanelTopToggleList),
        DECLARE_NAPI_PROPERTY("ControlPanelQuickToggleType", nControlPanelQuickToggleList),
    };
    NAPI_CALL(env, napi_define_properties(env, exports, sizeof(property) / sizeof(property[0]), property));
    return exports;
}

napi_value DeviceSettingsAddon::SetPowerPolicy(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_SetPowerPolicy called");
    auto convertPowerScene2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        PowerScene powerScene;
        bool isUint = JsObjToPowerScene(env, argv, powerScene);
        if (!isUint) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        data.WriteUint32(static_cast<uint32_t>(powerScene));
        return ERR_OK;
    };
    auto convertPowerPolicy2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        PowerPolicy powerPolicy;
        bool isUint = JsObjToPowerPolicy(env, argv, powerPolicy);
        if (!isUint) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        if (!powerPolicy.Marshalling(data)) {
            EDMLOGE("DeviceSettingsProxy::SetPowerPolicy Marshalling proxy fail.");
            return EdmReturnErrCode::PARAM_ERROR;
        }
        return ERR_OK;
    };
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "SetPowerPolicy";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::CUSTOM, EdmAddonCommonType::CUSTOM};
    addonMethodSign.argsConvert = {nullptr, convertPowerScene2Data, convertPowerPolicy2Data};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->SetPowerPolicy(adapterAddonData.data);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("SetPowerPolicy failed!");
    }
    return nullptr;
}

napi_value DeviceSettingsAddon::GetPowerPolicy(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetPowerPolicy called");
    auto convertPowerScene2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        PowerScene powerScene;
        bool isUint = JsObjToPowerScene(env, argv, powerScene);
        if (!isUint) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        data.WriteUint32(static_cast<uint32_t>(powerScene));
        return ERR_OK;
    };
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "GetPowerPolicy";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::CUSTOM};
    addonMethodSign.argsConvert = {nullptr, convertPowerScene2Data};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    AdapterAddonData adapterAddonData{};
    if (JsObjectToData(env, info, addonMethodSign, &adapterAddonData) == nullptr) {
        return nullptr;
    }
    PowerPolicy powerPolicy;
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->GetPowerPolicy(adapterAddonData.data, powerPolicy);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("SetPowerPolicy failed!");
        return nullptr;
    }
    napi_value result = ConvertPolicyPolicyToJs(env, powerPolicy);
    return result;
}

bool DeviceSettingsAddon::JsObjToPowerScene(napi_env env, napi_value object, PowerScene &powerScene)
{
    uint32_t powerInt = 0;
    if (ParseUint(env, powerInt, object) && powerInt == static_cast<uint32_t>(PowerScene::TIME_OUT)) {
        powerScene = PowerScene(powerInt);
        return true;
    }
    return false;
}

bool DeviceSettingsAddon::JsObjToPowerPolicy(napi_env env, napi_value object, PowerPolicy &powerPolicy)
{
    uint32_t action = 0;
    if (!JsObjectToUint(env, object, "powerPolicyAction", true, action)) {
        EDMLOGE("SetPowerPolicy powerPolicyAction parse error!");
        return false;
    }
    uint32_t delayTime = 0;
    if (!JsObjectToUint(env, object, "delayTime", true, delayTime)) {
        EDMLOGE("SetPowerPolicy delayTime parse error!");
        return false;
    }
    powerPolicy.SetDelayTime(delayTime);
    if (!powerPolicy.SetPowerPolicyAction(action)) {
        return false;
    }
    return true;
}

napi_value DeviceSettingsAddon::ConvertPolicyPolicyToJs(napi_env env, PowerPolicy &powerPolicy)
{
    napi_value result = nullptr;
    NAPI_CALL(env, napi_create_object(env, &result));
    napi_value action = nullptr;
    NAPI_CALL(env, napi_create_uint32(env, static_cast<uint32_t>(powerPolicy.GetPowerPolicyAction()), &action));
    napi_value delayTime = nullptr;
    NAPI_CALL(env, napi_create_uint32(env, powerPolicy.GetDelayTime(), &delayTime));
    NAPI_CALL(env, napi_set_named_property(env, result, "powerPolicyAction", action));
    NAPI_CALL(env, napi_set_named_property(env, result, "delayTime", delayTime));
    return result;
}

napi_value DeviceSettingsAddon::SetScreenOffTime(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_SetScreenOffTime called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "SetScreenOffTime";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::INT32};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.apiVersionTag = EdmConstants::PERMISSION_TAG_VERSION_11;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->SetScreenOffTime(adapterAddonData.data);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("SetScreenOffTime failed!");
    }
    return nullptr;
}

napi_value DeviceSettingsAddon::GetScreenOffTime(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetScreenOffTime called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "GetScreenOffTime";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.apiVersionTag = EdmConstants::PERMISSION_TAG_VERSION_11;
    return AddonMethodAdapter(env, info, addonMethodSign, NativeGetScreenOffTime, NativeNumberCallbackComplete);
}

void DeviceSettingsAddon::NativeGetScreenOffTime(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeGetScreenOffTime called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->GetScreenOffTime(
        asyncCallbackInfo->data, asyncCallbackInfo->intRet);
}

napi_value DeviceSettingsAddon::InstallUserCertificate(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_InstallUserCertificate called");
    auto convertCertBlob2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        CertBlob certBlob;
        bool retCertBlob = ParseCertBlob(env, argv, certBlob);
        if (!retCertBlob) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        data.WriteUInt8Vector(certBlob.certArray);
        data.WriteString(certBlob.alias);
        return ERR_OK;
    };
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "InstallUserCertificate";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::CUSTOM};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.argsConvert = {nullptr, convertCertBlob2Data};
    return AddonMethodAdapter(env, info, addonMethodSign, NativeInstallUserCertificate, NativeStringCallbackComplete);
}

void DeviceSettingsAddon::NativeInstallUserCertificate(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeInstallUserCertificate called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->InstallUserCertificate(
        asyncCallbackInfo->data, asyncCallbackInfo->stringRet, asyncCallbackInfo->innerCodeMsg);
}

napi_value DeviceSettingsAddon::UninstallUserCertificate(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_UninstallUserCertificate called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "InstallUserCertificate";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::STRING};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    return AddonMethodAdapter(env, info, addonMethodSign, NativeUninstallUserCertificate, NativeVoidCallbackComplete);
}

void DeviceSettingsAddon::NativeUninstallUserCertificate(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeUninstallUserCertificate called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->UninstallUserCertificate(
        asyncCallbackInfo->data, asyncCallbackInfo->innerCodeMsg);
}

bool DeviceSettingsAddon::ParseCertBlob(napi_env env, napi_value object, CertBlob &certBlob)
{
    napi_valuetype type = napi_undefined;
    NAPI_CALL_BASE(env, napi_typeof(env, object, &type), false);
    if (type != napi_object) {
        EDMLOGE("type of param certblob is not object");
        return false;
    }
    if (!JsObjectToU8Vector(env, object, "inData", certBlob.certArray)) {
        EDMLOGE("uint8Array to vector failed");
        return false;
    }
    return JsObjectToString(env, object, "alias", true, certBlob.alias);
}

napi_value DeviceSettingsAddon::SetValue(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_SetValue called");
    size_t argc = ARGS_SIZE_THREE;
    napi_value argv[ARGS_SIZE_THREE] = { nullptr };
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_THREE, "parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object), "parameter admin error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ONE], napi_string), "parameter item error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_TWO], napi_string), "parameter value error");

    OHOS::AppExecFwk::ElementName elementName;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, elementName, argv[ARR_INDEX_ZERO]),
        "element name param error");
    std::string item;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseString(env, item, argv[ARR_INDEX_ONE]), "param 'item' error");
    std::string value;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseString(env, value, argv[ARR_INDEX_TWO]), "param 'value' error");
    int32_t ret = ERR_OK;
    auto proxy = DeviceSettingsProxy::GetDeviceSettingsProxy();
    if (item == EdmConstants::DeviceSettings::SCREEN_OFF) {
        int32_t screenOffTime = 0;
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseStringToInt(value, screenOffTime), "param 'screenOffTime' error");
        ret = proxy->SetScreenOffTime(elementName, screenOffTime, EdmConstants::PERMISSION_TAG_VERSION_12);
    } else if (item == EdmConstants::DeviceSettings::POWER_POLICY) {
        PowerScene powerScene;
        ASSERT_AND_THROW_PARAM_ERROR(env, JsStrToPowerScene(env, value, powerScene), "param 'powerScene' error");
        PowerPolicy powerPolicy;
        ASSERT_AND_THROW_PARAM_ERROR(env, JsStrToPowerPolicy(env, value, powerPolicy), "param 'powerPolicy' error");
        ret = proxy->SetPowerPolicy(elementName, powerScene, powerPolicy);
    } else if (item == EdmConstants::DeviceSettings::DATE_TIME) {
        int64_t dateTime = 0;
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseStringToLong(value, dateTime), "param 'dateTime' error");
        ret = DatetimeManagerProxy::GetDatetimeManagerProxy()->SetDateTime(elementName, dateTime,
            EdmConstants::PERMISSION_TAG_VERSION_12);
    } else if (item == EdmConstants::DeviceSettings::EYE_COMFORT) {
        ASSERT_AND_THROW_PARAM_ERROR(env, (value == "on" || value == "off"), "param 'eyeComfort' error");
        ret = proxy->SetEyeComfortMode(elementName, value);
    } else if (item == EdmConstants::DeviceSettings::DEFAULT_INPUT_METHOD) {
        ret = proxy->SetDefaultInputMethod(elementName, value);
    } else {
        ret = EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("SetValue failed! item is %{public}s", item.c_str());
    }
    return nullptr;
}

napi_value DeviceSettingsAddon::GetValue(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetValue called");
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object), "parameter admin error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ONE], napi_string), "parameter item error");
    OHOS::AppExecFwk::ElementName elementName;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, elementName, argv[ARR_INDEX_ZERO]),
        "element name param error");
    std::string item;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseString(env, item, argv[ARR_INDEX_ONE]), "param 'item' error");
    int32_t ret = ERR_OK;
    std::string stringRet;
    auto proxy = DeviceSettingsProxy::GetDeviceSettingsProxy();
    if (item == EdmConstants::DeviceSettings::SCREEN_OFF) {
        int32_t screenOffTime;
        ret = proxy->GetScreenOffTime(elementName, screenOffTime, EdmConstants::PERMISSION_TAG_VERSION_12);
        stringRet = std::to_string(screenOffTime);
    } else if (item == EdmConstants::DeviceSettings::POWER_POLICY) {
        PowerScene powerScene = PowerScene::TIME_OUT;
        PowerPolicy powerPolicy;
        ret = proxy->GetPowerPolicy(elementName, powerScene, powerPolicy);
        if (SUCCEEDED(ret)) {
            ret = ConvertPowerPolicyToJsStr(env, powerScene, powerPolicy, stringRet);
        }
    } else if (item == EdmConstants::DeviceSettings::EYE_COMFORT) {
        ret = proxy->GetEyeComfortMode(elementName, stringRet);
    } else {
        ret = EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("GetValue failed! item is %{public}s", item.c_str());
        return nullptr;
    }
    napi_value result;
    NAPI_CALL(env, napi_create_string_utf8(env, stringRet.c_str(), stringRet.size(), &result));
    return result;
}

napi_value DeviceSettingsAddon::setValueForAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_SetValueForAccount called");
    size_t argc = ARGS_SIZE_FOUR;
    napi_value argv[ARGS_SIZE_FOUR] = { nullptr };
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_THREE, "parameter count error");

    if (MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object)) {
        return HandleSetValueForAccountWithAdmin(env, argv, argc);
    } else {
        return HandleSetValueForAccountWithoutAdmin(env, argv, argc);
    }
}

napi_value DeviceSettingsAddon::HandleSetValueForAccountWithAdmin(napi_env env, napi_value *argv, size_t argc)
{
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_FOUR, "parameter count error");
    OHOS::AppExecFwk::ElementName elementName;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, elementName, argv[ARR_INDEX_ZERO]),
        "element name param error");
    int32_t item = -1;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, item, argv[ARR_INDEX_ONE]), "param 'item' error");
    int32_t accountId = 0;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, accountId, argv[ARR_INDEX_TWO]), "param 'accountId' error");
    std::string value;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseString(env, value, argv[ARR_INDEX_THREE]), "param 'value' error");

    int32_t ret = ERR_OK;
    auto proxy = DeviceSettingsProxy::GetDeviceSettingsProxy();
    if (item == static_cast<int32_t>(SettingsItem::DEVICE_NAME)) {
        ret = proxy->SetValueForAccount(elementName, accountId, value, EdmConstants::PERMISSION_TAG_VERSION_23);
    } else if (item == static_cast<int32_t>(SettingsItem::FLOATING_NAVIGATION)) {
        ret = proxy->SetFloatingNavigationForAccount(elementName, accountId, value,
            EdmConstants::PERMISSION_TAG_VERSION_23);
    } else {
        ret = EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("SetValueForAccount with admin failed! item is %{public}d", item);
    }
    return nullptr;
}

napi_value DeviceSettingsAddon::HandleSetValueForAccountWithoutAdmin(napi_env env, napi_value *argv, size_t argc)
{
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, argc >= ARGS_SIZE_THREE, "parameter count error", ErrcodeType::NUMBER);
    int32_t item = -1;
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, ParseInt(env, item, argv[ARR_INDEX_ZERO]), "param 'item' error",
        ErrcodeType::NUMBER);
    int32_t accountId = 0;
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, ParseInt(env, accountId, argv[ARR_INDEX_ONE]), "param 'accountId' error",
        ErrcodeType::NUMBER);
    std::string value;
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, ParseString(env, value, argv[ARR_INDEX_TWO]), "param 'value' error",
        ErrcodeType::NUMBER);

    if (!IsSettingItem(item) || !IsSettingItemSupportedWithoutAdmin(item)) {
        napi_throw(env, CreateError(env, EdmReturnErrCode::INTERFACE_UNSUPPORTED, ErrcodeType::NUMBER));
        EDMLOGE("SetValueForAccountWithoutAdmin: item %{public}d is not supported", item);
        return nullptr;
    }
    if (accountId < EdmConstants::DEFAULT_USER_ID) {
        napi_throw(env, CreateError(env, EdmReturnErrCode::UID_INVALID, ErrcodeType::NUMBER));
        EDMLOGE("SetValueForAccountWithoutAdmin: accountId %{public}d < %{public}d", accountId,
            EdmConstants::DEFAULT_USER_ID);
        return nullptr;
    }
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->SetValueForAccountWithoutAdmin(accountId,
        static_cast<SettingsItem>(item), value, GetInterfaceCodeBySettingItem(item));
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        EDMLOGE("SetValueForAccountWithoutAdmin failed! ret is %{public}d", ret);
    }
    return nullptr;
}

napi_value DeviceSettingsAddon::getValueForAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetValueForAccount called");
    size_t argc = ARGS_SIZE_THREE;
    napi_value argv[ARGS_SIZE_THREE] = { nullptr };
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "parameter count error");

    if (argc >= ARGS_SIZE_THREE) {
        return HandleGetValueForAccountWithAdmin(env, argv, argc);
    }
    if (argc == ARGS_SIZE_TWO) {
        return HandleGetValueForAccountWithoutAdmin(env, argv, argc);
    }
    napi_throw(env, CreateError(env, EdmReturnErrCode::PARAM_ERROR));
    return nullptr;
}

napi_value DeviceSettingsAddon::HandleGetValueForAccountWithAdmin(napi_env env, napi_value *argv, size_t argc)
{
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_THREE, "parameter count error");
    OHOS::AppExecFwk::ElementName elementName;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, elementName, argv[ARR_INDEX_ZERO]),
        "element name param error");
    int32_t item = -1;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, item, argv[ARR_INDEX_ONE]), "param 'item' error");

    int32_t accountId = 0;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, accountId, argv[ARR_INDEX_TWO]),
        "parameter accountId parse error");
    int32_t ret = ERR_OK;
    std::string stringRet;
    auto proxy = DeviceSettingsProxy::GetDeviceSettingsProxy();
    if (item == static_cast<int32_t>(SettingsItem::DEVICE_NAME)) {
        ret = proxy->GetValueForAccount(elementName, accountId, stringRet, EdmConstants::PERMISSION_TAG_VERSION_23);
    } else if (item == static_cast<int32_t>(SettingsItem::FLOATING_NAVIGATION)) {
        ret = proxy->GetFloatingNavigationForAccount(elementName, accountId, stringRet,
            EdmConstants::PERMISSION_TAG_VERSION_23);
    } else {
        ret = EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("GetValueForAccount with admin failed! item is %{public}d", item);
        return nullptr;
    }
    napi_value result;
    NAPI_CALL(env, napi_create_string_utf8(env, stringRet.c_str(), stringRet.size(), &result));
    return result;
}

napi_value DeviceSettingsAddon::HandleGetValueForAccountWithoutAdmin(napi_env env, napi_value *argv, size_t argc)
{
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, argc >= ARGS_SIZE_TWO, "parameter count error", ErrcodeType::NUMBER);
    int32_t item = -1;
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, ParseInt(env, item, argv[ARR_INDEX_ZERO]), "param 'item' error",
        ErrcodeType::NUMBER);
    int32_t accountId = 0;
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, ParseInt(env, accountId, argv[ARR_INDEX_ONE]),
        "param 'accountId' error", ErrcodeType::NUMBER);

    if (accountId < EdmConstants::DEFAULT_USER_ID) {
        napi_throw(env, CreateError(env, EdmReturnErrCode::UID_INVALID, ErrcodeType::NUMBER));
        EDMLOGE("GetValueForAccountWithoutAdmin: accountId %{public}d < %{public}d", accountId,
            EdmConstants::DEFAULT_USER_ID);
        return nullptr;
    }
    std::string stringRet;
    napi_value result;
    if (!IsSettingItem(item) || !IsSettingItemSupportedWithoutAdmin(item)) {
        EDMLOGW("GetValueForAccountWithoutAdmin: item %{public}d is not supported, return empty string", item);
        NAPI_CALL(env, napi_create_string_utf8(env, "", 0, &result));
        return result;
    }
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->GetValueForAccountWithoutAdmin(accountId,
        static_cast<SettingsItem>(item), stringRet, GetInterfaceCodeBySettingItem(item));
    if (ret == EdmReturnErrCode::INTERFACE_UNSUPPORTED) {
        EDMLOGW("GetValueForAccountWithoutAdmin: item %{public}d is not supported, return empty string", item);
        NAPI_CALL(env, napi_create_string_utf8(env, "", 0, &result));
        return result;
    }
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        EDMLOGE("GetValueForAccountWithoutAdmin failed! ret is %{public}d", ret);
        return nullptr;
    }
    NAPI_CALL(env, napi_create_string_utf8(env, stringRet.c_str(), stringRet.size(), &result));
    return result;
}

bool DeviceSettingsAddon::IsSettingItem(int32_t item)
{
    return item >= static_cast<int32_t>(SettingsItem::DEVICE_NAME) &&
        item <= static_cast<int32_t>(SettingsItem::POWER_POLICY_AC);
}

std::uint32_t DeviceSettingsAddon::GetInterfaceCodeBySettingItem(int32_t item)
{
    if (item == static_cast<int32_t>(SettingsItem::DEVICE_NAME)) {
        return EdmInterfaceCode::SET_DEVICE_NAME;
    }
    if (item == static_cast<int32_t>(SettingsItem::FLOATING_NAVIGATION)) {
        return EdmInterfaceCode::SET_FLOATING_NAVIGATION;
    }
    return EdmInterfaceCode::POWER_MODE_SETTINGS;
}

bool DeviceSettingsAddon::IsSettingItemSupportedWithoutAdmin(int32_t item)
{
    SettingsItem settingsItem = static_cast<SettingsItem>(item);
    return std::find(SETTING_ITEM_SUPPORTED_WITHOUT_ADMIN.begin(), SETTING_ITEM_SUPPORTED_WITHOUT_ADMIN.end(),
        settingsItem) != SETTING_ITEM_SUPPORTED_WITHOUT_ADMIN.end();
}

bool DeviceSettingsAddon::JsStrToPowerScene(napi_env env, std::string jsStr, PowerScene &powerScene)
{
    cJSON *json = cJSON_Parse(jsStr.c_str());
    if (json == nullptr) {
        return false;
    }
    cJSON *itemPowerScene = cJSON_GetObjectItem(json, "powerScene");
    if (!cJSON_IsNumber(itemPowerScene)) {
        cJSON_Delete(json);
        return false;
    }
    powerScene = PowerScene(itemPowerScene->valueint);
    cJSON_Delete(json);
    return true;
}

bool DeviceSettingsAddon::JsStrToPowerPolicy(napi_env env, std::string jsStr, PowerPolicy &powerPolicy)
{
    cJSON *json = cJSON_Parse(jsStr.c_str());
    if (json == nullptr) {
        return false;
    }
    cJSON *itemPowerPolicy = cJSON_GetObjectItem(json, "powerPolicy");
    if (!cJSON_IsObject(itemPowerPolicy)) {
        cJSON_Delete(json);
        return false;
    }
    cJSON *delayTime = cJSON_GetObjectItem(itemPowerPolicy, "delayTime");
    if (!cJSON_IsNumber(delayTime)) {
        cJSON_Delete(json);
        return false;
    }
    powerPolicy.SetDelayTime(delayTime->valueint);
    cJSON *powerPolicyAction = cJSON_GetObjectItem(itemPowerPolicy, "powerPolicyAction");
    if (!cJSON_IsNumber(powerPolicyAction)) {
        cJSON_Delete(json);
        return false;
    }
    bool setActionRet = powerPolicy.SetPowerPolicyAction(powerPolicyAction->valueint);
    cJSON_Delete(json);
    return setActionRet;
}

int32_t DeviceSettingsAddon::ConvertPowerPolicyToJsStr(napi_env env, PowerScene &powerScene, PowerPolicy &powerPolicy,
    std::string &info)
{
    cJSON *json = nullptr;
    CJSON_CREATE_OBJECT_AND_CHECK(json, EdmReturnErrCode::SYSTEM_ABNORMALLY);
    cJSON *powerPoilcyJs = nullptr;
    CJSON_CREATE_OBJECT_AND_CHECK_AND_CLEAR(powerPoilcyJs, EdmReturnErrCode::SYSTEM_ABNORMALLY, json);
    cJSON_AddNumberToObject(powerPoilcyJs, "powerPolicyAction",
        static_cast<uint32_t>(powerPolicy.GetPowerPolicyAction()));
    cJSON_AddNumberToObject(powerPoilcyJs, "delayTime", powerPolicy.GetDelayTime());
    cJSON_AddNumberToObject(json, "powerScene", static_cast<uint32_t>(powerScene));
    bool ret = cJSON_AddItemToObject(json, "powerPolicy", powerPoilcyJs);
    if (!ret) {
        cJSON_Delete(json);
        cJSON_Delete(powerPoilcyJs);
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    char *jsonStr = cJSON_PrintUnformatted(json);
    if (jsonStr == nullptr) {
        cJSON_Delete(json);
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    info = std::string(jsonStr);
    cJSON_Delete(json);
    cJSON_free(jsonStr);
    return ERR_OK;
}

napi_value DeviceSettingsAddon::SetHomeWallPaper(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_SetHomeWallPaper called");
    return SetWallPaper(env, info, true);
}

napi_value DeviceSettingsAddon::SetUnlockWallPaper(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_SetUnlockWallPaper called");
    return SetWallPaper(env, info, false);
}

napi_value DeviceSettingsAddon::SetWallPaper(napi_env env, napi_callback_info info, bool isHomeWallPaper)
{
    auto convertFd2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        int32_t fd = -1;
        if (!ParseInt(env, fd, argv)) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        data.WriteFileDescriptor(fd);
        return ERR_OK;
    };

    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "SetWallPaper";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::CUSTOM};
    addonMethodSign.argsConvert = {nullptr, convertFd2Data};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.apiVersionTag = WITHOUT_PERMISSION_TAG;
    if (isHomeWallPaper) {
        return AddonMethodAdapter(env, info, addonMethodSign, NativeSetHomeWallPaper, NativeVoidCallbackComplete);
    }
    return AddonMethodAdapter(env, info, addonMethodSign, NativeSetUnlockWallPaper, NativeVoidCallbackComplete);
}

void DeviceSettingsAddon::NativeSetHomeWallPaper(napi_env env, void* data)
{
    NativeSetWallPaper(env, data, true);
}

void DeviceSettingsAddon::NativeSetUnlockWallPaper(napi_env env, void* data)
{
    NativeSetWallPaper(env, data, false);
}

void DeviceSettingsAddon::NativeSetWallPaper(napi_env env, void* data, bool isHomeWallPaper)
{
    EDMLOGI("NativeSetWallPaper called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->data.WriteBool(isHomeWallPaper);
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->SetWallPaper(asyncCallbackInfo->data,
        asyncCallbackInfo->innerCodeMsg);
    if (FAILED(ret)) {
        asyncCallbackInfo->ret = ret;
    }
}

napi_value DeviceSettingsAddon::SetSwitchStatus(napi_env env, napi_callback_info info)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "SetSwitchStatus";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::INT32, EdmAddonCommonType::INT32};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    if (JsObjectToData(env, info, addonMethodSign, &adapterAddonData) == nullptr) {
        return nullptr;
    }
    int32_t retCode = DeviceSettingsProxy::GetDeviceSettingsProxy()->SetSwitchStatus(adapterAddonData.data);
    if (FAILED(retCode)) {
        napi_throw(env, CreateError(env, retCode, ErrcodeType::NUMBER));
    }
    return nullptr;
}

napi_value DeviceSettingsAddon::GetSwitchStatus(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetSwitchStatus called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "GetSwitchStatus";
    addonMethodSign.argsType = {EdmAddonCommonType::INT32};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    if (JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData) == nullptr) {
        return nullptr;
    }
    SwitchStatus status = SwitchStatus::UNKNOWN;
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->GetSwitchStatus(
        adapterAddonData.data, status);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        EDMLOGE("GetSwitchStatus failed!");
        return nullptr;
    }
    napi_value result = nullptr;
    NAPI_CALL(env, napi_create_int32(env, static_cast<int32_t>(status), &result));
    return result;
}

napi_value DeviceSettingsAddon::SetEnterpriseDisplayInfo(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_SetEnterpriseDisplayInfo called");
    size_t argc = ARGS_SIZE_ONE;
    napi_value argv[ARGS_SIZE_ONE] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    std::string enterpriseName;
    bool isParamValid = MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object);
    if (!isParamValid) {
        napi_throw(env, CreateError(env, EdmReturnErrCode::PARAM_ERROR, ErrcodeType::NUMBER));
        return nullptr;
    }
    isParamValid = argc >= ARGS_SIZE_ONE && argv[ARR_INDEX_ZERO] != nullptr &&
        JsObjectToString(env, argv[ARR_INDEX_ZERO], EdmConstants::ENTERPRISE_DISPLAY_INFO_NAME, true, enterpriseName);
    if (!isParamValid) {
        EDMLOGE("NAPI_SetEnterpriseDisplayInfo parse parameter error");
        napi_throw(env, CreateError(env, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED, ErrcodeType::NUMBER));
        return nullptr;
    }
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->SetEnterpriseDisplayInfo(enterpriseName);
    if (FAILED(ret)) {
        EDMLOGE("NAPI_SetEnterpriseDisplayInfo failed. %{public}d", ret);
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
    }
    return nullptr;
}

napi_value DeviceSettingsAddon::GetEnterpriseDisplayInfo(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetEnterpriseDisplayInfo called");
    std::string enterpriseName;
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->GetEnterpriseDisplayInfo(enterpriseName);
    if (FAILED(ret)) {
        EDMLOGE("NAPI_GetEnterpriseDisplayInfo failed. %{public}d", ret);
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        return nullptr;
    }
    napi_value result = nullptr;
    NAPI_CALL(env, napi_create_object(env, &result));
    napi_value nEnterpriseName = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, enterpriseName.c_str(), enterpriseName.size(), &nEnterpriseName));
    NAPI_CALL(env, napi_set_named_property(env, result, EdmConstants::ENTERPRISE_DISPLAY_INFO_NAME, nEnterpriseName));
    return result;
}

static napi_value ConvertInt32VectorToJs(napi_env env, const std::vector<int32_t> &int32Vector)
{
    napi_value result = nullptr;
    NAPI_CALL(env, napi_create_array(env, &result));
    ConvertInt32VectorToJS(env, int32Vector, result);
    return result;
}

napi_value DeviceSettingsAddon::GetHiddenSettingsMenu(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetHiddenSettingsMenu called");
    size_t argc = ARGS_SIZE_ONE;
    napi_value argv[ARGS_SIZE_ONE] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_ONE, "parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object),
                                 "parameter admin error");
    OHOS::AppExecFwk::ElementName elementName;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, elementName, argv[ARR_INDEX_ZERO]),
        "element name param error");
    int32_t userId = 0;
    AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(userId);
    std::vector<int32_t> hiddenSettingsMenu;
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->GetHiddenSettingsMenu(elementName, userId,
                                                                                       hiddenSettingsMenu);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("GetHiddenSettingsMenu failed!");
        return nullptr;
    }
    napi_value result = ConvertInt32VectorToJs(env, hiddenSettingsMenu);
    return result;
}

napi_value DeviceSettingsAddon::AddHiddenSettingsMenu(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_AddHiddenSettingsMenu called");
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "Parameter count error.");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object),
                                 "The first parameter must be want.");
    OHOS::AppExecFwk::ElementName elementName;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, elementName, argv[ARR_INDEX_ZERO]),
                                 "The element name param error.");
    std::vector<int32_t> hiddenSettingsMenu;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseIntArray(env, hiddenSettingsMenu, argv[ARR_INDEX_ONE]),
                                 "The second parameter must be array.");
    int32_t userId = 0;
    AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(userId);
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->AddHiddenSettingsMenu(elementName, userId,
                                                                                       hiddenSettingsMenu);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("AddHiddenSettingsMenu failed!");
        return nullptr;
    }
    return nullptr;
}

napi_value DeviceSettingsAddon::RemoveHiddenSettingsMenu(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveHiddenSettingsMenu called");
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "Parameter count error.");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object),
                                 "The first parameter must be want.");
    OHOS::AppExecFwk::ElementName elementName;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, elementName, argv[ARR_INDEX_ZERO]),
                                 "The element name param error.");
    std::vector<int32_t> hiddenSettingsMenu;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseIntArray(env, hiddenSettingsMenu, argv[ARR_INDEX_ONE]),
                                 "The second parameter must be array.");
    int32_t userId = 0;
    AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(userId);
    int32_t ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->RemoveHiddenSettingsMenu(elementName, userId,
                                                                                          hiddenSettingsMenu);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("RemoveHiddenSettingsMenu failed!");
        return nullptr;
    }
    return nullptr;
}

void DeviceSettingsAddon::CreateControlPanelTopToggleListObject(napi_env env, napi_value value)
{
    CreateControlPanelToggleObject(env, value, CONTROL_PANEL_TOP_TOGGLES);
}

void DeviceSettingsAddon::CreateControlPanelQuickToggleListObject(napi_env env, napi_value value)
{
    CreateControlPanelToggleObject(env, value, CONTROL_PANEL_QUICK_TOGGLES);
}

napi_value DeviceSettingsAddon::SetControlPanelRestricted(napi_env env, napi_callback_info info)
{
    EDMLOGI("SetControlPanelRestricted called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "setControlPanelRestricted";
    addonMethodSign.argsType = {EdmAddonCommonType::BOOLEAN};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.policyCode = EdmInterfaceCode::CONTROL_PANEL_RESTRICTED;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.isAsync = true;
    return AddonMethodAdapterNew(env, info, addonMethodSign, NativeSetControlPanelRestricted,
        NativeVoidCallbackComplete);
}

void DeviceSettingsAddon::NativeSetControlPanelRestricted(napi_env env, void *data)
{
    EDMLOGI("NativeSetControlPanelRestricted called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->SetDisallowedPolicyImplicitAdmin(
        asyncCallbackInfo->data, EdmInterfaceCode::CONTROL_PANEL_RESTRICTED);
}

napi_value DeviceSettingsAddon::GetControlPanelRestricted(napi_env env, napi_callback_info info)
{
    EDMLOGI("GetControlPanelRestricted called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getControlPanelRestricted";
    addonMethodSign.argsType = {};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.policyCode = EdmInterfaceCode::CONTROL_PANEL_RESTRICTED;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.isAsync = true;
    return AddonMethodAdapterNew(env, info, addonMethodSign, NativeGetControlPanelRestricted,
        NativeBoolCallbackComplete);
}

void DeviceSettingsAddon::NativeGetControlPanelRestricted(napi_env env, void *data)
{
    EDMLOGI("NativeGetControlPanelRestricted called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->GetDisallowedPolicyImplicitAdmin(
        asyncCallbackInfo->data, EdmInterfaceCode::CONTROL_PANEL_RESTRICTED, asyncCallbackInfo->boolRet);
}

napi_value DeviceSettingsAddon::SetControlPanelQuickToggleListForAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("SetControlPanelQuickToggleListForAccount called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "setControlPanelQuickToggleListForAccount";
    addonMethodSign.argsType = {EdmAddonCommonType::CUSTOM, EdmAddonCommonType::USERID};
    addonMethodSign.argsConvert = {ControlPanelQuickToggleListToData, nullptr};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.policyCode = EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.isAsync = true;
    return AddonMethodAdapterNew(env, info, addonMethodSign, NativeSetControlPanelQuickToggleListForAccount,
        NativeVoidCallbackComplete);
}

void DeviceSettingsAddon::NativeSetControlPanelQuickToggleListForAccount(napi_env env, void *data)
{
    EDMLOGI("NativeSetControlPanelQuickToggleListForAccount called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->SetDisallowedPolicyImplicitAdmin(
        asyncCallbackInfo->data, EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST);
}

napi_value DeviceSettingsAddon::GetControlPanelQuickToggleListForAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("GetControlPanelQuickToggleListForAccount called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getControlPanelQuickToggleListForAccount";
    addonMethodSign.argsType = {EdmAddonCommonType::USERID};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.policyCode = EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.isAsync = true;
    return AddonMethodAdapterNew(env, info, addonMethodSign, NativeGetControlPanelQuickToggleListForAccount,
        NativeArrayIntCallbackComplete);
}

void DeviceSettingsAddon::NativeGetControlPanelQuickToggleListForAccount(napi_env env, void *data)
{
    EDMLOGI("NativeGetControlPanelQuickToggleListForAccount called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->GetArrayStringPolicyImplicitAdmin(
        asyncCallbackInfo->data, EdmInterfaceCode::CONTROL_PANEL_QUICK_TOGGLE_LIST,
        asyncCallbackInfo->arrayStringRet);
    if (asyncCallbackInfo->ret == ERR_OK) {
        ConvertKeysToEnumValues(asyncCallbackInfo->arrayStringRet, CONTROL_PANEL_QUICK_TOGGLES,
            asyncCallbackInfo->arrayIntRet);
    }
}

napi_value DeviceSettingsAddon::SetControlPanelTopToggleListForAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("SetControlPanelTopToggleListForAccount called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "setControlPanelTopToggleListForAccount";
    addonMethodSign.argsType = {EdmAddonCommonType::CUSTOM, EdmAddonCommonType::USERID};
    addonMethodSign.argsConvert = {ControlPanelTopToggleListToData, nullptr};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.policyCode = EdmInterfaceCode::CONTROL_PANEL_TOP_TOGGLE_LIST;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.isAsync = true;
    return AddonMethodAdapterNew(env, info, addonMethodSign, NativeSetControlPanelTopToggleListForAccount,
        NativeVoidCallbackComplete);
}

void DeviceSettingsAddon::NativeSetControlPanelTopToggleListForAccount(napi_env env, void *data)
{
    EDMLOGI("NativeSetControlPanelTopToggleListForAccount called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->SetDisallowedPolicyImplicitAdmin(
        asyncCallbackInfo->data, EdmInterfaceCode::CONTROL_PANEL_TOP_TOGGLE_LIST);
}

napi_value DeviceSettingsAddon::GetControlPanelTopToggleListForAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("GetControlPanelTopToggleListForAccount called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getControlPanelTopToggleListForAccount";
    addonMethodSign.argsType = {EdmAddonCommonType::USERID};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.policyCode = EdmInterfaceCode::CONTROL_PANEL_TOP_TOGGLE_LIST;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.isAsync = true;
    return AddonMethodAdapterNew(env, info, addonMethodSign, NativeGetControlPanelTopToggleListForAccount,
        NativeArrayIntCallbackComplete);
}

void DeviceSettingsAddon::NativeGetControlPanelTopToggleListForAccount(napi_env env, void *data)
{
    EDMLOGI("NativeGetControlPanelTopToggleListForAccount called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    asyncCallbackInfo->ret = DeviceSettingsProxy::GetDeviceSettingsProxy()->GetArrayStringPolicyImplicitAdmin(
        asyncCallbackInfo->data, EdmInterfaceCode::CONTROL_PANEL_TOP_TOGGLE_LIST,
        asyncCallbackInfo->arrayStringRet);
    if (asyncCallbackInfo->ret == ERR_OK) {
        ConvertKeysToEnumValues(asyncCallbackInfo->arrayStringRet, CONTROL_PANEL_TOP_TOGGLES,
            asyncCallbackInfo->arrayIntRet);
    }
}

static napi_module g_deviceSettingsModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = DeviceSettingsAddon::Init,
    .nm_modname = "enterprise.deviceSettings",
    .nm_priv = ((void *)0),
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void DeviceSettingsRegister()
{
    napi_module_register(&g_deviceSettingsModule);
}