/*
 * Copyright (c) 2023-2024 Huawei Device Co., Ltd.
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

#ifndef COMMON_NATIVE_INCLUDE_EDM_CONSTANTS_H
#define COMMON_NATIVE_INCLUDE_EDM_CONSTANTS_H

#include <iostream>

namespace OHOS {
namespace EDM {
namespace EdmConstants {
    constexpr int32_t DECIMAL = 10;
    constexpr int32_t DATASHARE_WAIT_TIME = 4;
    constexpr int32_t DATASHARE_WAIT_TIME_MAX = 10;
    constexpr uint32_t APPID_MAX_SIZE = 200;
    constexpr uint32_t DISALLOWED_UNINSTALL_APPS_MAX_SIZE = 200;
    constexpr uint32_t VIRTUAL_INSTALL_APPS_MAX_SIZE = 20;
    constexpr uint32_t VIRTUAL_INSTALL_ERR_MSG_MAX_SIZE = 1024;
    constexpr int32_t DEFAULT_USER_ID = 100;
    constexpr int32_t SMS_SERVICE_UID = 1001;
    constexpr int32_t BLUETOOTH_SERVICE_UID = 1002;
    constexpr int32_t USERIAM_SERVICE_UID = 1088;
    constexpr int32_t BACKUP_RESTORE_FRAMEWORK_UID = 1089;
    constexpr int32_t USB_SERVICE_UID = 1018;
    constexpr int32_t DISK_MANAGER_UID = 1091;
    constexpr int32_t RESOURCE_SCHEDULE_UID = 1096;
    constexpr int32_t SAMGR_SERVICE_UID = 5555;
    constexpr int32_t COMMUNICATION_SERVICE_UID = 5523;
    constexpr int32_t USB_ERRCODE_INTERFACE_INVALID_OPERATION = 88080385;
    constexpr int32_t USB_ERRCODE_INTERFACE_INVALID_VALUE = 88080386;
    constexpr int32_t USB_ERRCODE_INTERFACE_NAME_NOT_FOUND = 88080387;
    constexpr int32_t USB_ERRCODE_INTERFACE_NO_INIT = 88080389;
    constexpr uint32_t ALLOWED_USB_DEVICES_MAX_SIZE = 1000;
    constexpr uint32_t WIFI_LIST_MAX_SIZE = 200;
    constexpr uint32_t WIFI_BSSID_LENGTH = 17;
    constexpr uint32_t WIFI_SSID_MAX_LENGTH = 32;
    constexpr int32_t STORAGE_USB_POLICY_READ_WRITE = 0;
    constexpr int32_t STORAGE_USB_POLICY_READ_ONLY = 1;
    constexpr int32_t STORAGE_USB_POLICY_DISABLED = 2;
    constexpr int32_t USB_INTERFACE_DESCRIPTOR = 0;
    constexpr int32_t USB_DEVICE_DESCRIPTOR = 1;
    constexpr uint32_t DISALLOWED_USB_DEVICES_TYPES_MAX_SIZE = 200;
    constexpr uint32_t DISALLOWED_PERMISSIVE_USB_DEVICES_TYPES_MAX_SIZE = 1000;
    constexpr uint32_t ALLOWED_ODD_BURN_USB_DEVICES_MAX_SIZE = 10000;
    constexpr uint32_t ALLOWED_HOTSPOT_CLIENT_LIST_MAX_SIZE = 1000;
    constexpr int32_t DISTRIBUTE_SERVICE_TYPE_COLLABORATION = 0;
    constexpr int32_t ODD_CONTROL_TYPE_BURN = 0;
    constexpr int32_t ODD_CONTROL_TYPE_ERASE = 1;
    constexpr uint32_t AUTO_START_APPS_MAX_SIZE = 10;
    constexpr uint32_t KEEP_ALIVE_APPS_MAX_SIZE = 10;
    constexpr uint32_t BLUETOOTH_LIST_MAX_SIZE = 1000;
    constexpr uint32_t DISALLOWED_NEARLINK_PROTOCOLS_MAX_SIZE = 10;
    constexpr int32_t DISALLOW_LIST_FOR_ACCOUNT_MAX_SIZE = 1000;
    constexpr int32_t DEFAULT_LOOP_MAX_SIZE = 10000;
    constexpr uint32_t POLICIES_MAX_SIZE = 200;
    constexpr uint32_t PATCH_INFO_MAX_SIZE = 200;
    constexpr uint32_t MANAGE_APPS_MAX_SIZE = 10;
    constexpr uint32_t AUTH_INFO_MAX_SIZE = 65535;
    constexpr uint32_t NOTIFICATION_BUNDLES_MAX_SIZE = 200;
    constexpr int32_t LOG_DOMAINID = 0xD001E00;
    constexpr uint32_t MENUS_TO_HIDDEN_LIST_MAX_SIZE = 200;
    constexpr int32_t ALLOWED_PRINTER_IP_ADDRESSES_MAX_SIZE = 100;
    constexpr int32_t OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE = 10;
    constexpr uint32_t INHOUSE_MANIFEST_MAX_BYTES = 1 * 1024 * 1024;
    constexpr uint32_t INHOUSE_APP_MODULE_MAX_COUNT = 200;
    constexpr int32_t INHOUSE_REQUEST_TIMEOUT_MS = 60000;
    constexpr uint32_t INHOUSE_TASK_MAX_INFLIGHT_COUNT = 32;
    constexpr int64_t INHOUSE_TASK_HOLD_SECONDS = 600;
    // Acceptance answers of the app-market install task, mirrored from its own protocol.
    constexpr int32_t INHOUSE_TASK_STATUS_DUPLICATE_TASK = -2;
    constexpr int32_t INHOUSE_TASK_STATUS_VERSION_NOT_GREATER = -3;

    constexpr int32_t EDM_UID = 3057;

    constexpr size_t MAX_PARCEL_CAPACITY = 100 * 1024 * 1024; // 100M
    constexpr size_t MAX_PARCEL_CAPACITY_OF_ASHMEM = 1024 * 1024 * 1024; // max allow 1 GB resource size
    constexpr size_t MAX_IPC_RAWDATA_SIZE = 120 * 1024 * 1024; // max ipc size 120MB
    constexpr int32_t MAX_WATERMARK_IMAGE_SIZE = 512000; // 500 * 1024
    constexpr int32_t MAX_DISK_ERASE_IMAGE_SIZE = 5120; // 5 * 1024

    const char* const PERMISSION_TAG_VERSION_11 = "version_11";
    const char* const PERMISSION_TAG_VERSION_12 = "version_12";
    const char* const PERMISSION_TAG_VERSION_23 = "version_23";
    const char* const PERMISSION_TAG_VERSION_26 = "version_26";
    const char* const PERMISSION_TAG_SYSTEM_API = "system";
    const char* const PERMISSION_TAG_NORMAL = "normal";
    const char* const SCENE_APP_UNINSTALL = "app_uninstall";
    const char* const EDM_CONFIG_CHANGED_EVENT = "usual.event.EDM_CONFIG_CHANGED";
    const char* const COMPANION_AI_CHANGED_EVENT = "edm.event.COMPANION_AI_CHANGED";
    const char* const GESTURE_POLICY_CHANGED_EVENT = "edm.event.GESTURE_POLICY_CHANGED";
    const char* const SCENEBOARD_BUNDLE_NAME = "com.ohos.sceneboard";

    const char* const DISALLOW_FOR_ACCOUNT_TYPE = "disallowForAccount";
    const char* const FINGERPRINT_AUTH_TYPE = "fingerprintAuth";

    const char* const ENTERPRISE_DEVICE_DEFAULT_TEXT = "EnterpriseDeviceDefaultText";
    const char* const ENTERPRISE_DEVICE_TEXT = "EnterpriseDeviceText";
    const char* const ENTERPRISE_MANAGED_TIPS = "enterpriseManagedTips";
    const char* const MANAGED_TIPS_DISABLED = "persist.edm.show_managed_tips_disabled";
    const char* const ENTERPRISE_MANAGED_TIPS_ON_SETTINGS = "enterpriseManagedTipsOnSettings";
    const char* const MANAGED_TIPS_DISABLED_ON_SETTINGS = "persist.edm.show_settings_managed_tips_disabled";

    const char* const ENTERPRISE_DISPLAY_INFO = "enterpriseDisplayInfo";
    const char* const ENTERPRISE_DISPLAY_INFO_NAME = "enterpriseName";
    const char* const ENTERPRISE_DISPLAY_INFO_DEFAULT = "default";
    constexpr uint32_t MIN_ENTERPRISE_NAME_LENGTH = 1;
    constexpr uint32_t MAX_ENTERPRISE_NAME_LENGTH = 30;
    constexpr uint32_t MAX_ENTERPRISE_DISPLAY_LANGUAGE_COUNT = 5;
    constexpr uint32_t MAX_ENTERPRISE_DISPLAY_INFO_LENGTH = 4096;

    const char* const DEVICE_MANAGEMENT_TEXT = "DeviceManagement";
    const char* const MANAGEMENT_NOTIFICATION_TIPS = "management_notification_tips";
    const char* const REMOVED_MANAGEMENT_NOTIFICATION_TIPS = "removed_management_notification_tips";
    const char* const SENSITIVE_CALL_NOTIFIED_TITLE = "sensitive_call_notification_title";
    const char* const SENSITIVE_CALL_NOTIFIED_BODY = "sensitive_call_notification_body";
    const char* const APP_IDENTIFIER = "appIdentifier";

    // Install local enterprise app settings database
    const char* const KEY_INSTALL_LOCAL_APP_POLICY = "com.enterprise.install.local.app.policy";
    const char* const KEY_INSTALL_LOCAL_APP_USER_POLICY = "com.enterprise.install.local.app.user.policy";
    const char* const SETTINGS_DATA_BASE_URI =
        "datashare:///com.ohos.settingsdata/entry/settingsdata/SETTINGSDATA?Proxy=true";
    const char* const SETTINGS_DATA_SECURE_URI_PREFIX =
        "datashare:///com.ohos.settingsdata/entry/settingsdata/USER_SETTINGSDATA_SECURE_";
    const char* const SETTINGS_DATA_URI_SUFFIX = "?Proxy=true";

    // app-distribution-type
    constexpr const char* APP_DISTRIBUTION_TYPE_NONE = "none";

    constexpr const char* CONST_TRUE = "true";
    constexpr const char* CONST_FALSE = "false";

    constexpr const char* APP_PROVISION_TYPE_RELEASE = "release";

    // 使能外设存储管控，true为使能，2B版本默认为true，2C版本默认为false
    constexpr const char* CONST_ENTERPRISE_EXTERNAL_STORAGE_DEVICE_MANAGE_ENABLE =
        "const.enterprise.external_storage_device.manage.enable";

    // 外置存储设备挂载拦截使能persist参数
    constexpr const char* PARAM_EDM_ENABLE_EXTERNAL_STORAGE_MOUNT_INTERCEPT =
        "persist.edm.enable_external_storage_mount_intercept";

    // 控制中心图标裁剪管控标记persist参数
    constexpr const char* PARAM_EDM_CONTROL_PANEL_RESTRICTED = "persist.edm.control_panel_restricted";
    
    // USB 拦截管控使能 persist 参数（以需求/SDK 为准：true/false）
    constexpr const char* PARAM_EDM_USB_INTERCEPT_ENABLE =
        "persist.edm.usb.intercept_enable";

    namespace ApplicationManager {
        const char* const PARAM_EDM_KIOSK_ALLOW_NOTIFICATION_CENTER = "persist.edm.kiosk.allow_notification_center";
        const char* const PARAM_EDM_KIOSK_ALLOW_CONTROL_CENTER = "persist.edm.kiosk.allow_control_center";
        const char* const PARAM_EDM_KIOSK_ALLOW_GESTURE_CONTROL = "persist.edm.kiosk.allow_gesture_control";
        const char* const PARAM_EDM_KIOSK_ALLOW_SIDE_DOCK = "persist.edm.kiosk.allow_side_dock";
        const char* const ENTERPRISE_CUSTOM_HIDE_APP_LIST = "com.enterprise.custom_hide_app_list";
    }

    namespace BundleManager {
        const char* const HAP_DIRECTORY = "/data/service/el1/public/edm/stream_install";
    }

    namespace SystemManager {
        constexpr int64_t MAX_FONT_FILE_SIZE = 1024 * 1024 * 1024;
    }

    namespace Browser {
        const char* const GET_MANAGED_BROWSER_VERSION = "version";
        const char* const GET_MANAGED_BROWSER_FILE_DATA = "fileData";
        const char* const GET_SELF_MANAGED_BROWSER_FILE_DATA = "selfFileData";
        const char* const BROWSER_WITHOUT_PERMISSION = "withoutPermission";
    }

    namespace DeviceInfo {
        const char* const DEVICE_NAME = "deviceName";
        const char* const DEVICE_SERIAL = "deviceSerial";
        const char* const SIM_INFO = "simInfo";
        const char* const SIM_SLOT_ID = "slotId";
        const char* const SIM_MEID = "MEID";
        const char* const SIM_IMSI = "IMSI";
        const char* const SIM_ICCID = "ICCID";
        const char* const SIM_IMEI = "IMEI";
        const char* const SIM_NUMBER = "NUMBER";
        constexpr int32_t SIM_SLOT_ID_0 = 0;
        constexpr int32_t SIM_SLOT_ID_1 = 1;
        constexpr int32_t EYE_COMFORT_ON = 1;
        constexpr int32_t EYE_COMFORT_OFF = 0;
        constexpr int32_t FLOATING_NAVIGATION_ON = 0;
        constexpr int32_t FLOATING_NAVIGATION_OFF = 1;
    } // namespace DeviceInfo

    namespace PolicyCode {
        constexpr uint32_t DISALLOW_SCREEN_SHOT = 11;
        constexpr uint32_t DISALLOW_SCREEN_RECORD = 12;
        constexpr uint32_t DISABLE_DISK_RECOVERY_KEY = 17;
        constexpr uint32_t DISALLOW_NEAR_LINK = 18;
        constexpr uint32_t DISABLE_DEVELOPER_MODE = 20;
        constexpr uint32_t DISABLE_RESET_FACTORY = 21;
        constexpr uint32_t DISABLE_OTA = 23;
        constexpr uint32_t DISALLOWED_NFC = 24;
        constexpr uint32_t DISALLOW_REMOTE_DESK = 25;
        constexpr uint32_t DISALLOW_REMOTE_DIAGNOSIS = 26;
        constexpr uint32_t GET_EXT_INFO = 29;
        constexpr uint32_t START_COLLECT_LOG = 30;
        constexpr uint32_t SET_KEY_EVENTS = 31;
        constexpr uint32_t HIDDEN_SETTINGS_MENU = 34;
        constexpr uint32_t DISABLE_SUPERHUB = 36;
        constexpr uint32_t HIDE_LAUNCHER_ICON = 37;
        constexpr uint32_t DISABLE_SECURE_ERASE = 39;
        constexpr uint32_t DISALLOWED_SYSTEM_ROLLBACK = 42;
        constexpr uint32_t WEAK_PIN = 43;
        constexpr uint32_t DISABLE_SUPER_PRIVACY = 44;
        constexpr uint32_t DISALLOWED_RUNNING_APPS = 45;
        constexpr uint32_t GET_PATCH_INFO = 46;
        constexpr uint32_t GET_SHARED_PATH_LIST = 47;
        constexpr uint32_t INSTALL_INHOUSE_APPS = 48;
        constexpr uint32_t PAD_MODE = 50;
    }

    namespace KeepAlive {
        const char* const GET_MANAGE_KEEP_ALIVE_APPS_BUNDLE_NAME = "bundleName";
        const char* const GET_MANAGE_KEEP_ALIVE_APP_DISALLOW_MODIFY = "disallowModify";
    }

    namespace AutoStart {
        const char* const GET_MANAGE_AUTO_START_APPS_BUNDLE_INFO = "bundleInfo";
        const char* const GET_MANAGE_AUTO_START_APP_DISALLOW_MODIFY = "disallowModify";
    }

    namespace Restrictions {
        const char* const LABEL_DISALLOWED_POLICY_BLUETOOTH = "bluetooth";
        const char* const LABEL_DISALLOWED_POLICY_MODIFY_DATETIME = "modifyDateTime";
        const char* const LABEL_DISALLOWED_POLICY_PRINTER = "printer";
        const char* const LABEL_DISALLOWED_POLICY_HDC = "hdc";
        const char* const LABEL_DISALLOWED_POLICY_MIC = "microphone";
        const char* const LABEL_DISALLOWED_POLICY_FINGER_PRINT = "fingerprint";
        const char* const LABEL_DISALLOWED_POLICY_SCREENSHOT = "screenshot";
        const char* const LABEL_DISALLOWED_POLICY_SCREEN_RECORD = "screenRecord";
        const char* const LABEL_DISALLOWED_POLICY_USB = "usb";
        const char* const LABEL_DISALLOWED_POLICY_USB_STORAGE_DEVICE_WRITE = "usbStorageDeviceWrite";
        const char* const LABEL_DISALLOWED_POLICY_WIFI = "wifi";
        const char* const LABEL_DISALLOWED_POLICY_DEVELOPER_MODE = "developerMode";
        const char* const LABEL_DISALLOWED_POLICY_DISK_RECOVERY_KEY = "diskRecoveryKey";
        const char* const LABEL_DISALLOWED_POLICY_NEAR_LINK = "nearLink";
        const char* const LABEL_DISALLOWED_POLICY_TETHERING = "tethering";
        const char* const LABEL_DISALLOWED_POLICY_INACTIVE_USER_FREEZE = "inactiveUserFreeze";
        const char* const LABEL_DISALLOWED_POLICY_CAMERA = "camera";
        const char* const LABEL_DISALLOWED_POLICY_RESET_FACTORY = "resetFactory";
        const char* const LABEL_DISALLOWED_POLICY_MTP_CLIENT = "mtpClient";
        const char* const LABEL_DISALLOWED_POLICY_MTP_SERVER = "mtpServer";
        const char* const LABEL_DISALLOWED_POLICY_SAMBA_CLIENT = "sambaClient";
        const char* const LABEL_DISALLOWED_POLICY_SAMBA_SERVER = "sambaServer";
        const char* const LABEL_DISALLOWED_POLICY_REMOTE_DESK = "remoteDesk";
        const char* const LABEL_DISALLOWED_POLICY_REMOTE_DIAGNOSIS = "remoteDiagnosis";
        const char* const LABEL_DISALLOWED_POLICY_MAINTENANCE_MODE = "maintenanceMode";
        const char* const LABEL_DISALLOWED_POLICY_SMS = "sms";
        const char* const LABEL_DISALLOWED_POLICY_MMS = "mms";
        const char* const LABEL_DISALLOWED_POLICY_BACKUP_AND_RESTORE = "backupAndRestore";
        const char* const LABEL_DISALLOWED_POLICY_APN = "setApn";
        const char* const LABEL_DISALLOWED_POLICY_DISTRIBUTED_TRANSMISSION = "distributedTransmissionOutgoing";
        const char* const LABEL_DISALLOWED_POLICY_DISTRIBUTED_TRANSMISSION_FULL = "distributedTransmission";
        const char* const LABEL_DISALLOWED_POLICY_POWER_LONG_PRESS = "powerLongPress";
        const char* const LABEL_DISALLOWED_POLICY_MOBILE_DATA = "mobileData";
        const char* const LABEL_DISALLOWED_POLICY_AIRPLANE_MODE = "airplaneMode";
        const char* const LABEL_DISALLOWED_POLICY_SET_BIOMETRICS_AND_SCREENLOCK = "setBiometricsAndScreenLock";
        const char* const LABEL_DISALLOWED_POLICY_SET_DEVICE_NAME = "setDeviceName";
        const char* const LABEL_DISALLOWED_POLICY_NFC = "nfc";
        const char* const LABEL_DISALLOWED_POLICY_OTA = "otaUpdate";
        const char* const LABEL_DISALLOWED_POLICY_SUDO = "sudo";
        const char* const LABEL_DISALLOWED_POLICY_NOTIFICATION = "notification";
        const char* const LABEL_DISALLOWED_POLICY_TELEPHONY_CALL = "telephoneCall";
        const char* const LABEL_DISALLOWED_POLICY_ETHERNET_IP = "setEthernetIp";
        const char* const LABEL_DISALLOWED_POLICY_VPN = "vpn";
        const char* const LABEL_DISALLOWED_POLICY_PRIVATE_SPACE = "privateSpace";
        const char* const LABEL_DISALLOWED_POLICY_EXPORT_RECOVERY_KEY = "diskRecoveryKey";
        const char* const LABEL_DISALLOWED_POLICY_OPEN_FILE_BOOST = "openFileBoost";
        const char* const LABEL_DISALLOWED_POLICY_PRINT = "print";
        const char* const LABEL_DISALLOWED_POLICY_RANDOM_MAC_ADDRESS = "randomMac";
        const char* const LABEL_DISALLOWED_POLICY_EXTERNAL_STORAGE_CARD = "externalStorageCard";
        const char* const LABEL_DISALLOWED_POLICY_APP_CLONE = "appClone";
        const char* const LABEL_DISALLOWED_POLICY_HDC_REMOTE = "hdcRemote";
        const char* const LABEL_DISALLOWED_POLICY_UNMUTE_DEVICE = "unmuteDevice";
        const char* const LABEL_DISALLOWED_POLICY_VIRTUAL_SERVICE = "virtualService";
        const char* const LABEL_DISALLOWED_POLICY_MODIFY_WALLPAPER = "modifyWallpaper";
        const char* const LABEL_DISALLOWED_POLICY_USB_SERIAL = "usbSerial";
        const char* const LABEL_DISALLOWED_POLICY_SUPERHUB = "superhub";
        const char* const LABEL_DISALLOWED_POLICY_MULTI_WINDOW = "multiWindow";
        const char* const LABEL_DISALLOWED_POLICY_PARENT_CONTROL = "parentControl";
        const char* const LABEL_DISALLOWED_POLICY_INSTALL_DEVICE_CERTIFICATE = "installDeviceCertificate";
    } // namespace Restrictions

    namespace SecurityManager {
        const char* const PATCH = "patch";
        const char* const ENCRYPTION = "encryption";
        const char* const ROOT = "root";
        const char* const SET_SINGLE_WATERMARK_TYPE = "single";
        const char* const SET_ALL_WATERMARK_TYPE = "all";
        const char* const SET_PROCESS_WATERMARK_BY_PID = "set_process_watermark_by_pid";
        const char* const FASTBOOT  = "fastboot";
        const char* const PARAM_EDM_DEVICE_SECURITY_LEVEL_POLICY = "persist.edm.dsl.config";
        constexpr uint32_t MAX_AUTH_TOKEN_SIZE = 1024;
        constexpr uint64_t MAX_ALLOWABLE_DURATION = 24 * 60 * 60 * 1000;
        const char* const PARAM_EDM_ENTERPRISE_RESET_POLICY = "persist.edm.enterprise_reset.policy";
    } // namespace SecurityManager

    namespace DeviceSettings {
        const char* const SCREEN_OFF = "screenOff";
        const char* const POWER_POLICY = "powerPolicy";
        const char* const DATE_TIME = "dateTime";
        const char* const EYE_COMFORT = "eyeComfort";
        const char* const DEFAULT_INPUT_METHOD = "defaultInputMethod";
        const char* const DEVICE_NAME = "deviceName";
        const char* const FLOATING_NAVIGATION = "floatingNavigation";
    } // namespace DeviceSettings

    namespace DeviceControl {
        const char* const RESET_FACTORY = "resetFactory";
        const char* const REBOOT = "reboot";
        const char* const SHUT_DOWN = "shutDown";
        const char* const LOCK_SCREEN = "lockScreen";
        const char* const DISK_ERASE = "diskErase";
        const char* const LOCK_DEVICE = "lockDevice";
        const char* const UNLOCK_DEVICE = "unlockDevice";

        enum class OperateType {
            UNKNOWN = -1,
            DISK_ERASURE = 0,
            RESET_FACTORY = 1,
            REBOOT = 2,
            SHUT_DOWN = 3,
            LOCK_SCREEN = 4,
            LOCK_DEVICE = 5,
            UNLOCK_DEVICE = 6,
        };
    } // namespace DeviceControl

    namespace SetApn {
        constexpr uint32_t MAX_MAP_SIZE = 50;
        const std::string ADD_FLAG = "AddApn";
        const std::string UPDATE_FLAG = "UpdateApn";
        const std::string SET_PREFER_FLAG = "SetPreferApn";
        const std::string QUERY_ID_FLAG = "QueryApnIds";
        const std::string QUERY_INFO_FLAG = "QueryApn";
    }

    namespace MobileData {
        constexpr int32_t FORCE_OPEN = 2;
        const std::string DISALLOW_FLAG = "DisallowMobileData";
        const std::string FORCE_FLAG = "ForceMobileData";
    } // namespace MobileData

    namespace CallPolicy {
        const std::string OUTGOING = "outgoing";
        const std::string INCOMING = "incoming";
        const std::string NUMBER_LIST_ASHMEM_NAME = "EdmCallPolicyNumberList";
        constexpr uint32_t NUMBER_LIST_MAX_SIZE = 5000;
        constexpr uint32_t NUMBER_LIST_TOTAL_MAX_SIZE = 50000;
    }

    namespace SmsPolicy {
        const std::string OUTGOING = "outgoing";
        const std::string INCOMING = "incoming";
        const std::string NUMBER_LIST_ASHMEM_NAME = "EdmSmsPolicyNumberList";
        constexpr uint32_t NUMBER_LIST_MAX_SIZE = 5000;
        constexpr uint32_t NUMBER_LIST_TOTAL_MAX_SIZE = 50000;
    }

    namespace SystemTimer {
        constexpr uint32_t TIMER_NAME_MAX_LEN = 64;
        constexpr uint64_t TIMER_INTERVAL_MIN_MS = 1000;
        constexpr uint64_t TIMER_INTERVAL_MAX_MS = 24ULL * 3600 * 1000;
        constexpr uint32_t TIMER_MAX_COUNT_PER_ADMIN = 5;
        constexpr int32_t TIMER_TYPE_REALTIME = 1;
        constexpr int32_t TIMER_TYPE_WAKEUP = 2;
        constexpr int32_t TIMER_TYPE_EXACT = 4;
        constexpr int32_t DEFAULT_TIMER_TYPE =
            TIMER_TYPE_REALTIME | TIMER_TYPE_WAKEUP | TIMER_TYPE_EXACT;
    }
} // namespace EdmConstants

enum class QueryPolicy : int32_t {
    SELF = 0,
    ALL = 1,
};

enum class TimerOperationType : int32_t {
    CREATE = 0,
    START = 1,
    STOP = 2,
    DESTROY = 3,
    RESYNC = 4,
};

enum class NetworkInterfaceState : int32_t {
    UP = 0,
    DOWN = 1,
};

namespace EdmPermission {
    const char* const PERMISSION_DENIED = "PERMISSION_DENIED";
    // api 9
    const char* const PERMISSION_ENTERPRISE_SET_DATETIME = "ohos.permission.ENTERPRISE_SET_DATETIME";
    const char* const PERMISSION_ENTERPRISE_SUBSCRIBE_MANAGED_EVENT =
        "ohos.permission.ENTERPRISE_SUBSCRIBE_MANAGED_EVENT";
    const char* const PERMISSION_SET_ENTERPRISE_INFO = "ohos.permission.SET_ENTERPRISE_INFO";
    const char* const PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN = "ohos.permission.MANAGE_ENTERPRISE_DEVICE_ADMIN";
    // api 10
    const char* const PERMISSION_ENTERPRISE_SET_SCREEN_OFF_TIME = "ohos.permission.ENTERPRISE_SET_SCREENOFF_TIME";
    const char* const PERMISSION_ENTERPRISE_RESTRICT_POLICY = "ohos.permission.ENTERPRISE_RESTRICT_POLICY";
    const char* const PERMISSION_ENTERPRISE_GET_SETTINGS = "ohos.permission.ENTERPRISE_GET_SETTINGS";
    const char* const PERMISSION_ENTERPRISE_RESET_DEVICE = "ohos.permission.ENTERPRISE_RESET_DEVICE";
    const char* const PERMISSION_ENTERPRISE_SET_BUNDLE_INSTALL_POLICY =
        "ohos.permission.ENTERPRISE_SET_BUNDLE_INSTALL_POLICY";
    const char* const PERMISSION_ENTERPRISE_GET_DEVICE_INFO = "ohos.permission.ENTERPRISE_GET_DEVICE_INFO";
    const char* const PERMISSION_ENTERPRISE_GET_NETWORK_INFO = "ohos.permission.ENTERPRISE_GET_NETWORK_INFO";
    const char* const PERMISSION_ENTERPRISE_SET_NETWORK = "ohos.permission.ENTERPRISE_SET_NETWORK";
    const char* const PERMISSION_ENTERPRISE_MANAGE_NETWORK = "ohos.permission.ENTERPRISE_MANAGE_NETWORK";
    const char* const PERMISSION_ENTERPRISE_INSTALL_BUNDLE = "ohos.permission.ENTERPRISE_INSTALL_BUNDLE";
    const char* const PERMISSION_ENTERPRISE_MANAGE_SET_APP_RUNNING_POLICY =
        "ohos.permission.ENTERPRISE_MANAGE_SET_APP_RUNNING_POLICY";
    const char* const PERMISSION_ENTERPRISE_SET_ACCOUNT_POLICY = "ohos.permission.ENTERPRISE_SET_ACCOUNT_POLICY";
    const char* const PERMISSION_ENTERPRISE_SET_WIFI = "ohos.permission.ENTERPRISE_SET_WIFI";
    const char* const PERMISSION_ENTERPRISE_MANAGE_USB = "ohos.permission.ENTERPRISE_MANAGE_USB";
    const char* const PERMISSION_ENTERPRISE_MANAGE_CERTIFICATE = "ohos.permission.ENTERPRISE_MANAGE_CERTIFICATE";
    const char* const PERMISSION_ENTERPRISE_SET_BROWSER_POLICY = "ohos.permission.ENTERPRISE_SET_BROWSER_POLICY";
    // api 11
    const char* const PERMISSION_ENTERPRISE_LOCK_DEVICE = "ohos.permission.ENTERPRISE_LOCK_DEVICE";
    const char* const PERMISSION_ENTERPRISE_REBOOT = "ohos.permission.ENTERPRISE_REBOOT";
    const char* const PERMISSION_ENTERPRISE_MANAGE_SETTINGS = "ohos.permission.ENTERPRISE_MANAGE_SETTINGS";
    const char* const PERMISSION_ENTERPRISE_MANAGE_SECURITY = "ohos.permission.ENTERPRISE_MANAGE_SECURITY";
    const char* const PERMISSION_ENTERPRISE_MANAGE_BLUETOOTH = "ohos.permission.ENTERPRISE_MANAGE_BLUETOOTH";
    const char* const PERMISSION_ENTERPRISE_MANAGE_LOCATION = "ohos.permission.ENTERPRISE_MANAGE_LOCATION";
    const char* const PERMISSION_ENTERPRISE_MANAGE_WIFI = "ohos.permission.ENTERPRISE_MANAGE_WIFI";
    const char* const PERMISSION_ENTERPRISE_MANAGE_RESTRICTIONS = "ohos.permission.ENTERPRISE_MANAGE_RESTRICTIONS";
    const char* const PERMISSION_ENTERPRISE_MANAGE_APPLICATION = "ohos.permission.ENTERPRISE_MANAGE_APPLICATION";
    const char* const PERMISSION_ENTERPRISE_MANAGE_SYSTEM = "ohos.permission.ENTERPRISE_MANAGE_SYSTEM";
    // api 12
    const char* const PERMISSION_ENTERPRISE_OPERATE_DEVICE = "ohos.permission.ENTERPRISE_OPERATE_DEVICE";
    // api 14
    const char* const PERMISSION_ENTERPRISE_MANAGE_DELEGATED_POLICY =
        "ohos.permission.ENTERPRISE_MANAGE_DELEGATED_POLICY";
    // api 15
    const char* const PERMISSION_PERSONAL_MANAGE_RESTRICTIONS = "ohos.permission.PERSONAL_MANAGE_RESTRICTIONS";
    const char* const PERMISSION_GET_ADMINPROVISION_INFO = "ohos.permission.START_PROVISIONING_MESSAGE";
    // api 20
    const char* const PERMISSION_ENTERPRISE_SET_USER_RESTRICTION = "ohos.permission.ENTERPRISE_SET_USER_RESTRICTION";
    const char* const PERMISSION_ENTERPRISE_GET_ALL_BUNDLE_INFO = "ohos.permission.ENTERPRISE_GET_ALL_BUNDLE_INFO";
    const char* const PERMISSION_ENTERPRISE_MANAGE_APN = "ohos.permission.ENTERPRISE_MANAGE_APN";
    const char* const PERMISSION_ENTERPRISE_MANAGE_TELEPHONY = "ohos.permission.ENTERPRISE_MANAGE_TELEPHONY";
    const char* const PERMISSION_ENTERPRISE_SET_KIOSK = "ohos.permission.ENTERPRISE_SET_KIOSK";
    const char* const PERMISSION_ENTERPRISE_MANAGE_USER_GRANT_PERMISSION =
        "ohos.permission.ENTERPRISE_MANAGE_USER_GRANT_PERMISSION";
    const char* const PERMISSION_ENTERPRISE_SET_WALLPAPER = "ohos.permission.ENTERPRISE_SET_WALLPAPER";
    // api 23
    const char* const PERMISSION_ENTERPRISE_MANAGE_DEVICE_ADMIN = "ohos.permission.ENTERPRISE_MANAGE_DEVICE_ADMIN";
    const char* const PERMISSION_ENTERPRISE_START_ABILITIES = "ohos.permission.ENTERPRISE_START_ABILITIES";
    const char* const PERMISSION_ENTERPRISE_READ_LOG = "ohos.permission.ENTERPRISE_READ_LOG";
    const char* const PERMISSION_MANAGE_EDM_POLICY = "ohos.permission.MANAGE_EDM_POLICY";
    const char* const PERMISSION_ENTERPRISE_DEACTIVATE_DEVICE_ADMIN =
        "ohos.permission.ENTERPRISE_DEACTIVATE_DEVICE_ADMIN";
    // api 26.0.0
    const char* const PERMISSION_ENTERPRISE_ACTIVATE_DEVICE_ADMIN =
        "ohos.permission.ENTERPRISE_ACTIVATE_DEVICE_ADMIN";
    const char* const PERMISSION_ENTERPRISE_MANAGE_LOCAL_ACCOUNTS =
        "ohos.permission.ENTERPRISE_MANAGE_LOCAL_ACCOUNTS";
    const char* const PERMISSION_ENTERPRISE_INTERACT_ACROSS_LOCAL_ACCOUNTS =
        "ohos.permission.ENTERPRISE_INTERACT_ACROSS_LOCAL_ACCOUNTS";
    // api 26.1.0
    const char* const PERMISSION_ENTERPRISE_REQUEST_PUBLISH_FORM =
        "ohos.permission.ENTERPRISE_REQUEST_PUBLISH_FORM";
    // api 26.1.0
    const char* const PERMISSION_ENTERPRISE_READ_CALL_LOG = "ohos.permission.ENTERPRISE_READ_CALL_LOG";
    const char* const PERMISSION_ENTERPRISE_MANAGE_NOTIFICATION =
        "ohos.permission.ENTERPRISE_MANAGE_NOTIFICATION";
    const char* const PERMISSION_ENTERPRISE_READ_MESSAGES = "ohos.permission.ENTERPRISE_READ_MESSAGES";
    const char* const PERMISSION_RECEIVE_SMS = "ohos.permission.RECEIVE_SMS";
    const char* const PERMISSION_ENTERPRISE_RECEIVE_SMS = "ohos.permission.ENTERPRISE_RECEIVE_SMS";
    const char* const PERMISSION_ENTERPRISE_MANAGE_VIRTUAL = "ohos.permission.ENTERPRISE_MANAGE_VIRTUAL";
} // namespace EdmPermission
namespace PolicyName {
    // open-source
    const char* const POLICY_ADD_OS_ACCOUNT = "add_os_account";
    const char* const POLICY_ALLOWED_BLUETOOTH_DEVICES = "allowed_bluetooth_devices";
    const char* const POLICY_ALLOWED_KIOSK_APPS = "allowed_kiosk_apps";
    const char* const POLICY_DISALLOWED_BLUETOOTH_DEVICES = "disallowed_bluetooth_devices";
    const char* const POLICY_ALLOWED_INSTALL_BUNDLES = "allowed_install_bundles";
    const char* const POLICY_ALLOWED_USB_DEVICES = "allowed_usb_devices";
    const char* const POLICY_ALLOWED_ODD_BURN_USB_DEVICES = "allowed_odd_burn_usb_devices";
    const char* const POLICY_ALLOWED_ODD_BURN_USB_DEVICES_FOR_ACCOUNT =
        "allowed_odd_burn_usb_devices_for_account";
    const char* const POLICY_CLIPBOARD_POLICY = "clipboard_policy";
    const char* const POLICY_DISABLED_APP_CLONE = "disabled_app_clone";
    const char* const POLICY_DISABLED_BLUETOOTH = "disabled_bluetooth";
    const char* const POLICY_DISABLE_CAMERA = "disable_camera";
    const char* const POLICY_DISABLED_HDC = "disabled_hdc";
    const char* const POLICY_DISABLED_MAINTENANCE_MODE = "disabled_maintenance_mode";
    const char* const POLICY_DISABLE_MICROPHONE = "disable_microphone";
    const char* const POLICY_DISABLED_MTP_CLIENT = "disabled_mtp_client";
    const char* const POLICY_DISABLED_MTP_SERVER = "disabled_mtp_server";
    const char* const POLICY_DISABLED_USER_MTP_CLIENT = "disabled_user_mtp_client";
    const char* const POLICY_DISABLED_PRIVATE_SPACE = "disabled_private_space";
    const char* const POLICY_DISALLOW_RESET_FACTORY = "disallow_reset_factory";
    const char* const POLICY_DISABLED_SAMBA_CLIENT = "disabled_samba_client";
    const char* const POLICY_DISABLED_SAMBA_SERVER = "disabled_samba_server";
    const char* const POLICY_DISABLED_SUDO = "disabled_sudo";
    const char* const POLICY_DISABLED_PRINTER = "disabled_printer";
    const char* const POLICY_DISABLE_USB = "disable_usb";
    const char* const POLICY_DISALLOWED_PERMISSION = "disallowed_permission";
    const char* const POLICY_ALLOWED_PERMISSION_BUNDLE = "allowed_permission_bundle";
    const char* const POLICY_DISABLED_NETWORK_INTERFACE = "disabled_network_interface";
    const char* const POLICY_DISALLOW_ADD_LOCAL_ACCOUNT = "disallow_add_local_account";
    const char* const POLICY_DISALLOW_ADD_OS_ACCOUNT_BY_USER = "disallow_add_os_account_by_user";
    const char* const POLICY_DISALLOW_CORE_DUMP = "disallow_core_dump";
    const char* const POLICY_DISALLOW_RS232 = "disallow_rs232";
    const char* const POLICY_DISALLOW_MODIFY_DATETIME = "disallow_modify_datetime";
    const char* const POLICY_DISALLOW_UNMUTE_DEVICE = "disallow_unmute_device";
    const char* const POLICY_DISALLOW_VIRTUAL_SERVICE = "disallow_virtual_service";
    const char* const POLICY_DISALLOW_SYSTEM_SHARING_PANEL = "disallow_system_sharing_panel";
    const char* const POLICY_DISALLOW_COLLABORATION_REMOTE_SHARE = "disallow_collaboration_remote_share";
    const char* const POLICY_DISALLOWED_INSTALL_BUNDLES = "disallowed_install_bundles";
    const char* const POLICY_DISALLOW_RUNNING_BUNDLES = "disallow_running_bundles";
    const char* const POLICY_ALLOW_RUNNING_BUNDLES = "allow_running_bundles";
    const char* const POLICY_DISALLOWED_BLUETOOTH_PROTOCOLS = "disallowed_bluetooth_protocols";
    const char* const POLICY_DISALLOWED_NEARLINK_PROTOCOLS = "disallowed_nearlink_protocols";
    const char* const POLICY_DISALLOWED_TETHERING = "disallowed_tethering";
    const char* const POLICY_DISALLOWED_SMS = "disallowed_sms";
    const char* const POLICY_ENABLE_SELF_DEVICE_ADMIN = "enable_self_device_admin";
    const char* const POLICY_DISALLOWED_UNINSTALL_BUNDLES = "disallowed_uninstall_bundles";
    const char* const POLICY_DISALLOWED_INSTALL_APPS = "disallowed_install_apps";
    const char* const POLICY_ALLOWED_INSTALL_APPS = "allowed_install_apps";
    const char* const POLICY_DISALLOWED_UNINSTALL_APPS = "disallowed_uninstall_apps";
    const char* const POLICY_VIRTUAL_INSTALL = "virtual_install";
    const char* const POLICY_DISALLOWED_RUNNING_APPS = "disallowed_running_apps";
    const char* const POLICY_DISALLOWED_USB_DEVICES = "disallowed_usb_devices";
    const char* const POLICY_DISALLOWED_PERMISSIVE_USB_DEVICES = "disallowed_permissive_usb_devices";
    const char* const POLICY_DISALLOWED_EXPORT_RECOVERY_KEY = "disallowed_export_recovery_key";
    const char* const POLICY_DISALLOWED_OPEN_FILE_BOOST = "disallowed_open_file_boost";
    const char* const POLICY_DISALLOWED_USB_STORAGE_DEVICE_WRITE = "disallowed_usb_storage_device_write";
    const char* const POLICY_DISALLOWED_DISTRIBUTED_TRANSMISSION = "disallowed_distributed_transmission";
    const char* const POLICY_DISALLOWED_DISTRIBUTED_TRANSMISSION_FULL = "disallowed_distributed_transmission_full";
    const char* const POLICY_ALLOWED_COLLABORATION_SERVICE_BUNDLES = "allowed_collaboration_service_bundles";
    const char* const POLICY_DOMAIN_FILTER_RULE = "domain_filter_rule";
    const char* const POLICY_FINGERPRINT_AUTH = "fingerprint_auth";
    const char* const POLICY_FIREWALL_RULE = "firewall_rule";
    const char* const POLICY_GET_EXT_INFO = "get_ext_info";
    const char* const POLICY_GET_NETWORK_INTERFACES = "get_network_interfaces";
    const char* const POLICY_GET_BLUETOOTH_INFO = "get_bluetooth_info";
    const char* const POLICY_GET_DEVICE_INFO = "get_device_info";
    const char* const POLICY_GET_PATCH_INFO = "get_patch_info";
    const char* const POLICY_GET_SMS_MESSAGES = "get_sms_messages";
    const char* const POLICY_GET_IP_OR_MAC_ADDRESS = "get_ip_or_mac_address";
    const char* const POLICY_GLOBAL_PROXY = "global_proxy";
    const char* const POLICY_INACTIVE_USER_FREEZE = "inactive_user_freeze";
    const char* const POLICY_INSTALL = "install";
    const char* const POLICY_INSTALL_INHOUSE_APPS = "install_inhouse_apps";
    const char* const POLICY_INSTALL_MARKET_APPS = "install_market_apps";
    const char* const POLICY_IPTABLES_RULE = "iptables_rule";
    const char* const POLICY_IS_WIFI_ACTIVE = "is_wifi_active";
    const char* const POLICY_LOCATION_POLICY = "location_policy";
    const char* const POLICY_LOCK_SCREEN = "lock_screen";
    const char* const POLICY_MANAGE_AUTO_START_APPS = "manage_auto_start_apps";
    const char* const POLICY_MANAGE_KEEP_ALIVE_APPS = "manage_keep_alive_apps";
    const char* const POLICY_MANAGED_BROWSER_POLICY = "managed_browser_policy";
    const char* const POLICY_NOTIFY_UPGRADE_PACKAGES = "notify_upgrade_packages";
    const char* const POLICY_NTP_SERVER = "ntp_server";
    const char* const POLICY_OTA_UPDATE_NONCE = "ota_update_nonce";
    const char* const POLICY_OPERATE_DEVICE = "operate_device";
    const char* const POLICY_PASSWORD_POLICY = "password_policy";
    const char* const POLICY_POWER_MODE_SETTINGS = "power_mode_settings";
    const char* const POLICY_POWER_POLICY = "power_policy";
    const char* const POLICY_PERMISSION_MANAGED_STATE_POLICY = "permission_managed_state";
    const char* const POLICY_REBOOT = "reboot";
    const char* const POLICY_RESET_FACTORY = "reset_factory";
    const char* const POLICY_SCREEN_OFF_TIME = "screen_off_time";
    const char* const POLICY_SET_BROWSER_POLICIES = "set_browser_policies";
    const char* const POLICY_SET_DATETIME = "set_datetime";
    const char* const POLICY_SET_DOMAIN_ACCOUNT_POLICY = "set_domain_account_policy";
    const char* const POLICY_SET_UPDATE_POLICY = "set_update_policy";
    const char* const POLICY_DISABLE_WIFI = "disable_wifi";
    const char* const POLICY_SET_WIFI_PROFILE = "set_wifi_profile";
    const char* const POLICY_ALLOWED_WIFI_LIST = "allowed_wifi_list";
    const char* const POLICY_DISALLOWED_WIFI_LIST = "disallowed_wifi_list";
    const char* const POLICY_ALLOWED_HOTSPOT_CLIENT_LIST = "allowed_hotspot_client_list";
    const char* const POLICY_ALLOWED_INSTALL_APP_TYPE = "allowed_install_app_type";
    const char* const POLICY_SHUTDOWN_DEVICE = "shutdown_device";
    const char* const POLICY_SNAPSHOT_SKIP = "snapshot_skip";
    const char* const POLICY_UNINSTALL = "uninstall";
    const char* const POLICY_USB_READ_ONLY = "usb_read_only";
    const char* const POLICY_USB_SERIAL_NUMBER = "usb_serial_number";
    const char* const POLICY_INSTALL_CERTIFICATE = "install_certificate";
    const char* const POLICY_WATERMARK_IMAGE_POLICY = "watermark_image_policy";
    const char* const POLICY_SCREEN_WATERMARK_IMAGE = "screen_watermark_image";
    const char* const POLICY_ALLOWED_NOTIFICATION_BUNDLES = "allowed_notification_bundles";
    const char* const POLICY_DISALLOWED_MMS = "disallowed_mms";
    const char* const POLICY_DISALLOWED_ADVANCED_MESSAGE = "disallowed_advanced_message";
    const char* const POLICY_DISABLE_BACKUP_AND_RESTORE = "disable_backup_and_restore";
    const char* const POLICY_DISALLOW_MODIFY_APN = "disallow_modify_apn";
    const char* const POLICY_INSTALLED_BUNDLE_INFO_LIST = "installed_bundle_info_list";
    const char* const POLICY_SET_APN_INFO = "set_apn_info";
    const char* const POLICY_DISALLOW_SIM = "disallowed_sim";
    const char* const POLICY_DISALLOW_POWER_LONG_PRESS = "disallow_power_long_press";
    const char* const POLICY_DISALLOW_MOBILE_DATA = "disallow_mobile_data";
    const char* const POLICY_SET_KIOSK_FEATURE = "kiosk_feature";
    const char* const POLICY_CLEAR_UP_APPLICATION_DATA = "clear_up_application_data";
    const char* const POLICY_DISALLOWED_AIRPLANE_MODE = "disallowed_airplane_mode";
    const char* const POLICY_SET_BIOMETRICS_AND_SCREENLOCK = "set_biometrics_and_screenLock";
    const char* const POLICY_SET_DEVICE_NAME = "set_device_name";
    const char* const POLICY_SET_HOTSPOT_PASSWORD = "set_hotspot_password";
    const char* const POLICY_SET_AUTO_UNLOCK_AFTER_REBOOT = "set_auto_unlock_after_reboot";
    const char* const POLICY_DISALLOWED_NOTIFICATION = "disallowed_notification";
    const char* const POLICY_DISALLOW_MODIFY_ETHERNET_IP = "disallow_modify_ethernet_ip";
    const char* const POLICY_DISALLOW_VPN = "disallow_vpn";
    const char* const POLICY_SET_INSTALL_LOCAL_ENTERPRISE_APP_ENABLED = "set_install_local_enterprise_app_enabled";
    const char* const POLICY_TELEPHONY_CALL_POLICY = "telephony_call_policy";
    const char* const POLICY_TELEPHONY_SMS_POLICY = "telephony_sms_policy";
    const char* const POLICY_DISALLOWED_TELEPHONY_CALL = "disallowed_telephony_call";
    const char* const POLICY_HANG_UP_CALLING = "hang_up_calling";
    const char* const POLICY_SET_WALL_PAPER = "set_wall_paper";
    const char* const POLICY_DISABLE_SCREEN_LOCK = "disable_screen_lock";
    const char* const POLICY_MANAGE_FREEZE_EXEMPTED_APPS = "manage_freeze_exempted_apps";
    const char* const POLICY_DISABLED_HDC_REMOTE = "disabled_hdc_remote";
    const char* const POLICY_MANAGE_USER_NON_STOP_APPS = "manage_user_non_stop_apps";
    const char* const POLICY_SET_EYE_COMFORT_MODE = "set_eye_comfort_mode";
    const char* const POLICY_SET_DEFAULT_INPUT_METHOD = "set_default_input_method";
    const char* const POLICY_EXTENDED_SCREEN_DISPLAY_MODE = "extended_screen_display_mode";
    const char* const POLICY_SET_KEY_CODE = "set_key_code";
    const char* const POLICY_INSTALL_ENTERPRISE_RE_SIGNATURE_CERTIFICATE =
        "install_enterprise_re_signature_certificate";
    const char* const POLICY_DISALLOW_USB_SERIAL = "disallow_usb_serial";
    const char* const POLICY_DISALLOW_UINPUT = "disallow_uinput";
    const char* const POLICY_DISALLOW_X_KEY = "disallow_x_key";
    const char* const POLICY_DISALLOW_RECENT_TASKS = "disallow_recent_tasks";
    const char* const POLICY_DISALLOW_MULTI_WINDOW_DOCK = "disallow_multi_window_dock";
    const char* const POLICY_DISALLOW_CONTROL_CENTER = "disallow_control_center";
    const char* const POLICY_DISALLOW_NOTIFICATION_CENTER = "disallow_notification_center";
    const char* const POLICY_DISABLED_ACTIVATION_LOCK = "disable_activation_lock";
    const char* const POLICY_ACTIVE_SIM = "active_sim";
    const char* const POLICY_DEACTIVE_SIM = "deactive_sim";
    const char* const POLICY_HIDDEN_SETTINGS_MENU = "hidden_settings_menu";
    const char* const POLICY_INSTALL_LOCAL_ENTERPRISE_APP_ENABLED_FOR_ACCOUNT =
        "install_local_enterprise_app_enabled_for_account";
    const char* const POLICY_SET_DEFAULT_DATA_SIM = "set_default_data_sim";
    const char* const POLICY_SET_SWITCH_STATUS = "set_switch_status";
    const char* const POLICY_BUNDLE_STORAGE_STATS = "bundle_storage_stats";
    const char* const POLICY_GET_APPLICATION_WINDOW_STATES = "get_application_window_states";
    const char* const POLICY_GET_ALL_MAIN_WINDOW_STATES = "get_all_main_window_states";
    const char* const POLICY_DISALLOWED_TRAFFIC_REDIRECTION = "disallowed_traffic_redirection";
    const char* const POLICY_SYSTEM_TIMER = "system_timer";
    const char* const POLICY_EXEMPTION_RESOURCE = "exemption_resource";
    const char* const POLICY_PUBLISH_FORM_TO_DESKTOP = "publish_form_to_desktop";
    const char* const POLICY_REMOVE_ALL_NOTIFICATIONS = "remove_all_notifications";
    const char* const POLICY_ENABLED_NOTIFICATION_BUNDLES = "enabled_notification_bundles";
    const char* const POLICY_REMOVE_NOTIFICATION = "remove_notification";
    const char* const POLICY_ALLOWED_ODD_BURN_APPS = "allowed_odd_burn_apps";
    const char* const POLICY_ALLOWED_ODD_ERASE_APPS = "allowed_odd_erase_apps";
    // closed-source
    const char* const POLICY_GET_DEVICE_ENCRYPTION_STATUS = "get_device_encryption_status";
    const char* const POLICY_GET_DISPLAY_VERSION = "get_display_version";
    const char* const POLICY_GET_SECURITY_PATCH_TAG = "get_security_patch_tag";
    const char* const POLICY_POLICY_SCREEN_SHOT = "policy_screen_shot";
    const char* const POLICY_POLICY_SCREEN_RECORD = "policy_screen_record";
    const char* const POLICY_DISALLOW_SCREEN_SHOT_FOR_ACCOUNT = "disallow_screen_shot_for_account";
    const char* const POLICY_DISALLOW_SCREEN_RECORD_FOR_ACCOUNT = "disallow_screen_record_for_account";
    const char* const POLICY_DISALLOWED_RANDOM_MAC_ADDRESS = "disallowed_random_mac_address";
    const char* const POLICY_DISALLOWED_EXTERNAL_STORAGE_CARD = "disallowed_external_storage_card";
    const char* const POLICY_ALLOW_ALL = "allow_all";
    const char* const POLICY_DISABLED_PRINT = "disabled_print";
    const char* const POLICY_DISABLE_RUNNING_BINARY_APP = "disable_running_binary_app";
    const char* const POLICY_SET_NETWORK_INTERFACE_CONFIG = "set_network_interface_config";
    const char* const POLICY_DISALLOW_MODIFY_WALLPAPER = "disallow_modify_wallpaper";
    const char* const POLICY_SET_ABILITY_ENABLED = "set_ability_enabled";
    const char* const POLICY_SET_FLOATING_NAVIGATION = "set_floating_navigation";
    const char* const POLICY_DISALLOWED_P2P = "disallowed_p2p";
    const char* const POLICY_ADD_DOCK_APP = "dock_info";
    const char* const POLICY_DISABLED_SUPERHUB = "disabled_superhub";
    const char* const POLICY_QUERY_TRAFFIC_STATS = "query_traffic_stats";
    const char* const POLICY_DISALLOWED_MULTI_WINDOW = "disallowed_multi_window";
    const char* const POLICY_QUERY_BUNDLE_STATS_INFOS = "query_bundle_stats_infos";
    const char* const POLICY_HIDE_LAUNCHER_ICON = "hide_launcher_icon";
    const char* const POLICY_DISALLOWED_DEVICE_SUDO = "disallowed_device_sudo";
    const char* const POLICY_ACTIVATE_NORMAL_OS_ACCOUNT = "activate_normal_os_account";
    const char* const POLICY_MANAGE_NORMAL_OS_ACCOUNT = "manage_normal_os_account";
    const char* const POLICY_LOCAL_HOTA_DOMAIN = "local_hota_domain";
    const char* const POLICY_USER_EXT_SESSION = "user_ext_session";
    const char* const POLICY_USER_EXT_CREDENTIAL = "user_ext_credential";
    const char* const POLICY_UNLOCK_POLICY = "unlock_policy";
    const char* const POLICY_DEVICE_SECURITY_LEVEL_POLICY = "device_security_level_policy";
    const char* const POLICY_DISALLOWED_SYSTEM_ROLLBACK = "disallowed_system_rollback";
    const char* const POLICY_WEAK_PIN = "weak_pin";
    const char* const POLICY_ALLOWED_PRINTER_IP_ADDRESSES_FOR_DEVICE = "allowed_printer_ip_addresses_for_device";
    const char* const POLICY_ALLOWED_PRINTER_IP_ADDRESSES_FOR_ACCOUNT = "allowed_printer_ip_addresses_for_account";
    const char* const POLICY_DISABLE_SATA_ODD_BURN = "disable_sata_odd_burn";
    const char* const POLICY_EXTERNAL_STORAGE_INTERCEPT_ENABLE = "external_storage_intercept_enable";
    const char* const POLICY_EXTERNAL_STORAGE_DEVICE_MOUNT_POLICY = "external_storage_device_mount_policy";
    const char* const POLICY_EXTERNAL_STORAGE_DEVICE_INFOS = "external_storage_device_infos";
    const char* const POLICY_USB_INTERCEPT_ENABLE = "usb_intercept_enable";
    const char* const POLICY_USB_DEVICE_INFOS = "usb_device_infos";
    const char* const POLICY_SET_USB_DEVICE_STATES = "set_usb_device_states";
    const char* const POLICY_DISABLE_SUPER_PRIVACY_MODE = "disable_super_privacy_mode";
    const char* const POLICY_DISALLOWED_PACKET_FILTERING = "disallowed_packet_filtering";
    const char* const POLICY_VOLUME_DEGREE = "volume_degree";
    const char* const POLICY_FONT_MANAGER = "font_manager";
    const char* const POLICY_DEFAULT_APPLICATION = "default_application";
    const char* const POLICY_PASSWORD_LAST_CHANGED_TIME = "password_last_changed_time";
    const char* const POLICY_GET_SHARED_PATH_LIST = "get_shared_path_list";
    const char* const POLICY_DISALLOWED_FREE_WINDOW = "disallowed_free_window";
    const char* const POLICY_GET_CALL_LOGS = "get_call_logs";
    const char* const POLICY_GET_CREDENTIAL_ID = "get_credential_id";
    const char* const POLICY_OPTIMIZATION_BATTERY_EXCLUSION_APPS = "optimization_battery_exclusion_apps";
    const char* const POLICY_ENTERPRISE_RESET_POLICY = "enterprise_reset_policy";
    const char* const POLICY_DISALLOW_POWER_SAVING_MODE = "disallow_power_saving_mode";
    const char* const POLICY_CLEAR_DNS_CACHE = "clear_dns_cache";
    const char* const POLICY_DISALLOW_PARENT_CONTROL = "disallow_parent_control";
    const char* const POLICY_DISALLOW_COMPANION_AI = "disallow_companion_ai";
    const char* const POLICY_GET_APPLICATION_ICON_DATA = "get_application_icon_data";
    const char* const POLICY_DISALLOW_INSTALL_DEVICE_CERTIFICATE = "disallow_install_device_certificate";
    const char* const POLICY_CONTROL_PANEL_RESTRICTED = "control_panel_restricted";
    const char* const POLICY_CONTROL_PANEL_QUICK_TOGGLE_LIST = "control_panel_quick_toggle_list";
    const char* const POLICY_CONTROL_PANEL_TOP_TOGGLE_LIST = "control_panel_top_toggle_list";
const char* const POLICY_DISABLE_SWITCH_DATACARD = "disable_switch_datacard";
    const char* const POLICY_DISALLOW_APP_LOCK = "disallow_app_lock";
    const char* const POLICY_DISABLED_CAMERA_FOR_ACCOUNT = "disabled_camera_for_account";
    const char* const POLICY_INSTALL_EXISTED = "install_existed";
    const char* const POLICY_DISALLOW_SAFE_MODE = "disallow_safe_mode";
    const char* const POLICY_NETWORK_INTERFACE_STATE = "network_interface_state";
    const char* const POLICY_PAD_MODE = "pad_mode";
} // namespace PolicyName
} // namespace EDM
} // namespace OHOS

#endif // COMMON_NATIVE_INCLUDE_EDM_CONSTANTS_H