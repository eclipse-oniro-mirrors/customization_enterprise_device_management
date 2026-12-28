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

#include "napi_edm_error.h"

#include <unordered_map>

namespace OHOS {
namespace EDM {
static const std::unordered_map<int32_t, std::string> errMessageMap = {
    {EdmReturnErrCode::PERMISSION_DENIED,
        "Permission verification failed. The application does not have the permission required to call the API."},
    {EdmReturnErrCode::SYSTEM_ABNORMALLY, "The system ability works abnormally."},
    {EdmReturnErrCode::ENABLE_ADMIN_FAILED, "Failed to activate the administrator application of the device."},
    {EdmReturnErrCode::COMPONENT_INVALID, "The administrator ability component is invalid."},
    {EdmReturnErrCode::ADMIN_INACTIVE, "The application is not an administrator application of the device."},
    {EdmReturnErrCode::DISABLE_ADMIN_FAILED, "Failed to deactivate the administrator application of the device."},
    {EdmReturnErrCode::UID_INVALID, "The specified account ID is invalid."},
    {EdmReturnErrCode::INTERFACE_UNSUPPORTED,
        "Capability not supported. Possible causes: " \
        "1. The hardware does not support the capability; " \
        "2. The chip does not support the capability; " \
        "3. A dependent service feature is not supported."},
    {EdmReturnErrCode::PARAM_ERROR, "Parameter error. Possible causes: " \
        "1. Mandatory parameters are left unspecified; " \
        "2. Incorrect parameter types; 3. Parameter verification failed."},
    {EdmReturnErrCode::ADMIN_EDM_PERMISSION_DENIED,
        "The administrator application does not have permission to manage the device."},
    {EdmReturnErrCode::MANAGED_EVENTS_INVALID, "The specified system event is invalid."},
    {EdmReturnErrCode::SYSTEM_API_DENIED,
        "Permission verification failed. A non-system application calls a system API."},
    {EdmReturnErrCode::MANAGED_CERTIFICATE_FAILED, "Failed to manage the certificate. $."},
    {EdmReturnErrCode::AUTHORIZE_PERMISSION_FAILED, "Failed to grant the permission to the application."},
    {EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED, "A conflict policy has been configured."},
    {EdmReturnErrCode::APPLICATION_INSTALL_FAILED, "Failed to install the application. $."},
    {EdmReturnErrCode::ADD_OS_ACCOUNT_FAILED, "Failed to add an OS account."},
    {EdmReturnErrCode::UPGRADE_PACKAGES_ANALYZE_FAILED, "the upgrade packages do not exist or analyzing failed, $."},
    {EdmReturnErrCode::ADD_KEEP_ALIVE_APP_FAILED, "Add keep alive applications failed. $."},
    {EdmReturnErrCode::CERTIFICATE_REACHED_LIMIT, "The number of certificates has reached the limit."},
    {EdmReturnErrCode::CERTIFICATE_IS_INVALID, "The certificate is invalid."},
    {EdmReturnErrCode::CERTIFICATE_NOT_EXIST, "The certificate does not exist."},
    {EdmReturnErrCode::REPLACE_ADMIN_FAILED, "Replace admin failed. $."},
    {EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED, "parameter verification failed. $"},
    {EdmReturnErrCode::CROSS_USER_NOT_ALLOWED, "Cross-user configuration is not supported."},
    {EdmReturnErrCode::ENTERPRISE_POLICES_DENIED, "This function is prohibited by enterprise management policies."},
    {EdmReturnErrCode::DISALLOW_NOT_TAKE_EFFECT,
        "The enterprise management policy has been successfully set, " \
        "but the function has not taken effect in real time."},
    {EdmReturnErrCode::ETHERNET_CONFIGURATION_FAILED, "Ethernet configuration failed."},
    {EdmReturnErrCode::START_ABILITY_FAILED, "Failed to start the ability. $"},
    {EdmReturnErrCode::ABILITY_NOT_EXIST, "The ability does not exist."},
    {EdmReturnErrCode::FAULTLOG_COLLECT_FAILED, "Collecting logs, please try again later."},
    {EdmReturnErrCode::EXECUTE_TIME_OUT, "Service timeout."},
    {EdmReturnErrCode::INVALID_ACTIVATION_LOCK_CREDENTIALS, "The credential of the activation lock is invalid."},
    {EdmReturnErrCode::ENABLE_ACTIVATION_LOCK_FAILED, "Failed to enable or disable the activation lock."},
    {EdmReturnErrCode::ACTIVE_SIM_FAILED, "Failed to active sim, please turn off airplane mode or insert sim card."},
    {EdmReturnErrCode::DOCK_APP_IS_OVER_MAX, "The number of applications in the Dock has reached the maximum."},
    {EdmReturnErrCode::DOCK_APP_IS_ALREADY_IN_DOCK, "The application is already in the Dock."},
    {EdmReturnErrCode::DOCK_APP_NOT_INSTALLED, "The application is not installed."},
    {EdmReturnErrCode::DOCK_APP_NOT_IN_DOCK, "The application has not been added to the Dock."},
    {EdmReturnErrCode::DOCK_APP_BUNDLE_NOT_SUPPORT, "The application is inoperable"},
    {EdmReturnErrCode::DOCK_APP_INDEX_NOT_SUPPORT, "The location is inoperable"},
    {EdmReturnErrCode::FONT_FILE_NOT_EXISTS, "Font file does not exist."},
    {EdmReturnErrCode::FONT_FILE_VERIFY_FAIL, "Font not supported."},
    {EdmReturnErrCode::FONT_INSTALLED_ALREADY, "Font already installed."},
    {EdmReturnErrCode::FONT_MAX_FILE_COUNT, "Number of installed fonts exceeds the limit."},
    {EdmReturnErrCode::FONT_UNINSTALL_NOT_EXISTS, "Font to uninstall does not exist."},
    {EdmReturnErrCode::INVALID_PATH, "Invalid path."},
    {EdmReturnErrCode::SET_DEFAULT_DATA_SIM_FAILED,
        "Failed to set default data sim, please turn off airplane mode or insert sim card."},
    {EdmReturnErrCode::SCREEN_LOCK_PWD_HAS_BEEN_SET,
        "A lock screen password has been set for the device."},
    {EdmReturnErrCode::SWITCH_STATUS_FAILED, "switch status failed."},
    {EdmReturnErrCode::CHECK_CREDENTIAL_FAILED, "check credential info fialed, please check the credential."},
    {EdmReturnErrCode::NOT_ENTERPRISE_DEVICE, "This device is not an enterprise device."},
    {EdmReturnErrCode::INSTALL_APP_ACCOUNT_CONSTRAINT,
        "Failed to install the HAP duo to target account constraints."},
    {EdmReturnErrCode::INSTALL_APP_DISTRIBUTION_TYPE_INCORRECT,
        "Failed to verify the installation package distribution type."},
    {EdmReturnErrCode::INSTALL_APP_INSUFFICIENT_DISK_SPACE,
        "Failed to install the HAP because of insufficient system disk space."},
    {EdmReturnErrCode::INSTALL_APP_ENTERPRISE_DISALLOWED,
        "Failed to install the HAP because enterprise device management disallows the installation."},
    {EdmReturnErrCode::INSTALL_APP_PARSE_FAILED, "Failed to install the HAP because the HAP fails to be parsed."},
    {EdmReturnErrCode::INSTALL_APP_SIGNATURE_VERIFY_FAILED,
        "Failed to install the HAP because the HAP signature fails to be verified."},
    {EdmReturnErrCode::INSTALL_APP_PATH_INVALID_OR_TOO_LARGE,
        "Failed to install the HAP because the HAP path is invalid or the HAP is too large."},
    {EdmReturnErrCode::INSTALL_APPS_CONFIGURATION_MISMATCH,
        "Failed to install the HAPs because they have different configuration information."},
    {EdmReturnErrCode::INSTALL_APP_ISOLATION_MODE_NOT_SUPPORTED,
        "Failed to install the HAP because the isolationMode configured is not supported."},
    {EdmReturnErrCode::INSTALL_APP_VERSION_TOO_EARLY,
        "Failed to install the HAP since the version of the HAP to install is too early."},
    {EdmReturnErrCode::INSTALL_APP_VERSION_CODE_NOT_GREATER,
        "Failed to install the HAP because the VersionCode to be updated is not greater than the current VersionCode."},
    {EdmReturnErrCode::INSTALL_APP_DEPENDANT_MODULE_NOT_EXIST,
        "Installation failed because the dependant module does not exist."},
    {EdmReturnErrCode::INSTALL_APP_USER_ID_NOT_FOUND, "The specified user ID is not found."},
    {EdmReturnErrCode::INSTALL_APP_OVERLAY_CHECK_FAILED, "Failed to install the HAP because the overlay check failed."},
    {EdmReturnErrCode::INSTALL_APP_MISSING_REQUIRED_PERMISSIONS_FOR_HSP,
        "Failed to install the HSP due to missing required permissions."},
    {EdmReturnErrCode::INSTALL_APP_SHARED_LIBRARIES_NOT_ALLOWED,
        "Installation failed because the installation of cross-app shared libraries is not allowed."},
    {EdmReturnErrCode::INSTALL_APP_URI_INCORRECT, "Failed to install the HAP due to incorrect URI in the data proxy."},
    {EdmReturnErrCode::INSTALL_APP_PERMISSION_CONFIGURATION_INCORRECT,
        "Failed to install the HAP due to incorrect permission configuration in the data proxy."},
    {EdmReturnErrCode::INSTALL_APP_CODE_SIGNATURE_VERIFICATION_FAILURE,
        "Failed to install the HAP due to code signature verification failure."},
    {EdmReturnErrCode::INSTALL_APP_ENTERPRISE_DEVICE_VERIFICATION_FAILURE,
        "Failed to install the HAP due to enterprise device verification failure."},
    {EdmReturnErrCode::PREREQUISITES_NOT_SATISFIED_FAILED,
        "Prerequisites for the API call have not been satisfied. For example, distributed outgoing transmission " \
        "is not disallowed before adding the distributed bidirectional collaboration trustlist."},
    {EdmReturnErrCode::ACCOUNT_NUMBER_UPPER_LIMIT,
        "Failed to create normal Osaccount, The number of accounts reaches the upper limit."},
    {EdmReturnErrCode::ACCOUNT_RESTRICTED,
        "Failed to manage normal Osaccount, Restricted account."},
    {EdmReturnErrCode::LOGIN_USER_NUMBER_UPPER_LIMIT,
        "The number of login users reaches the upper limit."},
    {EdmReturnErrCode::USER_ACCESS_POLICY_PROHIBITED,
        "Access denied due to user access control policy. Possible causes: " \
        "1.The operation is prohibited by OS-account constraints; " \
        "2.The required privilege for the operation has expired or has not been granted."},
    {EdmReturnErrCode::DISK_ERASE_FAILED, "Failed to disk erase"},
    {EdmReturnErrCode::CANNOT_SET_ALLOWED_PERMISSION_BUNDLE,
        "This permission is not disallowed. Applications cannot be added to or removed from the trustlist."},
    {EdmReturnErrCode::CANNOT_DISALLOW_PERMISSION,
        "This permission cannot be disallowed."},
    {EdmReturnErrCode::EDM_ERR_UKEY_TIMEOUT,
        "UKey session timed out. $"},
    {EdmReturnErrCode::SYSTEM_TIMER_MAX_COUNT_REACHED,
        "The number of timers has reached the upper limit."},
    {EdmReturnErrCode::SYSTEM_TIMER_NOT_FOUND,
        "The specified timer does not exist or does not belong to the current administrator."},
    {EdmReturnErrCode::FORM_LIMIT_REACHED,
        "Form count limit reached or insufficient home screen space to add forms."},
    {EdmReturnErrCode::FORM_NOT_EXIST, "The form does not exist."},
    {EdmReturnErrCode::FORM_TYPE_NOT_SUPPORT, "The form type is not supported."},
    {EdmReturnErrCode::ADD_FORM_FAILED, "Failed to add the form to the desktop."},
    {EdmReturnErrCode::GET_USB_SERIAL_NUMBER_FAILED, "Failed to obtain the USB serial number."},
    {EdmReturnErrCode::EXTERNAL_STORAGE_DEVICE_MOUNT_POLICY_INVALID,
        "Invalid external storage mount policy."},
    {EdmReturnErrCode::POLICY_LIST_OVER_SIZE, "The policy list has exceeded the limit."},
    {EdmReturnErrCode::USB_DYNAMIC_CONTROL_NOT_ENABLED,
        "Failed to set the state because dynamic USB control is not enabled."},
    {EdmReturnErrCode::USB_DEVICE_OR_INTERFACE_NOT_EXIST,
        "The specified USB device or interface does not exist."},
    {EdmReturnErrCode::AUTH_TOKEN_INVALID, "Invalid authentication token."},
    {EdmReturnErrCode::AUTH_TOKEN_INVALID_DURATION_INVALID,
        "The authentication token parsing duration is out of the allowed range."},
    {EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_FAILED, "Failed to connect the AppServiceExtensionAbility."},
    {EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_INVALID_TYPE, "Incorrect ability type."},
    {EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_NOT_VISIBLE, "The target ability is invisible."},
    {EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_PERMISSION_DENIED,
        "Permission denied to access the target ability."},
    {EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_NOT_ACTIVE, "The target ability has not been started yet."},
    {EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_TARGET_PERMISSION_DENIED,
        "The target application does not have the AppServiceExtensionAbility permission."},
    {EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_PRIVATE_SPACE_NOT_ALLOWED,
        "Cross-user connection to AppServiceExtensionAbility is not allowed in private space."},
    {EdmReturnErrCode::DISCONNECT_APP_SERVICE_EXTENSION_CONNECTION_NOT_EXIST, "The connection does not exist."},
    {EdmReturnErrCode::DISCONNECT_APP_SERVICE_EXTENSION_FAILED, "Failed to disconnect the AppServiceExtensionAbility."},
    {EdmReturnErrCode::UNINSTALL_SELF_FAILED, "Failed to uninstall the device administrator application."},
    {EdmReturnErrCode::DNS_CACHE_NOT_EXIST, "DNS cache does not exist."},
    {EdmReturnErrCode::NOTIFICATION_SYSTEM_LIVE_VIEW_NOT_REMOVABLE,
        "The system Live View cannot be deleted."},
    {EdmReturnErrCode::NOTIFICATION_USER_DELETABLE_ONLY,
        "Only the user can delete this notification."},
    {EdmReturnErrCode::NOTIFICATION_NOT_EXIST, "The notification does not exist."},
    {EdmReturnErrCode::INHOUSE_APP_MANIFEST_INVALID,
        "Manifest verification failed."},
    {EdmReturnErrCode::INHOUSE_APP_PACKAGE_INVALID,
        "Installation package verification failed."},
    {EdmReturnErrCode::INHOUSE_APP_TASK_CONFLICT,
        "The task already exists or the same or later application version exists on the local device."},
    {EdmReturnErrCode::NETWORK_INTERFACE_NOT_EXIST, "The network interface does not exist."},
    {EdmReturnErrCode::MAIN_SCREEN_EXTEND_POLICY_NOT_ALLOWED,
        "Cannot set the extension policy on the main screen."},
    {EdmReturnErrCode::SCREEN_NOT_EXIST, "Screen does not exist."},
    {EdmReturnErrCode::VIRTUAL_MACHINE_NOT_STARTED, "The virtual machine has not been started."},
    {EdmReturnErrCode::INSTALL_APP_PACKAGE_NUMBER_UPPER_LIMIT,
        "The number of installation packages exceeds the upper limit."},
    {EdmReturnErrCode::HOTSPOT_PASSWORD_LENGTH_OR_CHAR_TYPE_INVALID,
        "The personal hotspot password length or character type is invalid."},
    {EdmReturnErrCode::SET_HOTSPOT_PASSWORD_FAILED,
        "Failed to set the personal hotspot password."},
};

napi_value CreateError(napi_env env, ErrCode errorCode, ErrcodeType errcodeType)
{
    auto pair = GetMessageFromReturncode(errorCode);
    if (errcodeType == ErrcodeType::STRING) {
        return CreateError(env, pair.first, pair.second);
    } else {
        return CreateErrorAfterApi24(env, pair.first, pair.second);
    }
}

napi_value CreateErrorWithUnknownCode(napi_env env, ErrCode errorCode)
{
    auto pair = GetMessageWithUnknownCodeFromReturncode(errorCode);
    return CreateError(env, pair.first, pair.second);
}

napi_value CreateErrorWithInnerCode(napi_env env, ErrCode errorCode, std::string &errMessage, ErrcodeType errcodeType)
{
    auto pair = GetMessageFromReturncode(errorCode);
    auto iter = pair.second.find("$");
    if (iter != std::string::npos) {
        pair.second = pair.second.replace(iter, 1, errMessage);
    }
    return CreateErrorByType(env, pair.first, pair.second, errcodeType);
}

napi_value CreateError(napi_env env, int32_t errorCode, const std::string &errMessage)
{
    napi_value result = nullptr;
    napi_value message = nullptr;
    napi_value errorCodeStr = nullptr;
    napi_create_string_utf8(env, static_cast<char *>(std::to_string(errorCode).data()),
        std::to_string(errorCode).size(), &errorCodeStr);
    napi_create_string_utf8(env, errMessage.c_str(), errMessage.size(), &message);
    napi_create_error(env, errorCodeStr, message, &result);
    return result;
}

napi_value CreateErrorAfterApi24(napi_env env, int32_t errorCode, const std::string &errMessage)
{
    napi_value result = nullptr;
    napi_value message = nullptr;
    napi_value errorCodeNum = nullptr;
    napi_create_int32(env, errorCode, &errorCodeNum);
    napi_create_string_utf8(env, errMessage.c_str(), errMessage.size(), &message);
    napi_create_error(env, nullptr, message, &result);
    napi_set_named_property(env, result, "code", errorCodeNum);
    return result;
}

napi_value CreateErrorByType(napi_env env, int32_t errorCode, const std::string &errMessage,
    ErrcodeType errcodeType)
{
    if (errcodeType == ErrcodeType::STRING) {
        return CreateError(env, errorCode, errMessage);
    } else {
        return CreateErrorAfterApi24(env, errorCode, errMessage);
    }
}

napi_value CreateErrorWithReturncodeMessage(napi_env env, int32_t errorCode, const std::string &errMessage,
    ErrcodeType errcodeType)
{
    // 参数类型错误(PARAM_ERROR)沿用调用方传入的说明(如"The 0th parameter must be string.")，可定位到具体参数；
    // 其余错误码优先使用码表中的官方描述，保证错误码与抛出的说明一致，描述中的"$"占位符替换为传入的说明；
    // 码表未定义的错误码同样回退为传入的说明
    if (errorCode != EdmReturnErrCode::PARAM_ERROR) {
        auto iter = errMessageMap.find(errorCode);
        if (iter != errMessageMap.end()) {
            std::string message = iter->second;
            size_t placeholder = message.find("$");
            if (placeholder != std::string::npos) {
                message.replace(placeholder, 1, errMessage);
            }
            return CreateErrorByType(env, errorCode, message, errcodeType);
        }
    }
    return CreateErrorByType(env, errorCode, errMessage, errcodeType);
}

std::pair<int32_t, std::string> GetMessageFromReturncode(ErrCode returnCode)
{
    auto iter = errMessageMap.find(returnCode);
    if (iter != errMessageMap.end()) {
        return std::make_pair(returnCode, iter->second);
    } else {
        return std::make_pair(EdmReturnErrCode::PARAM_ERROR, "some thing wrong happend");
    }
}

std::pair<int32_t, std::string> GetMessageWithUnknownCodeFromReturncode(ErrCode returnCode)
{
    auto iter = errMessageMap.find(returnCode);
    if (iter != errMessageMap.end()) {
        return std::make_pair(returnCode, iter->second);
    }
    return std::make_pair(EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED, "parameter verification failed.");
}

bool IsEDMErrCode(ErrCode returnCode)
{
    return errMessageMap.find(returnCode) != errMessageMap.end();
}

napi_value NapiThrowErrorAsync(napi_env env, ErrCode errorCode)
{
    napi_value promise = nullptr;
    napi_deferred deferred = nullptr;
    napi_value jsErrCode = nullptr;
    napi_value message = nullptr;
    napi_value jsError = nullptr;
    std::string errMessage;
    auto iter = errMessageMap.find(errorCode);
    if (iter != errMessageMap.end()) {
        errMessage = iter->second;
    }
    napi_create_int32(env, errorCode, &jsErrCode);
    napi_create_string_utf8(env, errMessage.c_str(), errMessage.size(), &message);
    napi_create_error(env, nullptr, message, &jsError);
    napi_set_named_property(env, jsError, "code", jsErrCode);
    napi_status asyncStatus = napi_create_promise(env, &deferred, &promise);
    if (asyncStatus == napi_ok) {
        napi_reject_deferred(env, deferred, jsError);
    }
    return promise;
}
} // namespace EDM
} // namespace OHOS