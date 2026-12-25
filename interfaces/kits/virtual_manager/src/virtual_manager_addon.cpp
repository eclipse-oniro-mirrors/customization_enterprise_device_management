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

#include "virtual_manager_addon.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "edm_errors.h"
#include "edm_log.h"
#include "edm_utils.h"
#include "napi_edm_adapter.h"

using namespace OHOS::EDM;

napi_value VirtualManagerAddon::Init(napi_env env, napi_value exports)
{
    napi_property_descriptor property[] = {
        DECLARE_NAPI_FUNCTION("addDisallowedInstallApps", AddDisallowedInstallApps),
        DECLARE_NAPI_FUNCTION("removeDisallowedInstallApps", RemoveDisallowedInstallApps),
        DECLARE_NAPI_FUNCTION("getDisallowedInstallApps", GetDisallowedInstallApps),
        DECLARE_NAPI_FUNCTION("addAllowedInstallApps", AddAllowedInstallApps),
        DECLARE_NAPI_FUNCTION("removeAllowedInstallApps", RemoveAllowedInstallApps),
        DECLARE_NAPI_FUNCTION("getAllowedInstallApps", GetAllowedInstallApps),
        DECLARE_NAPI_FUNCTION("addDisallowedUninstallApps", AddDisallowedUninstallApps),
        DECLARE_NAPI_FUNCTION("removeDisallowedUninstallApps", RemoveDisallowedUninstallApps),
        DECLARE_NAPI_FUNCTION("getDisallowedUninstallApps", GetDisallowedUninstallApps),
        DECLARE_NAPI_FUNCTION("installVirtualApp", InstallVirtualApp),
        DECLARE_NAPI_FUNCTION("addDisallowedRunningApps", AddDisallowedRunningApps),
        DECLARE_NAPI_FUNCTION("removeDisallowedRunningApps", RemoveDisallowedRunningApps),
        DECLARE_NAPI_FUNCTION("getDisallowedRunningApps", GetDisallowedRunningApps),
    };
    NAPI_CALL(env, napi_define_properties(env, exports, sizeof(property) / sizeof(property[0]), property));
    return exports;
}

napi_value VirtualManagerAddon::AddDisallowedInstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_AddDisallowedInstallApps called");
    return AddOrRemoveDisallowedInstallApps(env, info, FuncOperateType::SET);
}

napi_value VirtualManagerAddon::RemoveDisallowedInstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveDisallowedInstallApps called");
    return AddOrRemoveDisallowedInstallApps(env, info, FuncOperateType::REMOVE);
}

napi_value VirtualManagerAddon::AddOrRemoveDisallowedInstallApps(napi_env env, napi_callback_info info,
    FuncOperateType operateType)
{
    EDMLOGI("NAPI_AddOrRemoveDisallowedInstallApps called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = operateType == FuncOperateType::SET ?
        "AddDisallowedInstallApps" : "RemoveDisallowedInstallApps";
    addonMethodSign.argsType = {EdmAddonCommonType::CUSTOM, EdmAddonCommonType::USERID};
    addonMethodSign.argsConvert = {ConvertPackageNamesToParcelData, nullptr};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    int32_t ret = VirtualManagerProxy::GetVirtualManagerProxy()->
        AddOrRemoveDisallowedInstallApps(adapterAddonData.data, operateType);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        EDMLOGE("AddOrRemoveDisallowedInstallApps failed!");
    }
    return nullptr;
}

napi_value VirtualManagerAddon::GetDisallowedInstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetDisallowedInstallApps called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "GetDisallowedInstallApps";
    addonMethodSign.argsType = {EdmAddonCommonType::USERID, EdmAddonCommonType::QUERY_POLICY};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.defaultArgSize = 1;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    std::vector<std::string> apps;
    int32_t ret = VirtualManagerProxy::GetVirtualManagerProxy()->
        GetDisallowedInstallApps(adapterAddonData.data, apps);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        return nullptr;
    }
    napi_value appList = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, apps.size(), &appList));
    for (size_t i = 0; i < apps.size(); i++) {
        napi_value item;
        NAPI_CALL(env, napi_create_string_utf8(env, apps[i].c_str(), NAPI_AUTO_LENGTH, &item));
        NAPI_CALL(env, napi_set_element(env, appList, i, item));
    }
    return appList;
}

napi_value VirtualManagerAddon::AddAllowedInstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_AddAllowedInstallApps called");
    return AddOrRemoveAllowedInstallApps(env, info, FuncOperateType::SET);
}

napi_value VirtualManagerAddon::RemoveAllowedInstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveAllowedInstallApps called");
    return AddOrRemoveAllowedInstallApps(env, info, FuncOperateType::REMOVE);
}

OHOS::ErrCode VirtualManagerAddon::ConvertPackageNamesToParcelData(napi_env env, napi_value argv,
    OHOS::MessageParcel &data, const AddonMethodSign &methodSign)
{
    std::vector<std::string> packageNames;
    int32_t parseRet = ParsePackageNameArray(env, packageNames, argv);
    if (FAILED(parseRet)) {
        EDMLOGE("parameter parse error");
        return parseRet;
    }
    if (packageNames.empty()) {
        EDMLOGE("packageNames array is empty");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    if (!ArrayStringSerializer::GetInstance()->WritePolicy(data, packageNames)) {
        EDMLOGE("WritePolicy failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    for (auto &packageName : packageNames) {
        EdmUtils::ClearString(packageName);
    }
    return ERR_OK;
}

napi_value VirtualManagerAddon::AddOrRemoveAllowedInstallApps(napi_env env, napi_callback_info info,
    FuncOperateType operateType)
{
    EDMLOGI("NAPI_AddOrRemoveAllowedInstallApps called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = operateType == FuncOperateType::SET ?
        "AddAllowedInstallApps" : "RemoveAllowedInstallApps";
    addonMethodSign.argsType = {EdmAddonCommonType::CUSTOM, EdmAddonCommonType::USERID};
    addonMethodSign.argsConvert = {ConvertPackageNamesToParcelData, nullptr};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    int32_t ret = VirtualManagerProxy::GetVirtualManagerProxy()->
        AddOrRemoveAllowedInstallApps(adapterAddonData.data, operateType);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        EDMLOGE("AddOrRemoveAllowedInstallApps failed!");
    }
    return nullptr;
}

napi_value VirtualManagerAddon::GetAllowedInstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetAllowedInstallApps called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "GetAllowedInstallApps";
    addonMethodSign.argsType = {EdmAddonCommonType::USERID, EdmAddonCommonType::QUERY_POLICY};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.defaultArgSize = 1;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    std::vector<std::string> apps;
    int32_t ret = VirtualManagerProxy::GetVirtualManagerProxy()->
        GetAllowedInstallApps(adapterAddonData.data, apps);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        return nullptr;
    }
    napi_value appList = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, apps.size(), &appList));
    for (size_t i = 0; i < apps.size(); i++) {
        napi_value item;
        NAPI_CALL(env, napi_create_string_utf8(env, apps[i].c_str(), NAPI_AUTO_LENGTH, &item));
        NAPI_CALL(env, napi_set_element(env, appList, i, item));
    }
    return appList;
}

napi_value VirtualManagerAddon::AddDisallowedUninstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("VirtualManagerAddon::AddDisallowedUninstallApps called");
    return AddOrRemoveDisallowedUninstallApps(env, info, true);
}

napi_value VirtualManagerAddon::RemoveDisallowedUninstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("VirtualManagerAddon::RemoveDisallowedUninstallApps called");
    return AddOrRemoveDisallowedUninstallApps(env, info, false);
}

napi_value VirtualManagerAddon::AddOrRemoveDisallowedUninstallApps(napi_env env, napi_callback_info info, bool isAdd)
{
    auto convertPackageNames2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
            std::vector<std::string> packageNames;
            int32_t parseRet = ParsePackageNameArray(env, packageNames, argv);
            if (FAILED(parseRet)) {
                EDMLOGE("parameter parse error");
                return parseRet;
            }
            if (packageNames.empty()) {
                EDMLOGE("packageNames array is empty");
                return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
            }
            if (!ArrayStringSerializer::GetInstance()->WritePolicy(data, packageNames)) {
                EDMLOGE("WritePolicy failed");
                return EdmReturnErrCode::EXECUTE_TIME_OUT;
            }
            for (auto &packageName : packageNames) {
                EdmUtils::ClearString(packageName);
            }
            return ERR_OK;
    };
    AddonMethodSign addonMethodSign;
    addonMethodSign.argsType = {EdmAddonCommonType::CUSTOM, EdmAddonCommonType::USERID};
    addonMethodSign.argsConvert = {convertPackageNames2Data, nullptr};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.name = (isAdd ? "addDisallowedUninstallApps" : "removeDisallowedUninstallApps");
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    auto proxy = VirtualManagerProxy::GetVirtualManagerProxy();
    if (proxy == nullptr) {
        EDMLOGE("can not get VirtualManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, addonMethodSign.errcodeType));
        return nullptr;
    }
    int32_t ret = ERR_OK;
    if (isAdd) {
        ret = proxy->AddDisallowedUninstallApps(adapterAddonData.data);
    } else {
        ret = proxy->RemoveDisallowedUninstallApps(adapterAddonData.data);
    }
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, addonMethodSign.errcodeType));
    }
    return nullptr;
}

napi_value VirtualManagerAddon::GetDisallowedUninstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("VirtualManagerAddon::GetDisallowedUninstallApps called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getDisallowedUninstallApps";
    addonMethodSign.argsType = {EdmAddonCommonType::USERID, EdmAddonCommonType::QUERY_POLICY};
    addonMethodSign.defaultArgSize = 1;
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    auto proxy = VirtualManagerProxy::GetVirtualManagerProxy();
    if (proxy == nullptr) {
        EDMLOGE("can not get VirtualManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, addonMethodSign.errcodeType));
        return nullptr;
    }
    int32_t ret = proxy->GetDisallowedUninstallApps(adapterAddonData.data, adapterAddonData.reply);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, addonMethodSign.errcodeType));
        return nullptr;
    }
    std::vector<std::string> packageNames;
    if (!ArrayStringSerializer::GetInstance()->GetPolicy(adapterAddonData.reply, packageNames)) {
        EDMLOGE("GetDisallowedUninstallApps GetPolicy failed");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, addonMethodSign.errcodeType));
        return nullptr;
    }
    EDMLOGI("VirtualManagerAddon::GetDisallowedUninstallApps return size: %{public}zu", packageNames.size());
    napi_value jsList = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, packageNames.size(), &jsList));
    for (size_t i = 0; i < packageNames.size(); i++) {
        napi_value item = nullptr;
        NAPI_CALL(env, napi_create_string_utf8(env, packageNames[i].c_str(), NAPI_AUTO_LENGTH, &item));
        NAPI_CALL(env, napi_set_element(env, jsList, i, item));
        EdmUtils::ClearString(packageNames[i]);
    }
    return jsList;
}

int32_t VirtualManagerAddon::ParsePackageNameArray(napi_env env, std::vector<std::string> &packageNames,
    napi_value object)
{
    bool isArray = false;
    napi_is_array(env, object, &isArray);
    if (!isArray) {
        return EdmReturnErrCode::PARAM_ERROR;
    }
    uint32_t arrayLength = 0;
    napi_get_array_length(env, object, &arrayLength);
    if (arrayLength > EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE) {
        EDMLOGE("ParsePackageNameArray: arrayLength=%{public}u is too large", arrayLength);
        return EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    }
    for (uint32_t i = 0; i < arrayLength; i++) {
        napi_value value = nullptr;
        napi_get_element(env, object, i, &value);
        napi_valuetype valueType = napi_undefined;
        napi_typeof(env, value, &valueType);
        if (valueType != napi_string) {
            packageNames.clear();
            return EdmReturnErrCode::PARAM_ERROR;
        }
        std::string packageName;
        size_t bufferSize = 0;
        napi_get_value_string_utf8(env, value, nullptr, 0, &bufferSize);
        packageName.resize(bufferSize);
        napi_get_value_string_utf8(env, value, packageName.data(), bufferSize + 1, &bufferSize);
        if (packageName.empty()) {
            EDMLOGE("ParsePackageNameArray: packageName is empty");
            packageNames.clear();
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
        packageNames.push_back(packageName);
        EdmUtils::ClearString(packageName);
    }
    return ERR_OK;
}

OHOS::ErrCode VirtualManagerAddon::ParseFilePathArray(napi_env env, napi_value arg,
    std::vector<std::string> &filePaths)
{
    bool isArray = false;
    if (napi_is_array(env, arg, &isArray) != napi_ok || !isArray) {
        EDMLOGE("VirtualManagerAddon::ParseFilePathArray filePaths is not an array");
        return EdmReturnErrCode::INVALID_PATH;
    }
    uint32_t arrayLength = 0;
    if (napi_get_array_length(env, arg, &arrayLength) != napi_ok || arrayLength == 0) {
        EDMLOGE("VirtualManagerAddon::ParseFilePathArray filePaths is empty or get length failed");
        return EdmReturnErrCode::INVALID_PATH;
    }
    if (arrayLength > EdmConstants::VIRTUAL_INSTALL_APPS_MAX_SIZE) {
        EDMLOGE("VirtualManagerAddon::ParseFilePathArray arrayLength=%{public}u is too large", arrayLength);
        return EdmReturnErrCode::INSTALL_APP_PACKAGE_NUMBER_UPPER_LIMIT;
    }
    for (uint32_t i = 0; i < arrayLength; i++) {
        napi_value value = nullptr;
        napi_valuetype valueType = napi_undefined;
        if (napi_get_element(env, arg, i, &value) != napi_ok ||
            napi_typeof(env, value, &valueType) != napi_ok || valueType != napi_string) {
            EDMLOGE("VirtualManagerAddon::ParseFilePathArray element is not a string, index=%{public}u", i);
            return EdmReturnErrCode::INVALID_PATH;
        }
        size_t bufferSize = 0;
        if (napi_get_value_string_utf8(env, value, nullptr, 0, &bufferSize) != napi_ok || bufferSize == 0) {
            EDMLOGE("VirtualManagerAddon::ParseFilePathArray filePath is empty or get length failed, "
                "index=%{public}u", i);
            return EdmReturnErrCode::INVALID_PATH;
        }
        std::string filePath;
        filePath.resize(bufferSize);
        size_t copiedSize = 0;
        if (napi_get_value_string_utf8(env, value, filePath.data(), bufferSize + 1, &copiedSize) != napi_ok) {
            EDMLOGE("VirtualManagerAddon::ParseFilePathArray get filePath failed, index=%{public}u", i);
            return EdmReturnErrCode::INVALID_PATH;
        }
        filePaths.push_back(filePath);
        EdmUtils::ClearString(filePath);
    }
    return ERR_OK;
}

napi_value VirtualManagerAddon::InstallVirtualApp(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_InstallVirtualApp called");
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr));
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, argc >= ARGS_SIZE_TWO, "parameter count error", ErrcodeType::NUMBER);
    auto asyncCallbackInfo = new (std::nothrow) AsyncVirtualInstallCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        EDMLOGE("VirtualManagerAddon::InstallVirtualApp allocate callback info failed");
        return NapiThrowErrorAsync(env, EdmReturnErrCode::EXECUTE_TIME_OUT);
    }
    std::unique_ptr<AsyncVirtualInstallCallbackInfo> callbackPtr{asyncCallbackInfo};
    asyncCallbackInfo->errcodeType = ErrcodeType::NUMBER;
    OHOS::ErrCode parseRet = ParseFilePathArray(env, argv[ARR_INDEX_ZERO], asyncCallbackInfo->filePaths);
    if (FAILED(parseRet)) {
        return NapiThrowErrorAsync(env, parseRet);
    }
    int32_t accountId = EdmConstants::DEFAULT_USER_ID;
    if (napi_get_value_int32(env, argv[ARR_INDEX_ONE], &accountId) != napi_ok) {
        EDMLOGE("VirtualManagerAddon::InstallVirtualApp account param is not a valid number");
        return NapiThrowErrorAsync(env, EdmReturnErrCode::PARAM_ERROR);
    }
    asyncCallbackInfo->accountId = accountId;
    napi_value asyncWorkReturn = HandleAsyncWork(env, asyncCallbackInfo, "NativeInstallVirtualApp",
        NativeInstallVirtualApp, NativeVoidCallbackComplete);
    callbackPtr.release();
    return asyncWorkReturn;
}

void VirtualManagerAddon::NativeInstallVirtualApp(napi_env env, void *data)
{
    EDMLOGI("VirtualManagerAddon::NativeInstallVirtualApp called");
    if (data == nullptr) {
        EDMLOGE("VirtualManagerAddon::NativeInstallVirtualApp data is nullptr");
        return;
    }
    auto asyncCallbackInfo = static_cast<AsyncVirtualInstallCallbackInfo *>(data);
    auto virtualManagerProxy = VirtualManagerProxy::GetVirtualManagerProxy();
    if (virtualManagerProxy == nullptr) {
        EDMLOGE("VirtualManagerAddon::NativeInstallVirtualApp can not get VirtualManagerProxy");
        asyncCallbackInfo->ret = EdmReturnErrCode::EXECUTE_TIME_OUT;
        return;
    }
    asyncCallbackInfo->ret = virtualManagerProxy->InstallVirtualApp(asyncCallbackInfo->filePaths,
        asyncCallbackInfo->accountId);
    if (FAILED(asyncCallbackInfo->ret)) {
        EDMLOGE("VirtualManagerAddon::NativeInstallVirtualApp failed, ret=%{public}d", asyncCallbackInfo->ret);
    }
}

static napi_module g_virtualManagerModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = VirtualManagerAddon::Init,
    .nm_modname = "enterprise.virtualManager",
    .nm_priv = ((void *)0),
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void VirtualManagerRegister()
{
    napi_module_register(&g_virtualManagerModule);
}

napi_value VirtualManagerAddon::AddDisallowedRunningApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_AddDisallowedRunningApps called");
    return AddOrRemoveDisallowedRunningApps(env, info, FuncOperateType::SET);
}

napi_value VirtualManagerAddon::RemoveDisallowedRunningApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveDisallowedRunningApps called");
    return AddOrRemoveDisallowedRunningApps(env, info, FuncOperateType::REMOVE);
}

napi_value VirtualManagerAddon::AddOrRemoveDisallowedRunningApps(napi_env env, napi_callback_info info,
    FuncOperateType operateType)
{
    EDMLOGI("NAPI_AddOrRemoveDisallowedRunningApps called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = operateType == FuncOperateType::SET ?
        "AddDisallowedRunningApps" : "RemoveDisallowedRunningApps";
    addonMethodSign.argsType = {EdmAddonCommonType::ARRAY_STRING, EdmAddonCommonType::USERID};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    int32_t ret = VirtualManagerProxy::GetVirtualManagerProxy()->
        AddOrRemoveDisallowedRunningApps(adapterAddonData.data, operateType);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        EDMLOGE("AddOrRemoveDisallowedRunningApps failed!");
    }
    return nullptr;
}

napi_value VirtualManagerAddon::GetDisallowedRunningApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetDisallowedRunningApps called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "GetDisallowedRunningApps";
    addonMethodSign.argsType = {EdmAddonCommonType::USERID, EdmAddonCommonType::QUERY_POLICY};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.defaultArgSize = 1;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    std::vector<std::string> apps;
    int32_t ret = VirtualManagerProxy::GetVirtualManagerProxy()->
        GetDisallowedRunningApps(adapterAddonData.data, apps);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        return nullptr;
    }
    napi_value appList = nullptr;
    NAPI_CALL(env, napi_create_array_with_length(env, apps.size(), &appList));
    for (size_t i = 0; i < apps.size(); i++) {
        napi_value item;
        NAPI_CALL(env, napi_create_string_utf8(env, apps[i].c_str(), NAPI_AUTO_LENGTH, &item));
        NAPI_CALL(env, napi_set_element(env, appList, i, item));
    }
    return appList;
}
