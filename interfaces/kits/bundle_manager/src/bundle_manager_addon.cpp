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

#include "bundle_manager_addon.h"

#include <unordered_map>

#include "app_distribution_type.h"
#include "default_application_type.h"
#include "edm_constants.h"
#include "edm_log.h"
#include "install_error_codes.h"
#include "napi_edm_adapter.h"
#include "napi_edm_common.h"
#include "os_account_manager.h"
#include "policy_type.h"

using namespace OHOS::EDM;

const std::u16string DESCRIPTOR = u"ohos.edm.IEnterpriseDeviceMgr";

constexpr const char* VENDOR = "vendor";
constexpr const char* VERSION_CODE = "versionCode";
constexpr const char* VERSION_NAME = "versionName";
constexpr const char* MIN_COMPATIBLE_VERSION_CODE = "minCompatibleVersionCode";
constexpr const char* TARGET_VERSION = "targetVersion";
constexpr const char* APP_INFO = "appInfo";
constexpr const char* SIGNATURE_INFO = "signatureInfo";
constexpr const char* INSTALL_TIME = "installTime";
constexpr const char* FIRST_INSTALL_TIME = "firstInstallTime";
constexpr const char* UPDATE_TIME = "updateTime";
constexpr const char* APP_ID = "appId";
constexpr const char* FINGERPRINT = "fingerprint";
constexpr const char* APP_IDENTIFIER = "appIdentifier";
constexpr const char* CERTIFICATE = "certificate";
constexpr const char* PROCESS = "process";
constexpr const char* CODE_PATH = "codePath";
constexpr const char* REMOVABLE = "removable";
constexpr const char* ACCESS_TOKEN_ID = "accessTokenId";
constexpr const char* UID = "uid";
constexpr const char* APP_UID = "appUid";
constexpr const char* ICON_RESOURCE = "iconResource";
constexpr const char* LABEL_RESOURCE = "labelResource";
constexpr const char* DESCRIPTION_RESOURCE = "descriptionResource";
constexpr const char* APP_DISTRIBUTION_TYPE = "appDistributionType";
constexpr const char* APP_PROVISION_TYPE = "appProvisionType";
constexpr const char* SYSTEM_APP = "systemApp";
constexpr const char* DATA_UNCLEARABLE = "dataUnclearable";
constexpr const char* NATIVE_LIBRARY_PATH = "nativeLibraryPath";
constexpr const char* INSTALL_SOURCE = "installSource";
constexpr const char* RELEASE_TYPE = "releaseType";
constexpr const char* ID = "id";
constexpr const char* BUNDLE_NAME = "bundleName";
constexpr const char* MODULE_NAME = "moduleName";
constexpr const char* NAME = "name";
constexpr const char* ENABLED = "enabled";
constexpr const char* LABEL = "label";
constexpr const char* LABEL_ID = "labelId";
constexpr const char* DESCRIPTION = "description";
constexpr const char* DESCRIPTION_ID = "descriptionId";
constexpr const char* ICON = "icon";
constexpr const char* ICON_DATA = "iconData";
constexpr const char* ICON_ID = "iconId";
constexpr const char* DEBUG = "debug";
constexpr const char* APP_INDEX = "appIndex";
constexpr const char* APP_SIZE = "appSize";
constexpr const char* DATA_SIZE = "dataSize";
static const std::string CONTEXT_DATA_STORAGE_BUNDLE("/data/storage/el1/bundle/");

static const std::unordered_map<std::string, int32_t> POLICY_TYPE_MAP = {
    {"AddAllowedInstallBundles", static_cast<int32_t>(PolicyType::ALLOW_INSTALL)},
    {"AddDisallowedInstallBundles", static_cast<int32_t>(PolicyType::DISALLOW_INSTALL)},
    {"AddDisallowedUninstallBundles", static_cast<int32_t>(PolicyType::DISALLOW_UNINSTALL)},
    {"RemoveAllowedInstallBundles", static_cast<int32_t>(PolicyType::ALLOW_INSTALL)},
    {"RemoveDisallowedInstallBundles", static_cast<int32_t>(PolicyType::DISALLOW_INSTALL)},
    {"RemoveDisallowedUninstallBundles", static_cast<int32_t>(PolicyType::DISALLOW_UNINSTALL)},
    {"GetAllowedInstallBundles", static_cast<int32_t>(PolicyType::ALLOW_INSTALL)},
    {"GetDisallowedInstallBundles", static_cast<int32_t>(PolicyType::DISALLOW_INSTALL)},
    {"GetDisallowedUninstallBundles", static_cast<int32_t>(PolicyType::DISALLOW_UNINSTALL)},
};

napi_value BundleManagerAddon::Init(napi_env env, napi_value exports)
{
    napi_value nAppDistributionType = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nAppDistributionType));
    CreateAppDistributionTypeObject(env, nAppDistributionType);
    napi_value nBundleInfoGetFlag = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nBundleInfoGetFlag));
    CreateBundleInfoGetFlagObject(env, nBundleInfoGetFlag);
    napi_value nDefaultApplicationType = nullptr;
    NAPI_CALL(env, napi_create_object(env, &nDefaultApplicationType));
    CreateDefaultApplicationTypeObject(env, nDefaultApplicationType);

    return InitProperties(env, exports, nAppDistributionType, nBundleInfoGetFlag, nDefaultApplicationType);
}

napi_value BundleManagerAddon::InitProperties(napi_env env, napi_value exports, napi_value nAppDistributionType,
    napi_value nBundleInfoGetFlag, napi_value nDefaultApplicationType)
{
    napi_property_descriptor property[] = {
        DECLARE_NAPI_FUNCTION("addAllowedInstallBundles", AddAllowedInstallBundles),
        DECLARE_NAPI_FUNCTION("removeAllowedInstallBundles", RemoveAllowedInstallBundles),
        DECLARE_NAPI_FUNCTION("getAllowedInstallBundles", GetAllowedInstallBundles),
        DECLARE_NAPI_FUNCTION("addDisallowedInstallBundles", AddDisallowedInstallBundles),
        DECLARE_NAPI_FUNCTION("removeDisallowedInstallBundles", RemoveDisallowedInstallBundles),
        DECLARE_NAPI_FUNCTION("getDisallowedInstallBundles", GetDisallowedInstallBundles),
        DECLARE_NAPI_FUNCTION("addDisallowedUninstallBundles", AddDisallowedUninstallBundles),
        DECLARE_NAPI_FUNCTION("removeDisallowedUninstallBundles", RemoveDisallowedUninstallBundles),
        DECLARE_NAPI_FUNCTION("getDisallowedUninstallBundles", GetDisallowedUninstallBundles),
        DECLARE_NAPI_FUNCTION("uninstall", Uninstall),
        DECLARE_NAPI_FUNCTION("install", Install),
        DECLARE_NAPI_FUNCTION("installForResult", InstallForResult),
        DECLARE_NAPI_FUNCTION("addAllowedInstallBundlesSync", AddAllowedInstallBundlesSync),
        DECLARE_NAPI_FUNCTION("removeAllowedInstallBundlesSync", RemoveAllowedInstallBundlesSync),
        DECLARE_NAPI_FUNCTION("getAllowedInstallBundlesSync", GetAllowedInstallBundlesSync),
        DECLARE_NAPI_FUNCTION("addDisallowedInstallBundlesSync", AddDisallowedInstallBundlesSync),
        DECLARE_NAPI_FUNCTION("removeDisallowedInstallBundlesSync", RemoveDisallowedInstallBundlesSync),
        DECLARE_NAPI_FUNCTION("getDisallowedInstallBundlesSync", GetDisallowedInstallBundlesSync),
        DECLARE_NAPI_FUNCTION("addDisallowedUninstallBundlesSync", AddDisallowedUninstallBundlesSync),
        DECLARE_NAPI_FUNCTION("removeDisallowedUninstallBundlesSync", RemoveDisallowedUninstallBundlesSync),
        DECLARE_NAPI_FUNCTION("getDisallowedUninstallBundlesSync", GetDisallowedUninstallBundlesSync),
        DECLARE_NAPI_FUNCTION("getInstalledBundleList", GetInstalledBundleList),
        DECLARE_NAPI_FUNCTION("addInstallationAllowedAppDistributionTypes",
            AddInstallationAllowedAppDistributionTypes),
        DECLARE_NAPI_FUNCTION("removeInstallationAllowedAppDistributionTypes",
            RemoveInstallationAllowedAppDistributionTypes),
        DECLARE_NAPI_FUNCTION("getInstallationAllowedAppDistributionTypes",
            GetInstallationAllowedAppDistributionTypes),
        DECLARE_NAPI_FUNCTION("installMarketApps", InstallMarketApps),
        DECLARE_NAPI_FUNCTION("installInhouseApp", InstallInhouseApps),
        DECLARE_NAPI_FUNCTION("getInstalledBundleStorageStats", GetInstalledBundleStorageStats),
        DECLARE_NAPI_FUNCTION("setDefaultApplication", SetDefaultApplication),
        DECLARE_NAPI_FUNCTION("getDefaultApplicationBundleName", GetDefaultApplicationBundleName),
        DECLARE_NAPI_FUNCTION("installExistedApp", InstallExistedApp),
        DECLARE_NAPI_PROPERTY("AppDistributionType", nAppDistributionType),
        DECLARE_NAPI_PROPERTY("BundleInfoGetFlag", nBundleInfoGetFlag),
        DECLARE_NAPI_PROPERTY("DefaultApplicationType", nDefaultApplicationType),
    };
    NAPI_CALL(env, napi_define_properties(env, exports, sizeof(property) / sizeof(property[0]), property));
    return exports;
}

napi_value BundleManagerAddon::GetAllowedInstallBundles(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetAllowedInstallBundles called");
    return GetAllowedOrDisallowedInstallBundles(env, info, "GetAllowedInstallBundles", NativeGetBundlesByPolicyType);
}

napi_value BundleManagerAddon::GetDisallowedInstallBundles(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetDisallowedInstallBundles called");
    return GetAllowedOrDisallowedInstallBundles(env, info, "GetDisallowedInstallBundles", NativeGetBundlesByPolicyType);
}

napi_value BundleManagerAddon::GetDisallowedUninstallBundles(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetDisallowedUninstallBundles called");
    return GetAllowedOrDisallowedInstallBundles(env, info, "GetDisallowedUninstallBundles",
        NativeGetBundlesByPolicyType);
}

napi_value BundleManagerAddon::Uninstall(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_Uninstall called");
    size_t argc = ARGS_SIZE_FIVE;
    napi_value argv[ARGS_SIZE_FIVE] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));

    auto asyncCallbackInfo = new (std::nothrow) AsyncUninstallCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        return nullptr;
    }
    std::unique_ptr<AsyncUninstallCallbackInfo> callbackPtr{asyncCallbackInfo};
    if (!CheckAndParseUninstallParamType(env, argc, argv, asyncCallbackInfo)) {
        if (asyncCallbackInfo->callback != nullptr) {
            napi_delete_reference(env, asyncCallbackInfo->callback);
        }
        return nullptr;
    }

    napi_value asyncWorkReturn =
        HandleAsyncWork(env, asyncCallbackInfo, "NativeUninstall", NativeUninstall, NativeUninstallCallbackComplete);
    callbackPtr.release();
    return asyncWorkReturn;
}

void BundleManagerAddon::NativeUninstall(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeGetBundlesByPolicyType called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncUninstallCallbackInfo *asyncCallbackInfo = static_cast<AsyncUninstallCallbackInfo *>(data);
    auto proxy = BundleManagerProxy::GetBundleManagerProxy();
    if (proxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return;
    }

    asyncCallbackInfo->ret = proxy->Uninstall(asyncCallbackInfo->elementName, asyncCallbackInfo->bundleName,
        asyncCallbackInfo->userId, asyncCallbackInfo->isKeepData, asyncCallbackInfo->errMessage);
}

napi_value BundleManagerAddon::Install(napi_env env, napi_callback_info info)
{
#ifdef BUNDLE_FRAMEWORK_EDM_ENABLE
    EDMLOGI("NAPI_Install called");
    return InstallCommon(env, info, "NativeInstall", NativeInstall, true, ErrcodeType::STRING);
#else
    EDMLOGW("BundleManagerAddon::Install Unsupported Capabilities.");
    napi_throw(env, CreateError(env, EdmReturnErrCode::INTERFACE_UNSUPPORTED));
    return nullptr;
#endif
}

napi_value BundleManagerAddon::InstallForResult(napi_env env, napi_callback_info info)
{
#ifdef BUNDLE_FRAMEWORK_EDM_ENABLE
    EDMLOGI("NAPI_InstallForResult called");
    return InstallCommon(env, info, "NativeInstallForResult", NativeInstallForResult, false, ErrcodeType::NUMBER);
#else
    EDMLOGW("BundleManagerAddon::InstallForResult Unsupported Capabilities.");
    napi_throw(env, CreateError(env, EdmReturnErrCode::INTERFACE_UNSUPPORTED, ErrcodeType::NUMBER));
    return nullptr;
#endif
}

napi_value BundleManagerAddon::InstallCommon(napi_env env, napi_callback_info info, const std::string &funcName,
    napi_async_execute_callback execute, bool isSupportCallback, ErrcodeType errcodeType)
{
#ifdef BUNDLE_FRAMEWORK_EDM_ENABLE
    EDMLOGI("NAPI_InstallCommon called, funcName: %{public}s", funcName.c_str());
    size_t argc = ARGS_SIZE_FOUR;
    napi_value argv[ARGS_SIZE_FOUR] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));

    auto asyncCallbackInfo = new (std::nothrow) AsyncInstallCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        return nullptr;
    }
    std::unique_ptr<AsyncInstallCallbackInfo> callbackPtr{asyncCallbackInfo};
    asyncCallbackInfo->errcodeType = errcodeType;
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, argc >= ARGS_SIZE_TWO, "Parameter count error", errcodeType);
    if (!CheckAndParseInstallParamType(env, argc, argv, asyncCallbackInfo, isSupportCallback, errcodeType)) {
        if (asyncCallbackInfo->callback != nullptr) {
            NAPI_CALL(env, napi_delete_reference(env, asyncCallbackInfo->callback));
            asyncCallbackInfo->callback = nullptr;
        }
        return nullptr;
    }

    napi_value asyncWorkReturn = HandleAsyncWork(env, asyncCallbackInfo, funcName, execute, NativeVoidCallbackComplete);
    callbackPtr.release();
    return asyncWorkReturn;
#else
    EDMLOGW("BundleManagerAddon::InstallCommon Unsupported Capabilities.");
    napi_throw(env, CreateError(env, EdmReturnErrCode::INTERFACE_UNSUPPORTED, errcodeType));
    return nullptr;
#endif
}

void BundleManagerAddon::NativeInstall(napi_env env, void *data)
{
    NativeInstallCommon(env, data, false);
}

void BundleManagerAddon::NativeInstallForResult(napi_env env, void *data)
{
    NativeInstallCommon(env, data, true);
}

void BundleManagerAddon::NativeInstallCommon(napi_env env, void *data, bool isInstallForResult)
{
#ifdef BUNDLE_FRAMEWORK_EDM_ENABLE
    EDMLOGI("NAPI_NativeInstallCommon called, isInstallForResult: %{public}d", isInstallForResult);
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncInstallCallbackInfo *asyncCallbackInfo = static_cast<AsyncInstallCallbackInfo *>(data);
    auto proxy = BundleManagerProxy::GetBundleManagerProxy();
    if (proxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return;
    }

    asyncCallbackInfo->ret = proxy->Install(asyncCallbackInfo->elementName, asyncCallbackInfo->hapFilePaths,
        asyncCallbackInfo->installParam, asyncCallbackInfo->innerCodeMsg);
    EDMLOGI("NAPI_NativeInstallCommon Install asyncCallbackInfo->ret : %{public}d", asyncCallbackInfo->ret);

    auto it = std::find(INSTALL_ERROR_CODES.begin(), INSTALL_ERROR_CODES.end(), asyncCallbackInfo->ret);
    if (!isInstallForResult && it != INSTALL_ERROR_CODES.end()) {
        asyncCallbackInfo->ret = EdmReturnErrCode::APPLICATION_INSTALL_FAILED;
    }
#endif
}

void BundleManagerAddon::NativeUninstallCallbackComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncCallbackInfo *asyncCallbackInfo = static_cast<AsyncCallbackInfo *>(data);
    napi_value error = nullptr;
    if (asyncCallbackInfo->callback == nullptr) {
        EDMLOGD("asyncCallbackInfo->deferred != nullptr");
        if (asyncCallbackInfo->ret == ERR_OK) {
            napi_get_null(env, &error);
            napi_resolve_deferred(env, asyncCallbackInfo->deferred, error);
        } else {
            if (asyncCallbackInfo->ret == EdmReturnErrCode::PARAM_ERROR) {
                napi_reject_deferred(env, asyncCallbackInfo->deferred,
                    CreateError(env, asyncCallbackInfo->ret, asyncCallbackInfo->errMessage));
            } else {
                napi_reject_deferred(env, asyncCallbackInfo->deferred, CreateError(env, asyncCallbackInfo->ret));
            }
        }
    } else {
        if (asyncCallbackInfo->ret == ERR_OK) {
            napi_get_null(env, &error);
        } else {
            if (asyncCallbackInfo->ret == EdmReturnErrCode::PARAM_ERROR) {
                error = CreateError(env, asyncCallbackInfo->ret, asyncCallbackInfo->errMessage);
            } else {
                error = CreateError(env, asyncCallbackInfo->ret);
            }
        }
        napi_value callback = nullptr;
        napi_value result = nullptr;
        napi_get_reference_value(env, asyncCallbackInfo->callback, &callback);
        napi_call_function(env, nullptr, callback, ARGS_SIZE_ONE, &error, &result);
        napi_delete_reference(env, asyncCallbackInfo->callback);
    }
    napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
    delete asyncCallbackInfo;
}

bool BundleManagerAddon::CheckAndParseUninstallParamType(napi_env env, size_t argc, napi_value *argv,
    AsyncUninstallCallbackInfo *asyncCallbackInfo)
{
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "Parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, asyncCallbackInfo->elementName, argv[ARR_INDEX_ZERO]),
        "Parameter want error");
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseString(env, asyncCallbackInfo->bundleName, argv[ARR_INDEX_ONE]),
        "Parameter bundle name error");
    AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(asyncCallbackInfo->userId);
    if (argc == ARGS_SIZE_TWO) {
        return true;
    }
    bool hasCallback = argc <= ARGS_SIZE_FIVE ? MatchValueType(env, argv[argc - 1], napi_function) :
                                                MatchValueType(env, argv[ARR_INDEX_FOUR], napi_function);
    if (hasCallback) {
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseCallback(env, asyncCallbackInfo->callback,
            argc <= ARGS_SIZE_FIVE ? argv[argc - 1] : argv[ARR_INDEX_FOUR]), "Parameter callback error");
        switch (argc) {
            case ARGS_SIZE_THREE:
                break;
            case ARGS_SIZE_FOUR:
                if (MatchValueType(env, argv[ARR_INDEX_TWO], napi_number)) {
                    ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, asyncCallbackInfo->userId, argv[ARR_INDEX_TWO]),
                        "Parameter userId error");
                } else if (MatchValueType(env, argv[ARR_INDEX_TWO], napi_boolean)) {
                    ASSERT_AND_THROW_PARAM_ERROR(env, ParseBool(env, asyncCallbackInfo->isKeepData,
                        argv[ARR_INDEX_TWO]), "Parameter isKeepData error");
                } else {
                    ASSERT_AND_THROW_PARAM_ERROR(env, false, "Parameter three type error");
                }
                break;
            default:
                ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, asyncCallbackInfo->userId, argv[ARR_INDEX_TWO]),
                    "Parameter userId error");
                ASSERT_AND_THROW_PARAM_ERROR(env, ParseBool(env, asyncCallbackInfo->isKeepData, argv[ARR_INDEX_THREE]),
                    "Parameter isKeepData error");
        }
        return true;
    }
    if (argc == ARGS_SIZE_THREE) {
        if (!ParseInt(env, asyncCallbackInfo->userId, argv[ARR_INDEX_TWO])) {
            AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(asyncCallbackInfo->userId);
            ParseBool(env, asyncCallbackInfo->isKeepData, argv[ARR_INDEX_TWO]);
        }
        return true;
    }
    if (!ParseInt(env, asyncCallbackInfo->userId, argv[ARR_INDEX_TWO])) {
        AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(asyncCallbackInfo->userId);
    }
    ParseBool(env, asyncCallbackInfo->isKeepData, argv[ARR_INDEX_THREE]);
    return true;
}

#ifdef BUNDLE_FRAMEWORK_EDM_ENABLE
bool BundleManagerAddon::ParseParameters(napi_env env, napi_value object,
    std::map<std::string, std::string> &parameters)
{
    bool hasProperty = false;
    bool isNecessaryProp = false;
    if (napi_has_named_property(env, object, "parameters", &hasProperty) != napi_ok) {
        EDMLOGE("get js property failed");
        return false;
    }
    if (isNecessaryProp && !hasProperty) {
        return false;
    }
    napi_value prop = nullptr;
    if (hasProperty) {
        return napi_get_named_property(env, object, "parameters", &prop) == napi_ok &&
            ParseMapStringAndString(env, parameters, prop);
    }
    return true;
}

bool BundleManagerAddon::jsObjectToInstallParam(napi_env env, napi_value object,
    OHOS::AppExecFwk::InstallParam &installParam)
{
    int32_t installFlag = 0;
    if (!JsObjectToInt(env, object, "userId", false, installParam.userId) ||
        !JsObjectToInt(env, object, "installFlag", false, installFlag)) {
        return false;
    }
    bool hasProperty = false;
    if (napi_has_named_property(env, object, "userId", &hasProperty) == napi_ok && !hasProperty) {
        AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(installParam.userId);
    }
    if ((installFlag != static_cast<int32_t>(OHOS::AppExecFwk::InstallFlag::NORMAL)) &&
        (installFlag != static_cast<int32_t>(OHOS::AppExecFwk::InstallFlag::REPLACE_EXISTING)) &&
        (installFlag != static_cast<int32_t>(OHOS::AppExecFwk::InstallFlag::FREE_INSTALL))) {
        EDMLOGE("invalid installFlag param");
        return false;
    }
    installParam.installFlag = static_cast<OHOS::AppExecFwk::InstallFlag>(installFlag);
    if (!ParseParameters(env, object, installParam.parameters)) {
        EDMLOGE("parse parameters fail");
        return false;
    }
    return true;
}

bool BundleManagerAddon::CheckAndParseInstallParamType(napi_env env, size_t argc, napi_value *argv,
    AsyncInstallCallbackInfo *asyncCallbackInfo, bool isSupportCallback, ErrcodeType errcodeType)
{
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env,
        ParseElementName(env, asyncCallbackInfo->elementName, argv[ARR_INDEX_ZERO]),
        "Parameter want error", errcodeType);
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env,
        ParseStringArray(env, asyncCallbackInfo->hapFilePaths, argv[ARR_INDEX_ONE]),
        "Parameter bundleFilePaths error", errcodeType);
    if (argc == ARGS_SIZE_TWO) {
        return true;
    }
    bool hasCallback = argc <= ARGS_SIZE_FOUR ? MatchValueType(env, argv[argc - 1], napi_function) :
                                                MatchValueType(env, argv[ARR_INDEX_THREE], napi_function);
    if (hasCallback) {
        if (!isSupportCallback) {
            EDMLOGE("CheckAndParseInstallParamType Error: Do not support callback");
            return false;
        }
        ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env,
            ParseCallback(env, asyncCallbackInfo->callback,
                argc <= ARGS_SIZE_FOUR ? argv[argc - 1] : argv[ARGS_SIZE_THREE]),
            "Parameter callback error", errcodeType);
        EDMLOGI("CheckAndParseInstallParamType ParseCallback success");
        if (argc == ARGS_SIZE_FOUR) {
            ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env,
                jsObjectToInstallParam(env, argv[ARR_INDEX_TWO], asyncCallbackInfo->installParam),
                "installParam param error", errcodeType);
        }
        return true;
    }
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env,
        jsObjectToInstallParam(env, argv[ARR_INDEX_TWO], asyncCallbackInfo->installParam),
        "installParam param error", errcodeType);
    return true;
}
#endif

napi_value BundleManagerAddon::GetAllowedOrDisallowedInstallBundles(napi_env env, napi_callback_info info,
    const std::string &workName, napi_async_execute_callback execute)
{
    size_t argc = ARGS_SIZE_THREE;
    napi_value argv[ARGS_SIZE_THREE] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    bool hasCallback = false;
    bool hasUserId = false;
    auto asyncCallbackInfo = new (std::nothrow) AsyncBundlesCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        return nullptr;
    }
    std::unique_ptr<AsyncBundlesCallbackInfo> callbackPtr{asyncCallbackInfo};
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_ONE, "Parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR(env, CheckAdminWithUserIdParamType(env, argc, argv, hasCallback, hasUserId),
        "Parameter type error");
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, asyncCallbackInfo->elementName, argv[ARR_INDEX_ZERO]),
        "Parameter want error");

    EDMLOGD("GetInstallBundles bundlename %{public}s, abilityname:%{public}s",
        asyncCallbackInfo->elementName.GetBundleName().c_str(),
        asyncCallbackInfo->elementName.GetAbilityName().c_str());
    if (hasUserId) {
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, asyncCallbackInfo->userId, argv[ARR_INDEX_ONE]),
            "Parameter user id error");
    } else {
        AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(asyncCallbackInfo->userId);
    }
    if (hasCallback) {
        ASSERT_AND_THROW_PARAM_ERROR(env,
            ParseCallback(env, asyncCallbackInfo->callback,
                argc <= ARR_INDEX_THREE ? argv[argc - 1] : argv[ARR_INDEX_TWO]),
            "Parameter callback error");
    }
    InitCallbackInfoPolicyType(workName, asyncCallbackInfo);
    EDMLOGI("GetInstallBundles::%{public}s policyType = %{public}d", workName.c_str(), asyncCallbackInfo->policyType);
    napi_value asyncWorkReturn =
        HandleAsyncWork(env, asyncCallbackInfo, workName, execute, NativeArrayStringCallbackComplete);
    callbackPtr.release();
    return asyncWorkReturn;
}

void BundleManagerAddon::InitCallbackInfoPolicyType(const std::string &workName, AsyncBundlesCallbackInfo *callbackInfo)
{
    auto iter = POLICY_TYPE_MAP.find(workName);
    if (iter != POLICY_TYPE_MAP.end()) {
        callbackInfo->policyType = iter->second;
    } else {
        EDMLOGI("policy type map get error");
        callbackInfo->policyType = static_cast<int32_t>(PolicyType::INVALID_TYPE);
    }
}

void BundleManagerAddon::NativeGetBundlesByPolicyType(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeGetBundlesByPolicyType called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncBundlesCallbackInfo *asyncCallbackInfo = static_cast<AsyncBundlesCallbackInfo *>(data);
    auto proxy = BundleManagerProxy::GetBundleManagerProxy();
    if (proxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return;
    }

    asyncCallbackInfo->ret = proxy->GetBundlesByPolicyType(asyncCallbackInfo->elementName, asyncCallbackInfo->userId,
        asyncCallbackInfo->arrayStringRet, asyncCallbackInfo->policyType);
}

napi_value BundleManagerAddon::AddAllowedInstallBundles(napi_env env, napi_callback_info info)
{
    return AddOrRemoveInstallBundles(env, info, "AddAllowedInstallBundles", NativeAddBundlesByPolicyType);
}

napi_value BundleManagerAddon::AddDisallowedInstallBundles(napi_env env, napi_callback_info info)
{
    return AddOrRemoveInstallBundles(env, info, "AddDisallowedInstallBundles", NativeAddBundlesByPolicyType);
}

napi_value BundleManagerAddon::AddDisallowedUninstallBundles(napi_env env, napi_callback_info info)
{
    return AddOrRemoveInstallBundles(env, info, "AddDisallowedUninstallBundles", NativeAddBundlesByPolicyType);
}

napi_value BundleManagerAddon::RemoveAllowedInstallBundles(napi_env env, napi_callback_info info)
{
    return AddOrRemoveInstallBundles(env, info, "RemoveAllowedInstallBundles", NativeRemoveBundlesByPolicyType);
}

napi_value BundleManagerAddon::RemoveDisallowedInstallBundles(napi_env env, napi_callback_info info)
{
    return AddOrRemoveInstallBundles(env, info, "RemoveDisallowedInstallBundles", NativeRemoveBundlesByPolicyType);
}

napi_value BundleManagerAddon::RemoveDisallowedUninstallBundles(napi_env env, napi_callback_info info)
{
    return AddOrRemoveInstallBundles(env, info, "RemoveDisallowedUninstallBundles", NativeRemoveBundlesByPolicyType);
}

bool BundleManagerAddon::CheckAddInstallBundlesParamType(napi_env env, size_t argc, napi_value *argv, bool &hasCallback,
    bool &hasUserId)
{
    if (!MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object) ||
        !MatchValueType(env, argv[ARR_INDEX_ONE], napi_object)) {
        EDMLOGE("CheckAddInstallBundlesParamType admin or array type check failed");
        return false;
    }
    EDMLOGI("CheckAddInstallBundlesParamType argc = %{public}zu", argc);
    if (argc == ARGS_SIZE_TWO) {
        hasCallback = false;
        hasUserId = false;
        EDMLOGI("hasCallback = false; hasUserId = false;");
        return true;
    }

    if (argc == ARGS_SIZE_THREE) {
        if (MatchValueType(env, argv[ARR_INDEX_TWO], napi_function)) {
            hasCallback = true;
            hasUserId = false;
            EDMLOGI("hasCallback = true; hasUserId = false;");
            return true;
        } else {
            hasCallback = false;
            hasUserId = true;
            EDMLOGI("hasCallback = false;  hasUserId = true;");
            return MatchValueType(env, argv[ARR_INDEX_TWO], napi_number);
        }
    }
    hasCallback = true;
    hasUserId = true;
    EDMLOGI("hasCallback = true; hasUserId = true;");
    return MatchValueType(env, argv[ARR_INDEX_TWO], napi_number) &&
        MatchValueType(env, argv[ARR_INDEX_THREE], napi_function);
}

napi_value BundleManagerAddon::AddOrRemoveInstallBundles(napi_env env, napi_callback_info info,
    const std::string &workName, napi_async_execute_callback execute)
{
    size_t argc = ARGS_SIZE_FOUR;
    napi_value argv[ARGS_SIZE_FOUR] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    bool hasCallback = false;
    bool hasUserId = false;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    auto asyncCallbackInfo = new (std::nothrow) AsyncBundlesCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        return nullptr;
    }
    std::unique_ptr<AsyncBundlesCallbackInfo> callbackPtr{asyncCallbackInfo};
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "Parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR(env, CheckAddInstallBundlesParamType(env, argc, argv, hasCallback, hasUserId),
        "Parameter type error");
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, asyncCallbackInfo->elementName, argv[ARR_INDEX_ZERO]),
        "Parameter want error");
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseStringArray(env, asyncCallbackInfo->bundles, argv[ARR_INDEX_ONE]),
        "Parameter bundles error");
    ASSERT_AND_THROW_PARAM_ERROR(env, asyncCallbackInfo->bundles.size() <= EdmConstants::APPID_MAX_SIZE,
        "Parameter bundles too large");
    EDMLOGD("EnableAdmin::asyncCallbackInfo->elementName.bundlename %{public}s, "
        "asyncCallbackInfo->abilityname:%{public}s", asyncCallbackInfo->elementName.GetBundleName().c_str(),
        asyncCallbackInfo->elementName.GetAbilityName().c_str());
    if (hasUserId) {
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, asyncCallbackInfo->userId, argv[ARR_INDEX_TWO]),
            "Parameter user id error");
    } else {
        AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(asyncCallbackInfo->userId);
    }
    if (hasCallback) {
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseCallback(env, asyncCallbackInfo->callback,
            argc <= ARGS_SIZE_FOUR ? argv[argc - 1] : argv[ARR_INDEX_THREE]), "Parameter callback error");
    }
    InitCallbackInfoPolicyType(workName, asyncCallbackInfo);
    EDMLOGI("AddOrRemoveInstallBundles::%{public}s policyType = %{public}d", workName.c_str(),
        asyncCallbackInfo->policyType);
    napi_value asyncWorkReturn = HandleAsyncWork(env, asyncCallbackInfo, workName, execute, NativeVoidCallbackComplete);
    callbackPtr.release();
    return asyncWorkReturn;
}

void BundleManagerAddon::NativeRemoveBundlesByPolicyType(napi_env env, void *data)
{
    EDMLOGI("NativeRemoveBundlesByPolicyType called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncBundlesCallbackInfo *asyncCallbackInfo = static_cast<AsyncBundlesCallbackInfo *>(data);
    auto bundleManagerProxy = BundleManagerProxy::GetBundleManagerProxy();
    if (bundleManagerProxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return;
    }
    asyncCallbackInfo->ret = bundleManagerProxy->RemoveBundlesByPolicyType(asyncCallbackInfo->elementName,
        asyncCallbackInfo->bundles, asyncCallbackInfo->userId, asyncCallbackInfo->policyType);
}

void BundleManagerAddon::NativeAddBundlesByPolicyType(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeAddBundlesByPolicyType called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncBundlesCallbackInfo *asyncCallbackInfo = static_cast<AsyncBundlesCallbackInfo *>(data);
    auto bundleManagerProxy = BundleManagerProxy::GetBundleManagerProxy();
    if (bundleManagerProxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return;
    }
    asyncCallbackInfo->ret = bundleManagerProxy->AddBundlesByPolicyType(asyncCallbackInfo->elementName,
        asyncCallbackInfo->bundles, asyncCallbackInfo->userId, asyncCallbackInfo->policyType);
}

napi_value BundleManagerAddon::AddAllowedInstallBundlesSync(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_AddAllowedInstallBundlesSync called");
    return AddOrRemoveInstallBundlesSync(env, info, "AddAllowedInstallBundles", true);
}

napi_value BundleManagerAddon::AddDisallowedInstallBundlesSync(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_AddDisallowedInstallBundlesSync called");
    return AddOrRemoveInstallBundlesSync(env, info, "AddDisallowedInstallBundles", true);
}

napi_value BundleManagerAddon::AddDisallowedUninstallBundlesSync(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_AddDisallowedUninstallBundlesSync called");
    return AddOrRemoveInstallBundlesSync(env, info, "AddDisallowedUninstallBundles", true);
}

napi_value BundleManagerAddon::RemoveAllowedInstallBundlesSync(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveAllowedInstallBundlesSync called");
    return AddOrRemoveInstallBundlesSync(env, info, "RemoveAllowedInstallBundles", false);
}

napi_value BundleManagerAddon::RemoveDisallowedInstallBundlesSync(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveDisallowedInstallBundlesSync called");
    return AddOrRemoveInstallBundlesSync(env, info, "RemoveDisallowedInstallBundles", false);
}

napi_value BundleManagerAddon::RemoveDisallowedUninstallBundlesSync(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveDisallowedUninstallBundlesSync called");
    return AddOrRemoveInstallBundlesSync(env, info, "RemoveDisallowedUninstallBundles", false);
}

napi_value BundleManagerAddon::AddOrRemoveInstallBundlesSync(napi_env env, napi_callback_info info,
    const std::string &workName, bool isAdd)
{
    size_t argc = ARGS_SIZE_THREE;
    napi_value argv[ARGS_SIZE_THREE] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));

    bool hasAccountId = (argc == ARGS_SIZE_THREE);
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object), "parameter admin error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ONE], napi_object), "parameter appIds error");
    OHOS::AppExecFwk::ElementName elementName;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, elementName, argv[ARR_INDEX_ZERO]),
        "parameter admin parse error");
    std::vector<std::string> appIds;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseStringArray(env, appIds, argv[ARR_INDEX_ONE]),
        "parameter appIds parse error");
    ASSERT_AND_THROW_PARAM_ERROR(env, appIds.size() <= EdmConstants::APPID_MAX_SIZE,
        "parameter appIds too large");
    EDMLOGD("CheckAddOrRemoveInstallBundlesParam: "
        "elementName.bundleName %{public}s, elementName.abilityName:%{public}s",
        elementName.GetBundleName().c_str(), elementName.GetAbilityName().c_str());
    int32_t accountId = 0;
    if (hasAccountId) {
        ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_TWO], napi_number),
            "parameter accountId error");
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, accountId, argv[ARR_INDEX_TWO]),
            "parameter accountId parse error");
    } else {
        AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(accountId);
    }
    int32_t policyType = 0;
    InitPolicyType(workName, policyType);
    EDMLOGI("AddOrRemoveInstallBundlesSync::%{public}s policyType = %{public}d", workName.c_str(), policyType);

    auto bundleManagerProxy = BundleManagerProxy::GetBundleManagerProxy();
    if (bundleManagerProxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return nullptr;
    }
    int32_t ret = ERR_OK;
    if (isAdd) {
        ret = bundleManagerProxy->AddBundlesByPolicyType(elementName, appIds, accountId, policyType);
    } else {
        ret = bundleManagerProxy->RemoveBundlesByPolicyType(elementName, appIds, accountId, policyType);
    }
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
    }
    return nullptr;
}

void BundleManagerAddon::InitPolicyType(const std::string &workName, int32_t &policyType)
{
    auto iter = POLICY_TYPE_MAP.find(workName);
    if (iter != POLICY_TYPE_MAP.end()) {
        policyType = iter->second;
    } else {
        EDMLOGI("policy type map get error");
        policyType = static_cast<int32_t>(PolicyType::INVALID_TYPE);
    }
}

void BundleManagerAddon::CreateAppDistributionTypeObject(napi_env env, napi_value value)
{
    napi_value nAppGallery;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(AppDistributionType::APP_GALLERY), &nAppGallery));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "APP_GALLERY", nAppGallery));
    napi_value nEnterprise;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(AppDistributionType::ENTERPRISE), &nEnterprise));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "ENTERPRISE", nEnterprise));
    napi_value nEnterpriseNormal;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(AppDistributionType::ENTERPRISE_NORMAL), &nEnterpriseNormal));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "ENTERPRISE_NORMAL", nEnterpriseNormal));
    napi_value nEnterpriseMdm;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(AppDistributionType::ENTERPRISE_MDM), &nEnterpriseMdm));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "ENTERPRISE_MDM", nEnterpriseMdm));
    napi_value nInternalTesting;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(AppDistributionType::INTERNALTESTING), &nInternalTesting));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "INTERNALTESTING", nInternalTesting));
    napi_value nCrowdTesting;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(AppDistributionType::CROWDTESTING), &nCrowdTesting));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "CROWDTESTING", nCrowdTesting));
}

void BundleManagerAddon::CreateBundleInfoGetFlagObject(napi_env env, napi_value value)
{
    napi_value nGetBundleInfoDefault;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(BundleInfoGetFlag::DEFAULT), &nGetBundleInfoDefault));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "DEFAULT", nGetBundleInfoDefault));
    napi_value nGetBundleInfoWithApplicationInfo;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(BundleInfoGetFlag::WITH_APPLICATION_INFO),
        &nGetBundleInfoWithApplicationInfo));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "WITH_APPLICATION_INFO",
        nGetBundleInfoWithApplicationInfo));
    napi_value nGetBundleInfoWithSignInfo;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(BundleInfoGetFlag::WITH_SIGNATURE_INFO), &nGetBundleInfoWithSignInfo));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "WITH_SIGNATURE_INFO",
        nGetBundleInfoWithSignInfo));
    napi_value nGetBundleInfoWithIconData;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env,
        static_cast<uint32_t>(BundleInfoGetFlag::WITH_APPLICATION_ICON_INFO),
        &nGetBundleInfoWithIconData));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "WITH_APPLICATION_ICON_INFO",
        nGetBundleInfoWithIconData));
}

void BundleManagerAddon::CreateDefaultApplicationTypeObject(napi_env env, napi_value value)
{
    napi_value nBrowser;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(DefaultApplicationType::BROWSER), &nBrowser));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "BROWSER", nBrowser));
    napi_value nImage;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(DefaultApplicationType::IMAGE), &nImage));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "IMAGE", nImage));
    napi_value nAudio;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(DefaultApplicationType::AUDIO), &nAudio));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "AUDIO", nAudio));
    napi_value nVideo;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(DefaultApplicationType::VIDEO), &nVideo));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "VIDEO", nVideo));
    napi_value nPdf;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(DefaultApplicationType::PDF), &nPdf));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "PDF", nPdf));
    napi_value nWord;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(DefaultApplicationType::WORD), &nWord));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "WORD", nWord));
    napi_value nExcel;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(DefaultApplicationType::EXCEL), &nExcel));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "EXCEL", nExcel));
    napi_value nPpt;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(DefaultApplicationType::PPT), &nPpt));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "PPT", nPpt));
    napi_value nEmail;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env,
        static_cast<int32_t>(DefaultApplicationType::EMAIL), &nEmail));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, "EMAIL", nEmail));
}

napi_value BundleManagerAddon::AddInstallationAllowedAppDistributionTypes(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_AddInstallationAllowedAppDistributionTypes called");
    return AddOrRemoveInstallationAllowedAppDistributionTypes(env, info, FuncOperateType::SET);
}

napi_value BundleManagerAddon::RemoveInstallationAllowedAppDistributionTypes(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveAllowedInstallAppDistributionTypes called");
    return AddOrRemoveInstallationAllowedAppDistributionTypes(env, info, FuncOperateType::REMOVE);
}

napi_value BundleManagerAddon::AddOrRemoveInstallationAllowedAppDistributionTypes(napi_env env,
    napi_callback_info info, FuncOperateType operateType)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "AddOrRemoveInstallationAllowedAppDistributionTypes";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::ARRAY_INT32};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    AdapterAddonData adapterAddonData{};
    if (JsObjectToData(env, info, addonMethodSign, &adapterAddonData) == nullptr) {
        return nullptr;
    }
    auto bundleManagerProxy = BundleManagerProxy::GetBundleManagerProxy();
    if (bundleManagerProxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return nullptr;
    }
    int32_t retCode = bundleManagerProxy->AddOrRemoveInstallationAllowedAppDistributionTypes(adapterAddonData.data,
        operateType);
    if (FAILED(retCode)) {
        napi_throw(env, CreateError(env, retCode));
    }
    return nullptr;
}

napi_value BundleManagerAddon::GetInstallationAllowedAppDistributionTypes(napi_env env, napi_callback_info info)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "GetInstallationAllowedAppDistributionTypes";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT_NULL};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    AdapterAddonData adapterAddonData{};
    if (JsObjectToData(env, info, addonMethodSign, &adapterAddonData) == nullptr) {
        return nullptr;
    }
    auto bundleManagerProxy = BundleManagerProxy::GetBundleManagerProxy();
    if (bundleManagerProxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return nullptr;
    }
    std::vector<int32_t> installationAllowedAppDistributionTypes;
    int32_t retCode = bundleManagerProxy->GetInstallationAllowedAppDistributionTypes(adapterAddonData.data,
        installationAllowedAppDistributionTypes);
    if (FAILED(retCode)) {
        napi_throw(env, CreateError(env, retCode));
        return nullptr;
    }
    napi_value result = nullptr;
    NAPI_CALL(env, napi_create_array(env, &result));
    for (size_t i = 0; i < installationAllowedAppDistributionTypes.size(); i++) {
        napi_value allowedType = nullptr;
        NAPI_CALL(env, napi_create_int32(env, installationAllowedAppDistributionTypes[i], &allowedType));
        NAPI_CALL(env, napi_set_element(env, result, i, allowedType));
    }
    return result;
}

napi_value BundleManagerAddon::InstallMarketApps(napi_env env, napi_callback_info info)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "InstallMarketApps";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::ARRAY_STRING};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    AdapterAddonData adapterAddonData{};
    if (JsObjectToData(env, info, addonMethodSign, &adapterAddonData) == nullptr) {
        return nullptr;
    }
    auto bundleManagerProxy = BundleManagerProxy::GetBundleManagerProxy();
    if (bundleManagerProxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return nullptr;
    }
    std::vector<std::string> installMarketApps;
    std::string errMsg;
    int32_t retCode = bundleManagerProxy->InstallMarketApps(adapterAddonData.data,
        installMarketApps, errMsg);
    if (FAILED(retCode)) {
        if (retCode == EdmReturnErrCode::APPLICATION_INSTALL_FAILED) {
            napi_throw(env, CreateError(env, retCode, errMsg));
        } else {
            napi_throw(env, CreateError(env, retCode));
        }
    }
    return nullptr;
}

napi_value BundleManagerAddon::ParseInhouseModuleInfos(napi_env env, napi_value jsModuleInfos,
    std::vector<std::pair<std::string, int32_t>> &modules)
{
    bool isArray = false;
    if (napi_is_array(env, jsModuleInfos, &isArray) != napi_ok || !isArray) {
        EDMLOGE("ParseInhouseModuleInfos moduleInfos is not an array");
        return nullptr;
    }
    uint32_t moduleCount = 0;
    if (napi_get_array_length(env, jsModuleInfos, &moduleCount) != napi_ok ||
        moduleCount > static_cast<uint32_t>(EdmConstants::DEFAULT_LOOP_MAX_SIZE)) {
        EDMLOGE("ParseInhouseModuleInfos moduleInfos length is invalid");
        return nullptr;
    }
    for (uint32_t i = 0; i < moduleCount; ++i) {
        napi_value moduleInfo = nullptr;
        if (napi_get_element(env, jsModuleInfos, i, &moduleInfo) != napi_ok ||
            !MatchValueType(env, moduleInfo, napi_object)) {
            EDMLOGE("ParseInhouseModuleInfos moduleInfos[%{public}u] is not an object", i);
            return nullptr;
        }
        std::string name;
        if (!JsObjectToString(env, moduleInfo, "name", true, name) || name.empty()) {
            EDMLOGE("ParseInhouseModuleInfos moduleInfos[%{public}u] name is missing", i);
            return nullptr;
        }
        int32_t fd = -1;
        if (!JsObjectToInt(env, moduleInfo, "fd", true, fd) || fd < 0) {
            EDMLOGE("ParseInhouseModuleInfos moduleInfos[%{public}u] fd is invalid", i);
            return nullptr;
        }
        modules.emplace_back(name, fd);
    }
    napi_value result = nullptr;
    if (napi_create_int32(env, NAPI_RETURN_ONE, &result) != napi_ok) {
        return nullptr;
    }
    return result;
}

bool BundleManagerAddon::ParseInhouseManifest(napi_env env, napi_value manifest, std::string &jsonString)
{
    // The manifest is a nested object the caller copies from its inhouse publishing platform, and
    // EDM forwards it as text without reading it. The runtime's own JSON.stringify is used so the
    // object reaches the service exactly as written, instead of a field-by-field walk here that
    // would have to be extended every time the downstream adds a manifest field.
    napi_value global = nullptr;
    if (napi_get_global(env, &global) != napi_ok || global == nullptr) {
        EDMLOGE("ParseInhouseManifest get global object failed");
        return false;
    }
    napi_value json = nullptr;
    if (napi_get_named_property(env, global, "JSON", &json) != napi_ok || json == nullptr) {
        EDMLOGE("ParseInhouseManifest get JSON object failed");
        return false;
    }
    napi_value stringify = nullptr;
    if (napi_get_named_property(env, json, "stringify", &stringify) != napi_ok || stringify == nullptr) {
        EDMLOGE("ParseInhouseManifest get JSON stringify failed");
        return false;
    }
    if (!MatchValueType(env, stringify, napi_function)) {
        EDMLOGE("ParseInhouseManifest JSON stringify is not a function");
        return false;
    }
    napi_value stringifyArgs[] = { manifest };
    napi_value text = nullptr;
    if (napi_call_function(env, json, stringify,
        sizeof(stringifyArgs) / sizeof(stringifyArgs[0]), stringifyArgs, &text) != napi_ok || text == nullptr) {
        EDMLOGE("ParseInhouseManifest stringify manifest failed");
        return false;
    }
    return GetStringFromNAPI(env, text, jsonString) && !jsonString.empty();
}

napi_value BundleManagerAddon::ParseInhouseAppInfo(napi_env env, napi_value appInfo,
    AsyncInhouseInstallCallbackInfo *asyncCallbackInfo)
{
    if (!MatchValueType(env, appInfo, napi_object)) {
        EDMLOGE("ParseInhouseAppInfo appInfo is not an object");
        return nullptr;
    }
    napi_value jsManifest = nullptr;
    if (!GetJsProperty(env, appInfo, "manifest", jsManifest) ||
        !MatchValueType(env, jsManifest, napi_object)) {
        EDMLOGE("ParseInhouseAppInfo manifest is missing or not an object");
        return nullptr;
    }
    std::string manifest;
    if (!ParseInhouseManifest(env, jsManifest, manifest)) {
        EDMLOGE("ParseInhouseAppInfo manifest is empty or cannot be converted");
        return nullptr;
    }
    std::vector<std::pair<std::string, int32_t>> modules;
    bool hasModuleInfos = false;
    napi_value jsModuleInfos = nullptr;
    if (GetJsProperty(env, appInfo, "moduleInfos", jsModuleInfos)) {
        napi_valuetype type = napi_undefined;
        if (napi_typeof(env, jsModuleInfos, &type) != napi_ok) {
            EDMLOGE("ParseInhouseAppInfo moduleInfos type check failed");
            return nullptr;
        }
        if (type != napi_undefined && type != napi_null) {
            if (ParseInhouseModuleInfos(env, jsModuleInfos, modules) == nullptr) {
                return nullptr;
            }
            hasModuleInfos = true;
        }
    }
    asyncCallbackInfo->manifest = manifest;
    asyncCallbackInfo->moduleInfos = modules;
    asyncCallbackInfo->hasModuleInfos = hasModuleInfos;
    napi_value result = nullptr;
    if (napi_create_int32(env, NAPI_RETURN_ONE, &result) != napi_ok) {
        return nullptr;
    }
    return result;
}

napi_value BundleManagerAddon::InstallInhouseApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_InstallInhouseApps called");
    size_t argc = ARGS_SIZE_THREE;
    napi_value argv[ARGS_SIZE_THREE] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr));
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, argc >= ARGS_SIZE_TWO, "parameter count error", ErrcodeType::NUMBER);
    auto asyncCallbackInfo = new (std::nothrow) AsyncInhouseInstallCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        return nullptr;
    }
    std::unique_ptr<AsyncInhouseInstallCallbackInfo> callbackPtr{asyncCallbackInfo};
    asyncCallbackInfo->errcodeType = ErrcodeType::NUMBER;
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, ParseUint(env, asyncCallbackInfo->accountId, argv[ARR_INDEX_ONE]),
        "The 1th parameter must be number.", ErrcodeType::NUMBER);
    int32_t currentUserId = 0;
    if (FAILED(AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(currentUserId))) {
        EDMLOGE("InstallInhouseApps: GetOsAccountLocalIdFromProcess failed");
        napi_throw(env, CreateError(env, EdmReturnErrCode::UID_INVALID, ErrcodeType::NUMBER));
        return nullptr;
    }
    // The request never targets another user's space, so a mismatched accountId is rejected rather
    // than quietly retargeted onto the caller's own user.
    if (static_cast<int32_t>(asyncCallbackInfo->accountId) != currentUserId) {
        EDMLOGE("InstallInhouseApps: accountId %{public}d is not the current user %{public}d",
            static_cast<int32_t>(asyncCallbackInfo->accountId), currentUserId);
        napi_throw(env, CreateError(env, EdmReturnErrCode::UID_INVALID, ErrcodeType::NUMBER));
        return nullptr;
    }
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, ParseInhouseAppInfo(env, argv[ARR_INDEX_ZERO], asyncCallbackInfo),
        "The 0th parameter must be object.", ErrcodeType::NUMBER);
    if (argc > ARGS_SIZE_TWO) {
        ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, ParseCallback(env, asyncCallbackInfo->callback,
            argv[ARR_INDEX_TWO]), "The 2th parameter must be function.", ErrcodeType::NUMBER);
    }
    napi_value asyncWorkReturn = HandleAsyncWork(env, asyncCallbackInfo, "NativeInstallInhouseApps",
        NativeInstallInhouseApps, NativeInhouseInstallCallbackComplete);
    callbackPtr.release();
    return asyncWorkReturn;
}

void BundleManagerAddon::NativeInstallInhouseApps(napi_env env, void *data)
{
    if (data == nullptr) {
        EDMLOGE("NativeInstallInhouseApps data is nullptr");
        return;
    }
    AsyncInhouseInstallCallbackInfo *asyncCallbackInfo = static_cast<AsyncInhouseInstallCallbackInfo *>(data);
    auto proxy = BundleManagerProxy::GetBundleManagerProxy();
    if (proxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        asyncCallbackInfo->ret = EdmReturnErrCode::EXECUTE_TIME_OUT;
        return;
    }
    MessageParcel parcel;
    parcel.WriteInterfaceToken(DESCRIPTOR);
    parcel.WriteInt32(static_cast<int32_t>(asyncCallbackInfo->accountId));
    // Written in the exact order InstallInhouseAppsSerializer::GetPolicy reads it.
    parcel.WriteString(asyncCallbackInfo->manifest);
    parcel.WriteInt32(asyncCallbackInfo->hasModuleInfos ? 1 : 0);
    parcel.WriteInt32(static_cast<int32_t>(asyncCallbackInfo->moduleInfos.size()));
    for (const auto &module : asyncCallbackInfo->moduleInfos) {
        parcel.WriteString(module.first);
        parcel.WriteFileDescriptor(module.second);
    }
    asyncCallbackInfo->ret = proxy->InstallInhouseApps(parcel, asyncCallbackInfo->errMessage);
}

void BundleManagerAddon::NativeInhouseInstallCallbackComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncInhouseInstallCallbackInfo *asyncCallbackInfo = static_cast<AsyncInhouseInstallCallbackInfo *>(data);
    napi_value result = nullptr;
    napi_get_null(env, &result);
    napi_value error = nullptr;
    if (asyncCallbackInfo->ret != ERR_OK) {
        EDMLOGE("InstallInhouseApps failed, ret=%{public}d, msg=%{public}s", asyncCallbackInfo->ret,
            asyncCallbackInfo->errMessage.c_str());
        if (asyncCallbackInfo->errMessage.empty()) {
            error = CreateError(env, asyncCallbackInfo->ret, asyncCallbackInfo->errcodeType);
        } else {
            error = CreateErrorByType(env, asyncCallbackInfo->ret, asyncCallbackInfo->errMessage,
                asyncCallbackInfo->errcodeType);
        }
    }
    if (asyncCallbackInfo->callback == nullptr) {
        if (asyncCallbackInfo->ret == ERR_OK) {
            napi_resolve_deferred(env, asyncCallbackInfo->deferred, result);
        } else {
            napi_reject_deferred(env, asyncCallbackInfo->deferred, error);
        }
    } else {
        napi_value callbackValue[ARGS_SIZE_TWO] = {nullptr};
        if (asyncCallbackInfo->ret == ERR_OK) {
            callbackValue[ARR_INDEX_ZERO] = result;
            callbackValue[ARR_INDEX_ONE] = result;
        } else {
            callbackValue[ARR_INDEX_ZERO] = error;
            napi_get_null(env, &callbackValue[ARR_INDEX_ONE]);
        }
        napi_value callback = nullptr;
        napi_value callbackResult = nullptr;
        napi_get_reference_value(env, asyncCallbackInfo->callback, &callback);
        napi_call_function(env, nullptr, callback, ARGS_SIZE_TWO, callbackValue, &callbackResult);
        napi_delete_reference(env, asyncCallbackInfo->callback);
    }
    napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
    delete asyncCallbackInfo;
}

napi_value BundleManagerAddon::GetAllowedInstallBundlesSync(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetAllowedInstallBundles called");
    return GetAllowedOrDisallowedInstallBundlesSync(env, info, "GetAllowedInstallBundles");
}

napi_value BundleManagerAddon::GetDisallowedInstallBundlesSync(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetDisallowedInstallBundles called");
    return GetAllowedOrDisallowedInstallBundlesSync(env, info, "GetDisallowedInstallBundles");
}

napi_value BundleManagerAddon::GetDisallowedUninstallBundlesSync(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetDisallowedUninstallBundles called");
    return GetAllowedOrDisallowedInstallBundlesSync(env, info, "GetDisallowedUninstallBundles");
}

napi_value BundleManagerAddon::GetAllowedOrDisallowedInstallBundlesSync(napi_env env, napi_callback_info info,
    const std::string &workName)
{
    EDMLOGI("NAPI_GetAllowedOrDisallowedInstallBundlesSync called");
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    bool hasAccountId = (argc == ARGS_SIZE_TWO);
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_ONE, "parameter count error");
    bool hasAdmin = false;
    OHOS::AppExecFwk::ElementName elementName;
    ASSERT_AND_THROW_PARAM_ERROR(env, CheckGetPolicyAdminParam(env, argv[ARR_INDEX_ZERO], hasAdmin, elementName),
        "param admin need be null or want");
    EDMLOGD("GetAllowedOrDisallowedInstallBundlesSync: "
        "elementName.bundleName %{public}s, elementName.abilityName:%{public}s",
        elementName.GetBundleName().c_str(), elementName.GetAbilityName().c_str());
    int32_t accountId = 0;
    if (hasAccountId) {
        ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ONE], napi_number),
            "parameter accountId error");
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, accountId, argv[ARR_INDEX_ONE]),
            "parameter accountId parse error");
    } else {
        AccountSA::OsAccountManager::GetOsAccountLocalIdFromProcess(accountId);
    }
    int32_t policyType = 0;
    InitPolicyType(workName, policyType);
    EDMLOGI("GetAllowedOrDisallowedInstallBundlesSync::%{public}s "
        "policyType = %{public}d", workName.c_str(), policyType);

    auto bundleManagerProxy = BundleManagerProxy::GetBundleManagerProxy();
    if (bundleManagerProxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return nullptr;
    }
    std::vector<std::string> appIds;
    int32_t ret = bundleManagerProxy->GetBundlesByPolicyType(
        hasAdmin ? &elementName : nullptr, accountId, appIds, policyType);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        return nullptr;
    }
    napi_value result = nullptr;
    NAPI_CALL(env, napi_create_array(env, &result));
    ConvertStringVectorToJS(env, appIds, result);
    return result;
}

napi_value BundleManagerAddon::GetInstalledBundleList(napi_env env, napi_callback_info info)
{
    EDMLOGI("GetInstalledBundleList called");
    size_t argc = ARGS_SIZE_THREE;
    napi_value argv[ARGS_SIZE_THREE] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    auto asyncCallbackInfo = new (std::nothrow) AsyncBundleInfoCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        return nullptr;
    }
    std::unique_ptr<AsyncBundleInfoCallbackInfo> callbackPtr{asyncCallbackInfo};
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object), "parameter admin error");
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, asyncCallbackInfo->elementName, argv[ARR_INDEX_ZERO]),
        "parameter admin parse error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ONE], napi_number),
        "parameter accountId error");
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, asyncCallbackInfo->userId, argv[ARR_INDEX_ONE]),
        "parameter accountId parse error");
    if (argc >= ARGS_SIZE_THREE) {
        ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARGS_SIZE_TWO], napi_number),
            "parameter bundleInfoGetFlag error");
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseUint(env, asyncCallbackInfo->bundleInfoGetFlag, argv[ARGS_SIZE_TWO]),
            "parameter bundleInfoGetFlag parse error");
    }

    napi_value asyncWorkReturn = HandleAsyncWork(env, asyncCallbackInfo, "NativeGetInstalledBundleList",
        NativeGetInstalledBundleList, NativeGetInstalledBundleListComplete);
    callbackPtr.release();
    return asyncWorkReturn;
}

void BundleManagerAddon::NativeGetInstalledBundleList(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeGetBundlesByPolicyType called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncBundleInfoCallbackInfo *asyncCallbackInfo = static_cast<AsyncBundleInfoCallbackInfo *>(data);
    auto proxy = BundleManagerProxy::GetBundleManagerProxy();
    if (proxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return;
    }
    asyncCallbackInfo->ret = proxy->GetInstalledBundleInfoList(asyncCallbackInfo->elementName,
        asyncCallbackInfo->userId, asyncCallbackInfo->bundleInfoGetFlag, asyncCallbackInfo->bundleInfos);
}

void BundleManagerAddon::NativeGetInstalledBundleListComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    EDMLOGI("NativeGetInstalledBundleListComplete start");
    auto *asyncCallbackInfo = static_cast<AsyncBundleInfoCallbackInfo *>(data);
    if (asyncCallbackInfo->deferred != nullptr) {
        EDMLOGE("asyncCallbackInfo->deferred != nullptr");
        if (asyncCallbackInfo->ret == ERR_OK) {
            napi_value nBundleInfos;
            NAPI_CALL_RETURN_VOID(env, napi_create_array(env, &nBundleInfos));
            ConvertVectorBundleToJs(env, asyncCallbackInfo->bundleInfos, nBundleInfos);
            napi_resolve_deferred(env, asyncCallbackInfo->deferred, nBundleInfos);
        } else {
            napi_reject_deferred(env, asyncCallbackInfo->deferred, CreateError(env, asyncCallbackInfo->ret));
        }
    }
    napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
    delete asyncCallbackInfo;
}

void BundleManagerAddon::ConvertVectorBundleToJs(napi_env env, const std::vector<EdmBundleInfo> &bundleInfos,
    napi_value &result)
{
    if (bundleInfos.size() == 0) {
        EDMLOGI("bundleInfos is null");
        return;
    }
    size_t index = 0;
    for (const auto &item : bundleInfos) {
        napi_value objBundleInfo;
        NAPI_CALL_RETURN_VOID(env, napi_create_object(env, &objBundleInfo));
        ConvertBundleInfo(env, item, objBundleInfo);
        NAPI_CALL_RETURN_VOID(env, napi_set_element(env, result, index, objBundleInfo));
        index++;
    }
}

void BundleManagerAddon::ConvertBundleInfo(napi_env env, const EdmBundleInfo &bundleInfo, napi_value objBundleInfo)
{
    napi_value nName;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, bundleInfo.name.c_str(), NAPI_AUTO_LENGTH, &nName));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, NAME, nName));

    napi_value nVendor;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, bundleInfo.vendor.c_str(), NAPI_AUTO_LENGTH, &nVendor));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, VENDOR, nVendor));

    napi_value nVersionCode;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, bundleInfo.versionCode, &nVersionCode));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, VERSION_CODE, nVersionCode));

    napi_value nVersionName;
    NAPI_CALL_RETURN_VOID(
        env, napi_create_string_utf8(env, bundleInfo.versionName.c_str(), NAPI_AUTO_LENGTH, &nVersionName));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, VERSION_NAME, nVersionName));

    napi_value nMinCompatibleVersionCode;
    NAPI_CALL_RETURN_VOID(
        env, napi_create_int32(env, bundleInfo.minCompatibleVersionCode, &nMinCompatibleVersionCode));
    NAPI_CALL_RETURN_VOID(
        env, napi_set_named_property(env, objBundleInfo, MIN_COMPATIBLE_VERSION_CODE, nMinCompatibleVersionCode));

    napi_value nTargetVersion;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, bundleInfo.targetVersion, &nTargetVersion));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, TARGET_VERSION, nTargetVersion));

    napi_value nAppInfo;
    NAPI_CALL_RETURN_VOID(env, napi_create_object(env, &nAppInfo));
    ConvertApplicationInfo(env, nAppInfo, bundleInfo.applicationInfo);
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, APP_INFO, nAppInfo));

    napi_value nSignatureInfo;
    NAPI_CALL_RETURN_VOID(env, napi_create_object(env, &nSignatureInfo));
    ConvertSignatureInfo(env, bundleInfo.signatureInfo, nSignatureInfo);
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, SIGNATURE_INFO, nSignatureInfo));

    napi_value nInstallTime;
    NAPI_CALL_RETURN_VOID(env, napi_create_int64(env, bundleInfo.installTime, &nInstallTime));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, INSTALL_TIME, nInstallTime));

    napi_value nFirstInstallTime;
    NAPI_CALL_RETURN_VOID(env, napi_create_int64(env, bundleInfo.firstInstallTime, &nFirstInstallTime));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, FIRST_INSTALL_TIME, nFirstInstallTime));

    napi_value nUpdateTime;
    NAPI_CALL_RETURN_VOID(env, napi_create_int64(env, bundleInfo.updateTime, &nUpdateTime));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, UPDATE_TIME, nUpdateTime));

    napi_value nAppIndex;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, bundleInfo.appIndex, &nAppIndex));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objBundleInfo, APP_INDEX, nAppIndex));
}

void BundleManagerAddon::ConvertSignatureInfo(napi_env env, const EdmSignatureInfo &signatureInfo, napi_value value)
{
    napi_value nAppId;
    NAPI_CALL_RETURN_VOID(
        env, napi_create_string_utf8(env, signatureInfo.appId.c_str(), NAPI_AUTO_LENGTH, &nAppId));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, APP_ID, nAppId));

    napi_value nFingerprint;
    NAPI_CALL_RETURN_VOID(
        env, napi_create_string_utf8(env, signatureInfo.fingerprint.c_str(), NAPI_AUTO_LENGTH, &nFingerprint));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, FINGERPRINT, nFingerprint));

    napi_value nAppIdentifier;
    NAPI_CALL_RETURN_VOID(
        env, napi_create_string_utf8(env, signatureInfo.appIdentifier.c_str(), NAPI_AUTO_LENGTH, &nAppIdentifier));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, APP_IDENTIFIER, nAppIdentifier));

    napi_value nCertificate;
    NAPI_CALL_RETURN_VOID(
        env, napi_create_string_utf8(env, signatureInfo.certificate.c_str(), NAPI_AUTO_LENGTH, &nCertificate));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, value, CERTIFICATE, nCertificate));
}

void BundleManagerAddon::ConvertApplicationInfo(napi_env env, napi_value objAppInfo, const EdmApplicationInfo &appInfo)
{
    napi_value nName;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, appInfo.name.c_str(), NAPI_AUTO_LENGTH, &nName));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, NAME, nName));
    EDMLOGD("ConvertApplicationInfo name=%{public}s", appInfo.name.c_str());

    napi_value nDescription;
    NAPI_CALL_RETURN_VOID(
        env, napi_create_string_utf8(env, appInfo.description.c_str(), NAPI_AUTO_LENGTH, &nDescription));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, DESCRIPTION, nDescription));

    napi_value nDescriptionId;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, appInfo.descriptionId, &nDescriptionId));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, DESCRIPTION_ID, nDescriptionId));

    napi_value nEnabled;
    NAPI_CALL_RETURN_VOID(env, napi_get_boolean(env, appInfo.enabled, &nEnabled));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, ENABLED, nEnabled));

    napi_value nLabel;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, appInfo.label.c_str(), NAPI_AUTO_LENGTH, &nLabel));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, LABEL, nLabel));

    napi_value nLabelId;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, appInfo.labelId, &nLabelId));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, LABEL_ID, nLabelId));

    napi_value nIcon;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, appInfo.icon.c_str(), NAPI_AUTO_LENGTH, &nIcon));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, ICON, nIcon));

    napi_value nIconId;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, appInfo.iconId, &nIconId));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, ICON_ID, nIconId));

    napi_value nIconData;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, appInfo.iconData.c_str(), NAPI_AUTO_LENGTH, &nIconData));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, ICON_DATA, nIconData));

    napi_value nProcess;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, appInfo.process.c_str(), NAPI_AUTO_LENGTH, &nProcess));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, PROCESS, nProcess));

    napi_value nCodePath;
    NAPI_CALL_RETURN_VOID(
        env, napi_create_string_utf8(env, appInfo.codePath.c_str(), NAPI_AUTO_LENGTH, &nCodePath));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, CODE_PATH, nCodePath));

    napi_value nRemovable;
    NAPI_CALL_RETURN_VOID(env, napi_get_boolean(env, appInfo.removable, &nRemovable));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, REMOVABLE, nRemovable));

    napi_value nAccessTokenId;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, appInfo.accessTokenId, &nAccessTokenId));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, ACCESS_TOKEN_ID, nAccessTokenId));

    napi_value nUid;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, appInfo.uid, &nUid));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, UID, nUid));

    napi_value nAppUid;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, appInfo.appUid, &nAppUid));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, APP_UID, nAppUid));

    napi_value nIconResource;
    NAPI_CALL_RETURN_VOID(env, napi_create_object(env, &nIconResource));
    ConvertResource(env, appInfo.iconResource, nIconResource);
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, ICON_RESOURCE, nIconResource));

    napi_value nLabelResource;
    NAPI_CALL_RETURN_VOID(env, napi_create_object(env, &nLabelResource));
    ConvertResource(env, appInfo.labelResource, nLabelResource);
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, LABEL_RESOURCE, nLabelResource));

    napi_value nDescriptionResource;
    NAPI_CALL_RETURN_VOID(env, napi_create_object(env, &nDescriptionResource));
    ConvertResource(env, appInfo.descriptionResource, nDescriptionResource);
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, DESCRIPTION_RESOURCE, nDescriptionResource));

    napi_value nAppDistributionType;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, appInfo.appDistributionType.c_str(), NAPI_AUTO_LENGTH,
        &nAppDistributionType));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, APP_DISTRIBUTION_TYPE, nAppDistributionType));

    napi_value nAppProvisionType;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, appInfo.appProvisionType.c_str(), NAPI_AUTO_LENGTH,
        &nAppProvisionType));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, APP_PROVISION_TYPE, nAppProvisionType));

    napi_value nIsSystemApp;
    NAPI_CALL_RETURN_VOID(env, napi_get_boolean(env, appInfo.isSystemApp, &nIsSystemApp));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, SYSTEM_APP, nIsSystemApp));

    napi_value ndataUnclearable;
    NAPI_CALL_RETURN_VOID(env, napi_get_boolean(env, !appInfo.userDataClearable, &ndataUnclearable));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, DATA_UNCLEARABLE, ndataUnclearable));

    std::string externalNativeLibraryPath = "";
    if (!appInfo.nativeLibraryPath.empty()) {
        externalNativeLibraryPath = CONTEXT_DATA_STORAGE_BUNDLE + appInfo.nativeLibraryPath;
    }
    napi_value nativeLibraryPath;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, externalNativeLibraryPath.c_str(), NAPI_AUTO_LENGTH,
        &nativeLibraryPath));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, NATIVE_LIBRARY_PATH, nativeLibraryPath));

    napi_value nAppIndex;
    NAPI_CALL_RETURN_VOID(env, napi_create_int32(env, appInfo.appIndex, &nAppIndex));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, APP_INDEX, nAppIndex));

    napi_value nInstallSource;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, appInfo.installSource.c_str(), NAPI_AUTO_LENGTH,
        &nInstallSource));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, INSTALL_SOURCE, nInstallSource));

    napi_value nReleaseType;
    NAPI_CALL_RETURN_VOID(env, napi_create_string_utf8(env, appInfo.apiReleaseType.c_str(), NAPI_AUTO_LENGTH,
        &nReleaseType));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, RELEASE_TYPE, nReleaseType));

    napi_value nDebug;
    NAPI_CALL_RETURN_VOID(env, napi_get_boolean(env, appInfo.debug, &nDebug));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objAppInfo, DEBUG, nDebug));
}

void BundleManagerAddon::ConvertResource(napi_env env, const EdmResource &resource, napi_value objResource)
{
    napi_value nBundleName;
    NAPI_CALL_RETURN_VOID(
        env, napi_create_string_utf8(env, resource.bundleName.c_str(), NAPI_AUTO_LENGTH, &nBundleName));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objResource, BUNDLE_NAME, nBundleName));

    napi_value nModuleName;
    NAPI_CALL_RETURN_VOID(
        env, napi_create_string_utf8(env, resource.moduleName.c_str(), NAPI_AUTO_LENGTH, &nModuleName));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objResource, MODULE_NAME, nModuleName));

    napi_value nId;
    NAPI_CALL_RETURN_VOID(env, napi_create_uint32(env, resource.id, &nId));
    NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, objResource, ID, nId));
}

napi_value BundleManagerAddon::GetInstalledBundleStorageStats(napi_env env, napi_callback_info info)
{
    EDMLOGI("GetInstalledBundleStorageStats called");
    size_t argc = ARGS_SIZE_THREE;
    napi_value argv[ARGS_SIZE_THREE] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    auto asyncCallbackInfo = new (std::nothrow) AsyncBundleStorageStatsCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        return nullptr;
    }
    std::unique_ptr<AsyncBundleStorageStatsCallbackInfo> callbackPtr{asyncCallbackInfo};
    ASSERT_AND_THROW_PARAM_ERROR_AFTER_API24(env, argc >= ARGS_SIZE_THREE, "parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR_AFTER_API24(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object),
        "parameter admin error");
    ASSERT_AND_THROW_PARAM_ERROR_AFTER_API24(env, ParseElementName(env, asyncCallbackInfo->elementName,
        argv[ARR_INDEX_ZERO]), "parameter admin parse error");
    ASSERT_AND_THROW_PARAM_ERROR_AFTER_API24(env, MatchValueType(env, argv[ARR_INDEX_ONE], napi_object),
        "parameter bundleNames error");
    ASSERT_AND_THROW_PARAM_ERROR_AFTER_API24(env, ParseStringArray(env, asyncCallbackInfo->bundles,
        argv[ARR_INDEX_ONE]), "parameter bundleNames parse error");
    ASSERT_AND_THROW_PARAM_ERROR_AFTER_API24(env, MatchValueType(env, argv[ARR_INDEX_TWO], napi_number),
        "parameter userId error");
    ASSERT_AND_THROW_PARAM_ERROR_AFTER_API24(env, ParseInt(env, asyncCallbackInfo->userId, argv[ARR_INDEX_TWO]),
        "parameter userId parse error");

    napi_value asyncWorkReturn = HandleAsyncWork(env, asyncCallbackInfo, "NativeGetInstalledBundleStorageStats",
        NativeGetInstalledBundleStorageStats, NativeGetInstalledBundleStorageStatsComplete);
    callbackPtr.release();
    return asyncWorkReturn;
}

void BundleManagerAddon::NativeGetInstalledBundleStorageStats(napi_env env, void *data)
{
    EDMLOGI("NAPI_NativeGetInstalledBundleStorageStats called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncBundleStorageStatsCallbackInfo *asyncCallbackInfo = static_cast<AsyncBundleStorageStatsCallbackInfo *>(data);
    auto proxy = BundleManagerProxy::GetBundleManagerProxy();
    if (proxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        return;
    }
    asyncCallbackInfo->ret = proxy->GetInstalledBundleStorageStatsList(asyncCallbackInfo->elementName,
        asyncCallbackInfo->bundles, asyncCallbackInfo->userId, asyncCallbackInfo->bundleStorageStats);
}

void BundleManagerAddon::NativeGetInstalledBundleStorageStatsComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    EDMLOGI("NativeGetInstalledBundleStorageStatsComplete start");
    auto *asyncCallbackInfo = static_cast<AsyncBundleStorageStatsCallbackInfo *>(data);
    if (asyncCallbackInfo->deferred != nullptr) {
        EDMLOGE("asyncCallbackInfo->deferred != nullptr");
        if (asyncCallbackInfo->ret == ERR_OK) {
            napi_value nBundleStorageStats;
            NAPI_CALL_RETURN_VOID(env, napi_create_array(env, &nBundleStorageStats));
            ConvertBundleStorageStatsToJs(env, asyncCallbackInfo->bundleStorageStats, nBundleStorageStats);
            napi_resolve_deferred(env, asyncCallbackInfo->deferred, nBundleStorageStats);
        } else {
            napi_reject_deferred(env, asyncCallbackInfo->deferred,
                CreateError(env, asyncCallbackInfo->ret, ErrcodeType::NUMBER));
        }
    }
    napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
    delete asyncCallbackInfo;
}

void BundleManagerAddon::ConvertBundleStorageStatsToJs(napi_env env,
    const std::vector<BundleStorageInfo> &bundleStorageStats, napi_value &result)
{
    if (bundleStorageStats.size() == 0) {
        EDMLOGI("bundleStorageStats is null");
        return;
    }
    size_t idx = 0;
    for (const auto &item : bundleStorageStats) {
        napi_value obj = nullptr;
        NAPI_CALL_RETURN_VOID(env, napi_create_object(env, &obj));
        napi_value nBundleName;
        NAPI_CALL_RETURN_VOID(env,
            napi_create_string_utf8(env, item.bundleName.c_str(), NAPI_AUTO_LENGTH, &nBundleName));
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, obj, BUNDLE_NAME, nBundleName));
        napi_value nappSize;
        NAPI_CALL_RETURN_VOID(env, napi_create_int64(env, item.appSize, &nappSize));
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, obj, APP_SIZE, nappSize));
        napi_value ndataSize;
        NAPI_CALL_RETURN_VOID(env, napi_create_int64(env, item.dataSize, &ndataSize));
        NAPI_CALL_RETURN_VOID(env, napi_set_named_property(env, obj, DATA_SIZE, ndataSize));

        napi_set_element(env, result, idx, obj);
        idx++;
    }
}

napi_value BundleManagerAddon::SetDefaultApplication(napi_env env, napi_callback_info info)
{
    EDMLOGI("BundleManagerAddon::SetDefaultApplication called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "setDefaultApplication";
    addonMethodSign.argsType = {EdmAddonCommonType::INT32, EdmAddonCommonType::STRING,
        EdmAddonCommonType::STRING, EdmAddonCommonType::INT32};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    if (JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData) == nullptr) {
        return nullptr;
    }
    auto bundleManagerProxy = BundleManagerProxy::GetBundleManagerProxy();
    if (bundleManagerProxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, addonMethodSign.errcodeType));
        return nullptr;
    }
    int32_t retCode = bundleManagerProxy->SetDefaultApplication(adapterAddonData.data);
    if (FAILED(retCode)) {
        napi_throw(env, CreateError(env, retCode, addonMethodSign.errcodeType));
        EDMLOGE("BundleManagerAddon::SetDefaultApplication failed!");
    }
    return nullptr;
}

napi_value BundleManagerAddon::InstallExistedApp(napi_env env, napi_callback_info info)
{
    EDMLOGI("BundleManagerAddon::InstallExistedApp called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "InstallExistedApp";
    addonMethodSign.argsType = {EdmAddonCommonType::STRING, EdmAddonCommonType::USERID};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    addonMethodSign.isAsync = true;
    return AddonMethodAdapterNew(env, info, addonMethodSign, NativeInstallExistedApp,
        NativeVoidCallbackComplete);
}

void BundleManagerAddon::NativeInstallExistedApp(napi_env env, void *data)
{
    EDMLOGI("BundleManagerAddon::NativeInstallExistedApp called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo = static_cast<AdapterAddonData *>(data);
    auto bundleManagerProxy = BundleManagerProxy::GetBundleManagerProxy();
    if (bundleManagerProxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        asyncCallbackInfo->ret = EdmReturnErrCode::EXECUTE_TIME_OUT;
        return;
    }
    asyncCallbackInfo->ret = bundleManagerProxy->InstallExisted(asyncCallbackInfo->data);
    if (FAILED(asyncCallbackInfo->ret)) {
        EDMLOGE("BundleManagerAddon::InstallExistedApp failed!");
    }
}

napi_value BundleManagerAddon::GetDefaultApplicationBundleName(napi_env env, napi_callback_info info)
{
    EDMLOGI("BundleManagerAddon::GetDefaultApplicationBundleName called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "getDefaultApplicationBundleName";
    addonMethodSign.argsType = {EdmAddonCommonType::INT32, EdmAddonCommonType::INT32};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    if (JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData) == nullptr) {
        return nullptr;
    }
    auto bundleManagerProxy = BundleManagerProxy::GetBundleManagerProxy();
    if (bundleManagerProxy == nullptr) {
        EDMLOGE("can not get BundleManagerProxy");
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, addonMethodSign.errcodeType));
        return nullptr;
    }
    std::string bundleName;
    int32_t retCode = bundleManagerProxy->GetDefaultApplicationBundleName(adapterAddonData.data, bundleName);
    if (FAILED(retCode)) {
        napi_throw(env, CreateError(env, retCode, addonMethodSign.errcodeType));
        return nullptr;
    }
    napi_value result = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, bundleName.c_str(), NAPI_AUTO_LENGTH, &result));
    return result;
}

static napi_module g_bundleManagerModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = BundleManagerAddon::Init,
    .nm_modname = "enterprise.bundleManager",
    .nm_priv = ((void *)0),
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void BundleManagerRegister()
{
    napi_module_register(&g_bundleManagerModule);
}