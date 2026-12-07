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
#include "account_manager_addon.h"
#ifdef OS_ACCOUNT_EDM_ENABLE
#include "account_info.h"
#include "os_account_info.h"
#include "domain_account_common.h"
#include "ohos_account_kits.h"
#endif
#include "edm_log.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "napi_edm_adapter.h"
#include "override_interface_name.h"
#include "want.h"
#include "napi_common_want.h"

using namespace OHOS::EDM;

napi_value AccountManagerAddon::Init(napi_env env, napi_value exports)
{
    napi_property_descriptor property[] = {
        DECLARE_NAPI_FUNCTION("disallowAddLocalAccount", DisallowAddLocalAccount),
        DECLARE_NAPI_FUNCTION("disallowAddOsAccountByUser", DisallowAddOsAccountByUser),
        DECLARE_NAPI_FUNCTION("isAddOsAccountByUserDisallowed", IsAddOsAccountByUserDisallowed),
        DECLARE_NAPI_FUNCTION("addOsAccount", AddOsAccount),
        DECLARE_NAPI_FUNCTION("disallowOsAccountAddition", DisallowAddOsAccount),
        DECLARE_NAPI_FUNCTION("isOsAccountAdditionDisallowed", IsAddOsAccountDisallowed),
        DECLARE_NAPI_FUNCTION("addOsAccountAsync", AddOsAccountAsync),
        DECLARE_NAPI_FUNCTION(OverrideInterfaceName::AccountManager::SET_DOMAIN_ACCOUNT_POLICY, SetDomainAccountPolicy),
        DECLARE_NAPI_FUNCTION("getDomainAccountPolicy", GetDomainAccountPolicy),
        DECLARE_NAPI_FUNCTION("createNormalOsAccount", CreateNormalOsAccount),
        DECLARE_NAPI_FUNCTION("removeOsAccount", RemoveOsAccount),
        DECLARE_NAPI_FUNCTION("activateOsAccount", ActivateOsAccount),
        DECLARE_NAPI_FUNCTION("connectAppServiceExtensionAbilityByOsAccount",
            ConnectionAppServiceExtensionAbilityByOsAccount),
        DECLARE_NAPI_FUNCTION("disconnectAppServiceExtensionAbility", DisconnectionAppServiceExtensionAbility),
    };
    NAPI_CALL(env, napi_define_properties(env, exports, sizeof(property) / sizeof(property[0]), property));
    return exports;
}

napi_value AccountManagerAddon::DisallowAddLocalAccount(napi_env env, napi_callback_info info)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "DisallowAddLocalAccount";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::BOOLEAN};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    return AddonMethodAdapter(env, info, addonMethodSign, NativeDisallowAddLocalAccount, NativeVoidCallbackComplete);
}

napi_value AccountManagerAddon::DisallowAddOsAccountByUser(napi_env env, napi_callback_info info)
{
    auto convertUserId2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        int32_t userId = 0;
        bool isUint = ParseInt(env, userId, argv);
        if (!isUint) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        std::vector<std::string> key {std::to_string(userId)};
        data.WriteStringVector(key);
        return ERR_OK;
    };
    auto convertBool2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        bool isDisallow = false;
        bool isBool = ParseBool(env, isDisallow, argv);
        if (!isBool) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        std::vector<std::string> value {isDisallow ? "true" : "false"};
        data.WriteStringVector(value);
        return ERR_OK;
    };

    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "DisallowAddOsAccountByUser";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::INT32, EdmAddonCommonType::BOOLEAN};
    addonMethodSign.argsConvert = {nullptr, convertUserId2Data, convertBool2Data};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    int32_t ret = AccountManagerProxy::GetAccountManagerProxy()->DisallowAddOsAccountByUser(adapterAddonData.data);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("NAPI_DisallowAddOsAccountByUser failed!");
    }
    return nullptr;
}

napi_value AccountManagerAddon::IsAddOsAccountByUserDisallowed(napi_env env, napi_callback_info info)
{
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "IsAddOsAccountByUserDisallowed";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT_NULL, EdmAddonCommonType::INT32};
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    int32_t ret = AccountManagerProxy::GetAccountManagerProxy()->IsAddOsAccountByUserDisallowed(adapterAddonData.data,
        adapterAddonData.boolRet);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        return nullptr;
    }
    napi_value res = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, adapterAddonData.boolRet, &res));
    return res;
}

napi_value AccountManagerAddon::AddOsAccount(napi_env env, napi_callback_info info)
{
#ifdef OS_ACCOUNT_EDM_ENABLE
    EDMLOGI("NAPI_AddOsAccount called");
    auto asyncCallbackInfo = new (std::nothrow) AsyncAddOsAccountCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        return nullptr;
    }
    std::unique_ptr<AsyncAddOsAccountCallbackInfo> callbackPtr{asyncCallbackInfo};
    napi_value checkRet = AddOsAccountCommon(env, info, asyncCallbackInfo);
    int32_t errCode = -1;
    NAPI_CALL(env, napi_get_value_int32(env, checkRet, &errCode));
    if (checkRet == nullptr || errCode != ERR_OK) {
        return nullptr;
    }
    auto accountManagerProxy = AccountManagerProxy::GetAccountManagerProxy();
    if (accountManagerProxy == nullptr) {
        EDMLOGE("can not get AccountManagerProxy");
        return nullptr;
    }
    OHOS::AccountSA::OsAccountInfo accountInfo;
    int32_t ret = accountManagerProxy->AddOsAccount(asyncCallbackInfo->elementName, asyncCallbackInfo->name,
        asyncCallbackInfo->type, accountInfo);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        return nullptr;
    }
    return ConvertOsAccountInfoToJs(env, accountInfo);
#else
    EDMLOGW("AccountManagerAddon::AddOsAccount Unsupported Capabilities.");
    napi_throw(env, CreateError(env, EdmReturnErrCode::INTERFACE_UNSUPPORTED));
    return nullptr;
#endif
}

void AccountManagerAddon::NativeDisallowAddLocalAccount(napi_env env, void *data)
{
    EDMLOGI("NativeDisallowAddLocalAccount called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo =
        static_cast<AdapterAddonData *>(data);
    auto accountManagerProxy = AccountManagerProxy::GetAccountManagerProxy();
    if (accountManagerProxy == nullptr) {
        EDMLOGE("can not get AccountManagerProxy");
        return;
    }
    asyncCallbackInfo->ret = accountManagerProxy->DisallowAddLocalAccount(asyncCallbackInfo->data);
}

#ifdef OS_ACCOUNT_EDM_ENABLE
napi_value AccountManagerAddon::AddOsAccountCommon(napi_env env, napi_callback_info info,
    AsyncAddOsAccountCallbackInfo* callbackInfo)
{
    size_t argc = ARGS_SIZE_THREE;
    napi_value argv[ARGS_SIZE_THREE] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_THREE, "parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object), "parameter admin error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ONE], napi_string), "parameter name error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_TWO], napi_number), "parameter type error");
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, callbackInfo->elementName, argv[ARR_INDEX_ZERO]),
        "parameter admin parse error");
    EDMLOGD("AddOsAccountCommon: callbackInfo->elementName.bundleName %{public}s, callbackInfo->abilityName:%{public}s",
        callbackInfo->elementName.GetBundleName().c_str(), callbackInfo->elementName.GetAbilityName().c_str());
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseString(env, callbackInfo->name, argv[ARR_INDEX_ONE]),
        "parameter name parse error");
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, callbackInfo->type, argv[ARR_INDEX_TWO]),
        "parameter type parse error");
    ASSERT_AND_THROW_PARAM_ERROR(env, !callbackInfo->name.empty(), "parameter name is empty");
    ASSERT_AND_THROW_PARAM_ERROR(env, CheckOsAccountType(callbackInfo->type), "parameter type unknown");

    napi_value ret;
    NAPI_CALL(env, napi_create_int32(env, ERR_OK, &ret));
    return ret;
}

bool AccountManagerAddon::CheckOsAccountType(int32_t type)
{
    if (type >= static_cast<int32_t>(OHOS::AccountSA::OsAccountType::ADMIN)
        && type < static_cast<int32_t>(OHOS::AccountSA::OsAccountType::END)) {
        return true;
    }
    return false;
}

napi_value AccountManagerAddon::ConvertOsAccountInfoToJs(napi_env env, OHOS::AccountSA::OsAccountInfo &info)
{
    napi_value result = nullptr;
    NAPI_CALL(env, napi_create_object(env, &result));

    // localId
    napi_value idToJs = nullptr;
    NAPI_CALL(env, napi_create_int32(env, info.GetLocalId(), &idToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "localId", idToJs));

    // localName
    napi_value nameToJs = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, info.GetLocalName().c_str(), NAPI_AUTO_LENGTH, &nameToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "localName", nameToJs));

    // type
    napi_value typeToJsObj = nullptr;
    NAPI_CALL(env, napi_create_int32(env, static_cast<int>(info.GetType()), &typeToJsObj));
    NAPI_CALL(env, napi_set_named_property(env, result, "type", typeToJsObj));

    // constraints
    napi_value constraintsToJs = nullptr;
    NAPI_CALL(env, napi_create_array(env, &constraintsToJs));
    MakeArrayToJs(env, info.GetConstraints(), constraintsToJs);
    NAPI_CALL(env, napi_set_named_property(env, result, "constraints", constraintsToJs));

    // isVerified
    napi_value isVerifiedToJs = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, info.GetIsVerified(), &isVerifiedToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "isVerified", isVerifiedToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "isUnlocked", isVerifiedToJs));

    // photo
    napi_value photoToJs = nullptr;
    NAPI_CALL(env, napi_create_string_utf8(env, info.GetPhoto().c_str(), NAPI_AUTO_LENGTH, &photoToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "photo", photoToJs));

    // createTime
    napi_value createTimeToJs = nullptr;
    NAPI_CALL(env, napi_create_int64(env, info.GetCreateTime(), &createTimeToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "createTime", createTimeToJs));

    // lastLoginTime
    napi_value lastLoginTimeToJs = nullptr;
    NAPI_CALL(env, napi_create_int64(env, info.GetLastLoginTime(), &lastLoginTimeToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "lastLoginTime", lastLoginTimeToJs));

    // serialNumber
    napi_value serialNumberToJs = nullptr;
    NAPI_CALL(env, napi_create_int64(env, info.GetSerialNumber(), &serialNumberToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "serialNumber", serialNumberToJs));

    // isActived
    napi_value isActivedToJs = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, info.GetIsActived(), &isActivedToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "isActived", isActivedToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "isActivated", isActivedToJs));

    // isCreateCompleted
    napi_value isCreateCompletedToJs = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, info.GetIsCreateCompleted(), &isCreateCompletedToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "isCreateCompleted", isCreateCompletedToJs));

    // distributedInfo: distributedAccount.DistributedInfo
    napi_value dbInfoToJs = nullptr;
    NAPI_CALL(env, napi_get_undefined(env, &dbInfoToJs));
    NAPI_CALL(env, napi_set_named_property(env, result, "distributedInfo", dbInfoToJs));

    // domainInfo: domainInfo.DomainAccountInfo
    OHOS::AccountSA::DomainAccountInfo domainInfo;
    info.GetDomainInfo(domainInfo);
    CreateJsDomainInfo(env, domainInfo, dbInfoToJs);
    NAPI_CALL(env, napi_set_named_property(env, result, "domainInfo", dbInfoToJs));

    return result;
}

napi_value AccountManagerAddon::MakeArrayToJs(napi_env env, const std::vector<std::string> &constraints,
    napi_value jsArray)
{
    uint32_t index = 0;
    for (const auto &item : constraints) {
        napi_value constraint = nullptr;
        NAPI_CALL(env, napi_create_string_utf8(env, item.c_str(), NAPI_AUTO_LENGTH, &constraint));
        NAPI_CALL(env, napi_set_element(env, jsArray, index, constraint));
        index++;
    }
    return jsArray;
}

napi_value AccountManagerAddon::CreateJsDomainInfo(napi_env env, const OHOS::AccountSA::DomainAccountInfo &info,
    napi_value &result)
{
    napi_create_object(env, &result);
    napi_value value = nullptr;
    // domain
    NAPI_CALL(env, napi_create_string_utf8(env, info.domain_.c_str(), info.domain_.size(), &value));
    NAPI_CALL(env, napi_set_named_property(env, result, "domain", value));

    // domain accountName
    NAPI_CALL(env, napi_create_string_utf8(env, info.accountName_.c_str(), info.accountName_.size(), &value));
    NAPI_CALL(env, napi_set_named_property(env, result, "accountName", value));

    // domain accountId
    NAPI_CALL(env, napi_create_string_utf8(env, info.accountId_.c_str(), info.accountId_.size(), &value));
    NAPI_CALL(env, napi_set_named_property(env, result, "accountId", value));

    // domain isAuthenticated
    if ((info.status_ == OHOS::AccountSA::DomainAccountStatus::LOGOUT) ||
        (info.status_ >= OHOS::AccountSA::DomainAccountStatus::LOG_END)) {
        NAPI_CALL(env, napi_get_boolean(env, false, &value));
    } else {
        NAPI_CALL(env, napi_get_boolean(env, true, &value));
    }
    NAPI_CALL(env, napi_set_named_property(env, result, "isAuthenticated", value));
    return result;
}
#endif

napi_value AccountManagerAddon::DisallowAddOsAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_DisallowAddOsAccount called");
    size_t argc = ARGS_SIZE_THREE;
    napi_value argv[ARGS_SIZE_THREE] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    bool hasAccountId = (argc == ARGS_SIZE_THREE);
    ASSERT_AND_THROW_PARAM_ERROR(env, argc >= ARGS_SIZE_TWO, "parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object), "parameter admin error");
    ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ONE], napi_boolean),
        "parameter disallow error");
    OHOS::AppExecFwk::ElementName elementName;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseElementName(env, elementName, argv[ARR_INDEX_ZERO]),
        "parameter admin parse error");
    bool disallow;
    ASSERT_AND_THROW_PARAM_ERROR(env, ParseBool(env, disallow, argv[ARR_INDEX_ONE]), "parameter disallow parse error");

    int32_t accountId = 0;
    if (hasAccountId) {
        ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_TWO], napi_number),
            "parameter accountId error");
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, accountId, argv[ARR_INDEX_TWO]),
            "parameter accountId parse error");
    }

    auto accountManagerProxy = AccountManagerProxy::GetAccountManagerProxy();
    if (accountManagerProxy == nullptr) {
        EDMLOGE("can not get AccountManagerProxy");
        return nullptr;
    }
    int32_t ret = ERR_OK;
    if (hasAccountId) {
        ret = accountManagerProxy->DisallowAddOsAccountByUser(elementName, accountId, disallow);
    } else {
        ret = accountManagerProxy->DisallowAddLocalAccount(elementName, disallow);
    }
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("NAPI_DisallowAddOsAccount failed!");
    }
    return nullptr;
}

napi_value AccountManagerAddon::IsAddOsAccountDisallowed(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_IsAddOsAccountDisallowed called");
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

    bool isDisabled = false;
    int32_t ret = ERR_OK;
    if (hasAccountId) {
        ASSERT_AND_THROW_PARAM_ERROR(env, MatchValueType(env, argv[ARR_INDEX_ONE], napi_number),
            "parameter accountId error");
        int32_t accountId;
        ASSERT_AND_THROW_PARAM_ERROR(env, ParseInt(env, accountId, argv[ARR_INDEX_ONE]),
            "parameter accountId parse error");
        if (hasAdmin) {
            ret = AccountManagerProxy::GetAccountManagerProxy()->IsAddOsAccountByUserDisallowed(&elementName,
                accountId, isDisabled);
        } else {
            ret = AccountManagerProxy::GetAccountManagerProxy()->IsAddOsAccountByUserDisallowed(nullptr,
                accountId, isDisabled);
        }
    } else {
        if (hasAdmin) {
            ret = AccountManagerProxy::GetAccountManagerProxy()->IsAddLocalAccountDisallowed(&elementName, isDisabled);
        } else {
            ret = AccountManagerProxy::GetAccountManagerProxy()->IsAddLocalAccountDisallowed(nullptr, isDisabled);
        }
    }
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        return nullptr;
    }
    napi_value result = nullptr;
    NAPI_CALL(env, napi_get_boolean(env, isDisabled, &result));
    return result;
}

napi_value AccountManagerAddon::AddOsAccountAsync(napi_env env, napi_callback_info info)
{
#ifdef OS_ACCOUNT_EDM_ENABLE
    EDMLOGI("NAPI_AddOsAccountAsync called");
    auto asyncCallbackInfo = new (std::nothrow) AsyncAddOsAccountCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        return nullptr;
    }
    std::unique_ptr<AsyncAddOsAccountCallbackInfo> callbackPtr{asyncCallbackInfo};
    napi_value checkRet = AddOsAccountCommon(env, info, asyncCallbackInfo);
    int32_t errCode = -1;
    NAPI_CALL(env, napi_get_value_int32(env, checkRet, &errCode));
    if (checkRet == nullptr || errCode != ERR_OK) {
        return nullptr;
    }
    napi_value asyncWorkReturn = HandleAsyncWork(env, asyncCallbackInfo, "AddOsAccountAsync",
        NativeAddOsAccount, NativeAddOsAccountCallbackComplete);
    callbackPtr.release();
    return asyncWorkReturn;
#else
    EDMLOGW("AccountManagerAddon::AddOsAccountAsync Unsupported Capabilities.");
    napi_throw(env, CreateError(env, EdmReturnErrCode::INTERFACE_UNSUPPORTED));
    return nullptr;
#endif
}

#ifdef OS_ACCOUNT_EDM_ENABLE
void AccountManagerAddon::NativeAddOsAccount(napi_env env, void *data)
{
    EDMLOGI("NativeAddOsAccount called");
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncAddOsAccountCallbackInfo *asyncCallbackInfo =
        static_cast<AsyncAddOsAccountCallbackInfo *>(data);
    auto accountManagerProxy = AccountManagerProxy::GetAccountManagerProxy();
    if (accountManagerProxy == nullptr) {
        EDMLOGE("can not get AccountManagerProxy");
        return;
    }
    asyncCallbackInfo->ret = accountManagerProxy->AddOsAccount(asyncCallbackInfo->elementName,
        asyncCallbackInfo->name, asyncCallbackInfo->type, asyncCallbackInfo->accountInfo);
}

void AccountManagerAddon::NativeAddOsAccountCallbackComplete(napi_env env, napi_status status, void *data)
{
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    auto *asyncCallbackInfo = static_cast<AsyncAddOsAccountCallbackInfo *>(data);
    if (asyncCallbackInfo->deferred != nullptr) {
        EDMLOGD("asyncCallbackInfo->deferred != nullptr");
        if (asyncCallbackInfo->ret == ERR_OK) {
            napi_value accountValue = ConvertOsAccountInfoToJs(env, asyncCallbackInfo->accountInfo);
            napi_resolve_deferred(env, asyncCallbackInfo->deferred, accountValue);
        } else {
            napi_reject_deferred(env, asyncCallbackInfo->deferred,
                CreateError(env, asyncCallbackInfo->ret, asyncCallbackInfo->errcodeType));
        }
    }
    napi_delete_async_work(env, asyncCallbackInfo->asyncWork);
    delete asyncCallbackInfo;
}
#endif

napi_value AccountManagerAddon::SetDomainAccountPolicy(napi_env env, napi_callback_info info)
{
#if defined(FEATURE_PC_ONLY) && defined(OS_ACCOUNT_EDM_ENABLE)
    EDMLOGI("NAPI_SetDomainAccountPolicy called");
    auto convertDomainAccountInfo2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        OHOS::AccountSA::DomainAccountInfo domainAccountInfo;
        bool isDomainAccountInfo = ParseDomainAccountInfo(env, domainAccountInfo, argv);
        if (!isDomainAccountInfo) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        domainAccountInfo.Marshalling(data);
        return ERR_OK;
    };
    auto convertDomainAccountPolicy2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        DomainAccountPolicy domainAccountPolicy;
        bool isDomainAccountPolicy = ParseDomainAccountPolicy(env, domainAccountPolicy, argv);
        if (!isDomainAccountPolicy) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        domainAccountPolicy.Marshalling(data);
        return ERR_OK;
    };

    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "SetDomainAccountPolicy";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::CUSTOM, EdmAddonCommonType::CUSTOM};
    addonMethodSign.argsConvert = {nullptr, convertDomainAccountInfo2Data, convertDomainAccountPolicy2Data};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }

    int32_t ret = AccountManagerProxy::GetAccountManagerProxy()->SetDomainAccountPolicy(adapterAddonData.data);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("NAPI_SetDomainAccountPolicy failed!");
    }
    return nullptr;
#else
    EDMLOGW("AccountManagerAddon::SetDomainAccountPolicy Unsupported Capabilities.");
    napi_throw(env, CreateError(env, EdmReturnErrCode::INTERFACE_UNSUPPORTED));
    return nullptr;
#endif
}

napi_value AccountManagerAddon::GetDomainAccountPolicy(napi_env env, napi_callback_info info)
{
#if defined(FEATURE_PC_ONLY) && defined(OS_ACCOUNT_EDM_ENABLE)
    EDMLOGI("NAPI_GetDomainAccountPolicy called");
    auto convertDomainAccountInfo2Data = [](napi_env env, napi_value argv, MessageParcel &data,
        const AddonMethodSign &methodSign) -> ErrCode {
        OHOS::AccountSA::DomainAccountInfo domainAccountInfo;
        bool isDomainAccountInfo = ParseDomainAccountInfo(env, domainAccountInfo, argv);
        if (!isDomainAccountInfo) {
            return EdmReturnErrCode::PARAM_ERROR;
        }
        domainAccountInfo.Marshalling(data);
        return ERR_OK;
    };

    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "GetDomainAccountPolicy";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::CUSTOM};
    addonMethodSign.argsConvert = {nullptr, convertDomainAccountInfo2Data};
    addonMethodSign.methodAttribute = MethodAttribute::GET;
    AdapterAddonData adapterAddonData{};
    napi_value jsObjectToData = JsObjectToData(env, info, addonMethodSign, &adapterAddonData);
    if (jsObjectToData == nullptr) {
        return nullptr;
    }

    DomainAccountPolicy domainAccountPolicy;
    int32_t ret = AccountManagerProxy::GetAccountManagerProxy()->GetDomainAccountPolicy(adapterAddonData.data,
        domainAccountPolicy);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret));
        EDMLOGE("NAPI_GetDomainAccountPolicy failed!");
        return nullptr;
    }
    return ConvertDomainAccountPolicyToJs(env, domainAccountPolicy);
#else
    EDMLOGW("AccountManagerAddon::GetDomainAccountPolicy Unsupported Capabilities.");
    napi_throw(env, CreateError(env, EdmReturnErrCode::INTERFACE_UNSUPPORTED));
    return nullptr;
#endif
}

napi_value AccountManagerAddon::ConvertDomainAccountPolicyToJs(napi_env env,
    DomainAccountPolicy &domainAccountPolicy)
{
    napi_value result = nullptr;
    napi_create_object(env, &result);
    napi_value value = nullptr;

    NAPI_CALL(env, napi_create_int32(env, domainAccountPolicy.authenticationValidityPeriod, &value));
    NAPI_CALL(env, napi_set_named_property(env, result, "authenticationValidityPeriod", value));
    NAPI_CALL(env, napi_create_int32(env, domainAccountPolicy.passwordValidityPeriod, &value));
    NAPI_CALL(env, napi_set_named_property(env, result, "passwordValidityPeriod", value));
    NAPI_CALL(env, napi_create_int32(env, domainAccountPolicy.passwordExpirationNotification, &value));
    NAPI_CALL(env, napi_set_named_property(env, result, "passwordExpirationNotification", value));
    NAPI_CALL(env, napi_get_boolean(env, domainAccountPolicy.supportUKeyAuthentication, &value));
    NAPI_CALL(env, napi_set_named_property(env, result, "supportUKeyAuthentication", value));
    return result;
}

bool AccountManagerAddon::ParseDomainAccountPolicy(napi_env env, DomainAccountPolicy &domainAccountPolicy,
    napi_value args)
{
    napi_valuetype valueType;
    if (napi_typeof(env, args, &valueType) != napi_ok || valueType != napi_object) {
        EDMLOGE("Parse DomainAccountPolicy error");
        return false;
    }

    int32_t authenticationValidityPeriod = -1;
    int32_t passwordValidityPeriod = -1;
    int32_t passwordExpirationNotification = 0;
    bool supportUKeyAuthentication = false;
    if (!JsObjectToInt(env, args, "authenticationValidityPeriod", false, authenticationValidityPeriod) ||
        !JsObjectToInt(env, args, "passwordValidityPeriod", false, passwordValidityPeriod) ||
        !JsObjectToInt(env, args, "passwordExpirationNotification", false, passwordExpirationNotification) ||
        !JsObjectToBoolAllowUndefined(env, args, "supportUKeyAuthentication", false, supportUKeyAuthentication)) {
        EDMLOGE("AccountManagerAddon::ParseDomainAccountPolicy param error");
        return false;
    }
    domainAccountPolicy.authenticationValidityPeriod = authenticationValidityPeriod;
    domainAccountPolicy.passwordValidityPeriod = passwordValidityPeriod;
    domainAccountPolicy.passwordExpirationNotification = passwordExpirationNotification;
    domainAccountPolicy.supportUKeyAuthentication = supportUKeyAuthentication;
    return true;
}

#if defined(FEATURE_PC_ONLY) && defined(OS_ACCOUNT_EDM_ENABLE)
bool AccountManagerAddon::ParseDomainAccountInfo(napi_env env, OHOS::AccountSA::DomainAccountInfo &domainAccountInfo,
    napi_value args)
{
    napi_valuetype valueType;
    if (napi_typeof(env, args, &valueType) != napi_ok || valueType != napi_object) {
        EDMLOGE("Parse DomainAccountInfo error");
        return false;
    }
    std::string accountId;
    std::string accountName;
    std::string domain;
    std::string serverConfigId;
    if (!JsObjectToString(env, args, "accountId", false, accountId) ||
        !JsObjectToString(env, args, "accountName", true, accountName) ||
        !JsObjectToString(env, args, "domain", true, domain) ||
        !JsObjectToString(env, args, "serverConfigId", false, serverConfigId)) {
        EDMLOGE("AccountManagerAddon::ParseDomainAccountInfo param error");
        return false;
    }
    domainAccountInfo.accountId_ = accountId;
    domainAccountInfo.accountName_ = accountName;
    domainAccountInfo.domain_ = domain;
    domainAccountInfo.serverConfigId_ = serverConfigId;
    return true;
}
#endif

napi_value AccountManagerAddon::CreateNormalOsAccountCommon(napi_env env, napi_callback_info info,
    AsyncAddOsAccountCallbackInfo* callbackInfo)
{
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    napi_value thisArg = nullptr;
    void *data = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, &data));
    ASSERT_AND_THROW_PARAM_ERROR_AFTER_API24(env, argc >= ARGS_SIZE_TWO, "parameter count error");
    ASSERT_AND_THROW_PARAM_ERROR_AFTER_API24(env,
        ParseElementName(env, callbackInfo->elementName, argv[ARR_INDEX_ZERO]), "parameter admin parse error");
    EDMLOGD("AddOsAccountCommon: callbackInfo->elementName.bundleName %{public}s, callbackInfo->abilityName:%{public}s",
        callbackInfo->elementName.GetBundleName().c_str(), callbackInfo->elementName.GetAbilityName().c_str());
    ASSERT_AND_THROW_PARAM_ERROR_AFTER_API24(env, ParseString(env, callbackInfo->name, argv[ARR_INDEX_ONE]),
        "parameter name parse error");

    napi_value ret;
    NAPI_CALL(env, napi_create_int32(env, ERR_OK, &ret));
    return ret;
}

napi_value AccountManagerAddon::CreateNormalOsAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_createNormalOsAccount called");
    auto asyncCallbackInfo = new (std::nothrow) AsyncAddOsAccountCallbackInfo();
    if (asyncCallbackInfo == nullptr) {
        return nullptr;
    }
    std::unique_ptr<AsyncAddOsAccountCallbackInfo> callbackPtr{asyncCallbackInfo};
    napi_value checkRet = CreateNormalOsAccountCommon(env, info, asyncCallbackInfo);
    int32_t errCode = -1;
    NAPI_CALL(env, napi_get_value_int32(env, checkRet, &errCode));
    if (checkRet == nullptr || errCode != ERR_OK) {
        return nullptr;
    }
    asyncCallbackInfo->errcodeType = ErrcodeType::NUMBER;
    napi_value asyncWorkReturn = HandleAsyncWork(env, asyncCallbackInfo, "CreateNormalOsAccount",
        NativeCreateNormalOsAccount, NativeAddOsAccountCallbackComplete);
    callbackPtr.release();
    return asyncWorkReturn;
}

void AccountManagerAddon::NativeCreateNormalOsAccount(napi_env env, void *data)
{
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AsyncAddOsAccountCallbackInfo *asyncCallbackInfo =
        static_cast<AsyncAddOsAccountCallbackInfo *>(data);
    auto accountManagerProxy = AccountManagerProxy::GetAccountManagerProxy();
    if (accountManagerProxy == nullptr) {
        EDMLOGE("can not get AccountManagerProxy");
        return;
    }
    asyncCallbackInfo->ret = accountManagerProxy->CreateNormalOsAccount(asyncCallbackInfo->elementName,
        asyncCallbackInfo->name, asyncCallbackInfo->accountInfo);
}

napi_value AccountManagerAddon::RemoveOsAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveOsAccount called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "RemoveOsAccount";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::INT32};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    return AddonMethodAdapter(env, info, addonMethodSign, NativeRemoveOsAccount, NativeVoidCallbackComplete);
}

void AccountManagerAddon::NativeRemoveOsAccount(napi_env env, void *data)
{
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo =
        static_cast<AdapterAddonData *>(data);
    auto accountManagerProxy = AccountManagerProxy::GetAccountManagerProxy();
    if (accountManagerProxy == nullptr) {
        EDMLOGE("can not get AccountManagerProxy");
        return;
    }
    asyncCallbackInfo->errcodeType = ErrcodeType::NUMBER;
    asyncCallbackInfo->ret = accountManagerProxy->RemoveOsAccount(asyncCallbackInfo->data);
}

napi_value AccountManagerAddon::ActivateOsAccount(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_ActivateOsAccount called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "ActivateOsAccount";
    addonMethodSign.argsType = {EdmAddonCommonType::ELEMENT, EdmAddonCommonType::INT32};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    return AddonMethodAdapter(env, info, addonMethodSign, NativeActivateOsAccount, NativeVoidCallbackComplete);
}

void AccountManagerAddon::NativeActivateOsAccount(napi_env env, void *data)
{
    if (data == nullptr) {
        EDMLOGE("data is nullptr");
        return;
    }
    AdapterAddonData *asyncCallbackInfo =
        static_cast<AdapterAddonData *>(data);
    auto accountManagerProxy = AccountManagerProxy::GetAccountManagerProxy();
    if (accountManagerProxy == nullptr) {
        EDMLOGE("can not get AccountManagerProxy");
        return;
    }
    asyncCallbackInfo->errcodeType = ErrcodeType::NUMBER;
    asyncCallbackInfo->ret = accountManagerProxy->ActivateOsAccount(asyncCallbackInfo->data);
}

napi_value AccountManagerAddon::ConnectionAppServiceExtensionAbilityByOsAccount(
    napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_ConnectionAppServiceExtensionAbilityByOsAccount called");
    size_t argc = ARGS_SIZE_THREE;
    napi_value argv[ARGS_SIZE_THREE] = {nullptr};
    napi_value thisArg = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, nullptr));
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, argc >= ARGS_SIZE_THREE, "parameter count error", ErrcodeType::NUMBER);
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, MatchValueType(env, argv[ARR_INDEX_ZERO], napi_object),
        "parameter want error", ErrcodeType::NUMBER);
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, MatchValueType(env, argv[ARR_INDEX_ONE], napi_object),
        "parameter callback error", ErrcodeType::NUMBER);
    napi_value onConnect = nullptr;
    napi_value onDisconnect = nullptr;
    napi_get_named_property(env, argv[ARR_INDEX_ONE], "onConnect", &onConnect);
    napi_get_named_property(env, argv[ARR_INDEX_ONE], "onDisconnect", &onDisconnect);
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, MatchValueType(env, onConnect, napi_function),
        "parameter callback.onConnect error", ErrcodeType::NUMBER);
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, MatchValueType(env, onDisconnect, napi_function),
        "parameter callback.onDisconnect error", ErrcodeType::NUMBER);
    AAFwk::Want want;
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, AppExecFwk::UnwrapWant(env, argv[ARR_INDEX_ZERO], want),
        "parameter want parse error", ErrcodeType::NUMBER);
    int32_t accountId = 0;
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, ParseInt(env, accountId, argv[ARR_INDEX_TWO]),
        "parameter accountId parse error", ErrcodeType::NUMBER);
    sptr<EdmConnectionCallbackStub> callbackStub = new (std::nothrow) EdmConnectionCallbackStub(env,
        argv[ARR_INDEX_ONE]);
    if (callbackStub == nullptr) {
        napi_throw(env, CreateError(env, EdmReturnErrCode::EXECUTE_TIME_OUT, ErrcodeType::NUMBER));
        return nullptr;
    }
    auto *asyncInfo = new ConnectAsyncInfo();
    asyncInfo->env = env;
    asyncInfo->errcodeType = ErrcodeType::NUMBER;
    asyncInfo->want = want;
    asyncInfo->accountId = accountId;
    asyncInfo->callbackStub = callbackStub;
    return HandleAsyncWork(env, asyncInfo, "ConnectAppServiceExtensionAbility",
        NativeConnectExecute, NativeNumberCallbackComplete);
}

napi_value AccountManagerAddon::DisconnectionAppServiceExtensionAbility(
    napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_DisconnectionAppServiceExtensionAbility called");
    size_t argc = ARGS_SIZE_ONE;
    napi_value argv[ARGS_SIZE_ONE] = {nullptr};
    napi_value thisArg = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &thisArg, nullptr));
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, argc >= ARGS_SIZE_ONE,
        "parameter count error", ErrcodeType::NUMBER);
    ASSERT_AND_THROW_PARAM_ERROR_BY_TYPE(env, MatchValueType(env, argv[0], napi_number),
        "parameter connectionId error", ErrcodeType::NUMBER);
    int32_t connectionId = -1;
    ParseInt(env, connectionId, argv[0]);
    auto *asyncInfo = new DisconnectAsyncInfo();
    asyncInfo->env = env;
    asyncInfo->errcodeType = ErrcodeType::NUMBER;
    asyncInfo->connectionId = connectionId;
    return HandleAsyncWork(env, asyncInfo, "DisconnectAppServiceExtensionAbility",
        NativeDisconnectExecute, NativeVoidCallbackComplete);
}

void AccountManagerAddon::NativeConnectExecute(napi_env env, void *data)
{
    auto info = static_cast<ConnectAsyncInfo *>(data);
    auto proxy = AccountManagerProxy::GetAccountManagerProxy();
    if (proxy == nullptr) {
        info->ret = EdmReturnErrCode::EXECUTE_TIME_OUT;
        return;
    }
    int32_t connectionId = -1;
    info->ret = proxy->ConnectAppServiceExtensionAbilityByOsAccount(
        info->want, info->accountId, info->callbackStub, connectionId);
    info->intRet = connectionId;
}

void AccountManagerAddon::NativeDisconnectExecute(napi_env env, void *data)
{
    auto info = static_cast<DisconnectAsyncInfo *>(data);
    auto proxy = AccountManagerProxy::GetAccountManagerProxy();
    if (proxy == nullptr) {
        info->ret = EdmReturnErrCode::EXECUTE_TIME_OUT;
        return;
    }
    info->ret = proxy->DisconnectAppServiceExtensionAbility(info->connectionId);
}

static napi_module g_accountManagerModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = AccountManagerAddon::Init,
    .nm_modname = "enterprise.accountManager",
    .nm_priv = ((void *)0),
    .reserved = { 0 },
};

extern "C" __attribute__((constructor)) void AccountManagerRegister()
{
    napi_module_register(&g_accountManagerModule);
}