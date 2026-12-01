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

#include <cmath>
#include <cstdint>
#include <string>
#include <vector>

#include "edm_constants.h"
#include "edm_log.h"
#include "napi_edm_adapter.h"

using namespace OHOS::EDM;

/*
 * F-7/DEC-09: addon 参数预校验 helper。在框架 JsObjectToDataNew 解析之前拦截非法入参
 * （packageNames 非字符串数组 / accountId 非无符号整数 number / queryPolicy 非 number），
 * 统一抛 PARAMETER_VERIFICATION_FAILED(9200012, NUMBER)，不使用 401；框架内部 401 路径仅兜底。
 * queryPolicy 值域不校验，非法值由框架 QueryPolicyArgToData 回退 SELF（AC-3.3）。
 * 显式传入 undefined 的 queryPolicy（TS 可选参常见调用形态）视同缺省，跳过类型校验由框架回退
 * SELF；null 及其它非 number 类型仍抛 9200012。
 */
static bool PreValidateStringArrayArg(napi_env env, napi_value arg)
{
    bool isArray = false;
    if (napi_is_array(env, arg, &isArray) != napi_ok || !isArray) {
        return false;
    }
    uint32_t length = 0;
    if (napi_get_array_length(env, arg, &length) != napi_ok) {
        return false;
    }
    for (uint32_t i = 0; i < length; i++) {
        napi_value element = nullptr;
        if (napi_get_element(env, arg, i, &element) != napi_ok || element == nullptr) {
            return false;
        }
        napi_valuetype type = napi_undefined;
        if (napi_typeof(env, element, &type) != napi_ok || type != napi_string) {
            return false;
        }
    }
    return true;
}

static bool PreValidateAccountIdArg(napi_env env, napi_value arg)
{
    napi_valuetype type = napi_undefined;
    if (napi_typeof(env, arg, &type) != napi_ok || type != napi_number) {
        return false;
    }
    double value = 0.0;
    if (napi_get_value_double(env, arg, &value) != napi_ok) {
        return false;
    }
    if (!(value >= 0.0) || value > static_cast<double>(UINT32_MAX)) {
        return false;
    }
    return value == std::floor(value);
}

static bool PreValidateNumberArg(napi_env env, napi_value arg)
{
    napi_valuetype type = napi_undefined;
    return napi_typeof(env, arg, &type) == napi_ok && type == napi_number;
}

static bool IsUndefinedArg(napi_env env, napi_value arg)
{
    napi_valuetype type = napi_undefined;
    return napi_typeof(env, arg, &type) == napi_ok && type == napi_undefined;
}

static void ThrowPreValidateError(napi_env env, const std::string &methodName, const std::string &reason)
{
    EDMLOGE("%{public}s parameter pre-validation failed: %{public}s", methodName.c_str(), reason.c_str());
    napi_throw(env, CreateError(env, EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED, ErrcodeType::NUMBER));
}

/* R3：与框架 QueryPolicyArgToData 相同的缺省/非法回退 SELF 语义（AC-3.3/BR-5）；
 * 显式 undefined 或缺省视同 SELF，非 SELF/ALL 数值回退 SELF */
static QueryPolicy ParseQueryPolicyArg(napi_env env, size_t argc, napi_value *argv)
{
    if (argc < ARGS_SIZE_TWO || IsUndefinedArg(env, argv[1])) {
        return QueryPolicy::SELF;
    }
    int32_t value = 0;
    if (!ParseInt(env, value, argv[1])) {
        return QueryPolicy::SELF;
    }
    if (value == static_cast<int32_t>(QueryPolicy::SELF) || value == static_cast<int32_t>(QueryPolicy::ALL)) {
        return static_cast<QueryPolicy>(value);
    }
    return QueryPolicy::SELF;
}

static bool PreValidateVirtualAppsArgs(napi_env env, napi_callback_info info, const std::string &methodName,
    bool isGet)
{
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) {
        ThrowPreValidateError(env, methodName, "napi_get_cb_info failed");
        return false;
    }
    if (isGet) {
        if (argc < ARGS_SIZE_ONE) {
            ThrowPreValidateError(env, methodName, "accountId is required");
            return false;
        }
        if (!PreValidateAccountIdArg(env, argv[0])) {
            ThrowPreValidateError(env, methodName,
                "accountId must be an integer number in [0, UINT32_MAX]");
            return false;
        }
        /* 显式 undefined 视同缺省（AC-3.3 缺省=SELF），跳过类型校验；null 及其它非 number 仍拒绝 */
        if (argc >= ARGS_SIZE_TWO && !IsUndefinedArg(env, argv[1]) && !PreValidateNumberArg(env, argv[1])) {
            ThrowPreValidateError(env, methodName, "queryPolicy must be a number");
            return false;
        }
        return true;
    }
    if (argc < ARGS_SIZE_TWO) {
        ThrowPreValidateError(env, methodName, "packageNames and accountId are required");
        return false;
    }
    if (!PreValidateStringArrayArg(env, argv[0])) {
        ThrowPreValidateError(env, methodName, "packageNames must be an array of strings");
        return false;
    }
    if (!PreValidateAccountIdArg(env, argv[1])) {
        ThrowPreValidateError(env, methodName, "accountId must be an integer number in [0, UINT32_MAX]");
        return false;
    }
    return true;
}

napi_value VirtualManagerAddon::Init(napi_env env, napi_value exports)
{
    napi_property_descriptor property[] = {
        DECLARE_NAPI_FUNCTION("addDisallowedInstallApps", AddDisallowedInstallApps),
        DECLARE_NAPI_FUNCTION("removeDisallowedInstallApps", RemoveDisallowedInstallApps),
        DECLARE_NAPI_FUNCTION("getDisallowedInstallApps", GetDisallowedInstallApps),
        DECLARE_NAPI_FUNCTION("addAllowedInstallApps", AddAllowedInstallApps),
        DECLARE_NAPI_FUNCTION("removeAllowedInstallApps", RemoveAllowedInstallApps),
        DECLARE_NAPI_FUNCTION("getAllowedInstallApps", GetAllowedInstallApps),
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
    addonMethodSign.argsType = {EdmAddonCommonType::ARRAY_STRING, EdmAddonCommonType::USERID};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    if (!PreValidateVirtualAppsArgs(env, info, addonMethodSign.name, false)) {
        return nullptr;
    }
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
    const std::string methodName = "GetDisallowedInstallApps";
    if (!PreValidateVirtualAppsArgs(env, info, methodName, true)) {
        return nullptr;
    }
    /* R3：proxy 层签名改为 (userId, queryPolicy)，addon 在此解析 JS 实参（JS 签名不变） */
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) {
        ThrowPreValidateError(env, methodName, "napi_get_cb_info failed");
        return nullptr;
    }
    uint32_t userId = 0;
    if (!ParseUint(env, userId, argv[0])) {
        ThrowPreValidateError(env, methodName, "accountId parse failed");
        return nullptr;
    }
    QueryPolicy queryPolicy = ParseQueryPolicyArg(env, argc, argv);
    std::vector<std::string> apps;
    int32_t ret = VirtualManagerProxy::GetVirtualManagerProxy()->
        GetDisallowedInstallApps(static_cast<int32_t>(userId), queryPolicy, apps);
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

napi_value VirtualManagerAddon::AddOrRemoveAllowedInstallApps(napi_env env, napi_callback_info info,
    FuncOperateType operateType)
{
    EDMLOGI("NAPI_AddOrRemoveAllowedInstallApps called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = operateType == FuncOperateType::SET ?
        "AddAllowedInstallApps" : "RemoveAllowedInstallApps";
    addonMethodSign.argsType = {EdmAddonCommonType::ARRAY_STRING, EdmAddonCommonType::USERID};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    if (!PreValidateVirtualAppsArgs(env, info, addonMethodSign.name, false)) {
        return nullptr;
    }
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
    const std::string methodName = "GetAllowedInstallApps";
    if (!PreValidateVirtualAppsArgs(env, info, methodName, true)) {
        return nullptr;
    }
    /* R3：proxy 层签名改为 (userId, queryPolicy)，addon 在此解析 JS 实参（JS 签名不变） */
    size_t argc = ARGS_SIZE_TWO;
    napi_value argv[ARGS_SIZE_TWO] = {nullptr};
    if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok) {
        ThrowPreValidateError(env, methodName, "napi_get_cb_info failed");
        return nullptr;
    }
    uint32_t userId = 0;
    if (!ParseUint(env, userId, argv[0])) {
        ThrowPreValidateError(env, methodName, "accountId parse failed");
        return nullptr;
    }
    QueryPolicy queryPolicy = ParseQueryPolicyArg(env, argc, argv);
    std::vector<std::string> apps;
    int32_t ret = VirtualManagerProxy::GetVirtualManagerProxy()->
        GetAllowedInstallApps(static_cast<int32_t>(userId), queryPolicy, apps);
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
