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

#include <string>
#include <vector>

#include "edm_log.h"
#include "napi_edm_adapter.h"

using namespace OHOS::EDM;

napi_value VirtualManagerAddon::Init(napi_env env, napi_value exports)
{
    napi_property_descriptor property[] = {
        DECLARE_NAPI_FUNCTION("addDisallowedUninstallApps", AddDisallowedUninstallApps),
        DECLARE_NAPI_FUNCTION("removeDisallowedUninstallApps", RemoveDisallowedUninstallApps),
        DECLARE_NAPI_FUNCTION("getDisallowedUninstallApps", GetDisallowedUninstallApps),
        DECLARE_NAPI_FUNCTION("addAllowedInstallApps", AddAllowedInstallApps),
        DECLARE_NAPI_FUNCTION("removeAllowedInstallApps", RemoveAllowedInstallApps),
        DECLARE_NAPI_FUNCTION("getAllowedInstallApps", GetAllowedInstallApps),
    };
    NAPI_CALL(env, napi_define_properties(env, exports, sizeof(property) / sizeof(property[0]), property));
    return exports;
}

napi_value VirtualManagerAddon::AddDisallowedUninstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_AddDisallowedUninstallApps called");
    return AddOrRemoveDisallowedUninstallApps(env, info, FuncOperateType::SET);
}

napi_value VirtualManagerAddon::RemoveDisallowedUninstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_RemoveDisallowedUninstallApps called");
    return AddOrRemoveDisallowedUninstallApps(env, info, FuncOperateType::REMOVE);
}

napi_value VirtualManagerAddon::AddOrRemoveDisallowedUninstallApps(napi_env env, napi_callback_info info,
    FuncOperateType operateType)
{
    EDMLOGI("NAPI_AddOrRemoveDisallowedUninstallApps called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = operateType == FuncOperateType::SET ?
        "AddDisallowedUninstallApps" : "RemoveDisallowedUninstallApps";
    addonMethodSign.argsType = {EdmAddonCommonType::ARRAY_STRING, EdmAddonCommonType::USERID};
    addonMethodSign.methodAttribute = MethodAttribute::HANDLE;
    addonMethodSign.errcodeType = ErrcodeType::NUMBER;
    AdapterAddonData adapterAddonData{};
    napi_value result = JsObjectToDataNew(env, info, addonMethodSign, &adapterAddonData);
    if (result == nullptr) {
        return nullptr;
    }
    int32_t ret = VirtualManagerProxy::GetVirtualManagerProxy()->
        AddOrRemoveDisallowedUninstallApps(adapterAddonData.data, operateType);
    if (FAILED(ret)) {
        napi_throw(env, CreateError(env, ret, ErrcodeType::NUMBER));
        EDMLOGE("AddOrRemoveDisallowedUninstallApps failed!");
    }
    return nullptr;
}

napi_value VirtualManagerAddon::GetDisallowedUninstallApps(napi_env env, napi_callback_info info)
{
    EDMLOGI("NAPI_GetDisallowedUninstallApps called");
    AddonMethodSign addonMethodSign;
    addonMethodSign.name = "GetDisallowedUninstallApps";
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
        GetDisallowedUninstallApps(adapterAddonData.data, apps);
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
