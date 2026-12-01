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

#ifndef INTERFACES_KITS_NETWORK_MANAGER_INCLUDE_NETWORK_MANAGER_ADDON_H
#define INTERFACES_KITS_NETWORK_MANAGER_INCLUDE_NETWORK_MANAGER_ADDON_H

#include "napi_edm_adapter.h"
#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi/native_node_api.h"
#include "napi_edm_error.h"
#include "network_manager_proxy.h"
#include "want.h"

#include "domain_filter_rule.h"
#include "firewall_rule.h"
#include "iptables_utils.h"
#include "shared_path_info.h"

namespace OHOS {
namespace EDM {
#ifdef NETMANAGER_BASE_EDM_ENABLE
struct AsyncHttpProxyCallbackInfo : AsyncCallbackInfo {
    OHOS::AppExecFwk::ElementName elementName;
    OHOS::NetManagerStandard::HttpProxy httpProxy;
    bool hasAdmin = false;
};
#endif

class NetworkManagerAddon {
public:
    static napi_value Init(napi_env env, napi_value exports);
    static std::vector<napi_property_descriptor> InitOne();

private:
    static napi_value GetAllNetworkInterfaces(napi_env env, napi_callback_info info);
    static napi_value GetIpAddress(napi_env env, napi_callback_info info);
    static napi_value GetMac(napi_env env, napi_callback_info info);
    static napi_value GetIpOrMacAddress(napi_env env, napi_callback_info info, int32_t networkAddress);
    static void NativeGetIpAddress(napi_env env, void *data);
    static void NativeGetMac(napi_env env, void *data);
    static napi_value SetNetworkInterfaceDisabled(napi_env env, napi_callback_info info);
    static napi_value IsNetworkInterfaceDisabled(napi_env env, napi_callback_info info);
    static napi_value AddIptablesFilterRule(napi_env env, napi_callback_info info);
    static napi_value RemoveIptablesFilterRule(napi_env env, napi_callback_info info);
    static napi_value ListIptablesFilterRules(napi_env env, napi_callback_info info);
    static napi_value AddFirewallRule(napi_env env, napi_callback_info info);
    static napi_value RemoveFirewallRule(napi_env env, napi_callback_info info);
    static napi_value GetFirewallRules(napi_env env, napi_callback_info info);
    static napi_value AddDomainFilterRule(napi_env env, napi_callback_info info);
    static napi_value RemoveDomainFilterRule(napi_env env, napi_callback_info info);
    static napi_value GetDomainFilterRules(napi_env env, napi_callback_info info);
    static void NativeGetAllNetworkInterfaces(napi_env env, void *data);
    static void NativeGetIpOrMacAddress(napi_env env, void *data, int32_t networkAddress);
    static void NativeSetNetworkInterfaceDisabled(napi_env env, void *data);
    static void NativeIsNetworkInterfaceDisabled(napi_env env, void *data);
    static void NativeAddIptalbsFilterRule(napi_env env, void *data);
    static void NativeRemoveIptalbsFilterRule(napi_env env, void *data);
    static void NativeListIptablesFilterRules(napi_env env, void *data);
    static void CreateFirewallActionObject(napi_env env, napi_value value);
    static void CreateFirewallProtocolObject(napi_env env, napi_value value);
    static void CreateFirewallDirectionObject(napi_env env, napi_value value);
    static void CreateFirewallLogTypeObject(napi_env env, napi_value value);
    static void CreateFirewallAddMethodObject(napi_env env, napi_value value);
    static void CreateIpSetModeObject(napi_env env, napi_value value);
    static bool JsObjToAddFirewallObject(napi_env env, napi_value object, IPTABLES::AddFilter &addFilter);
    static bool JsObjToRemoveFirewallObject(napi_env env, napi_value object, IPTABLES::RemoveFilter &removeFilter);
    static bool JsObjToFirewallRule(napi_env env, napi_value object, IPTABLES::FirewallRule &rule);
    static napi_value FirewallRuleToJsObj(napi_env env, const IPTABLES::FirewallRule &rule);
    static bool JsObjToDomainFilterRule(napi_env env, napi_value object, IPTABLES::DomainFilterRule &rule);
    static napi_value DomainFilterRuleToJsObj(napi_env env, const IPTABLES::DomainFilterRule &rule);
    static napi_value SetGlobalHttpProxy(napi_env env, napi_callback_info info);
    static napi_value GetGlobalHttpProxy(napi_env env, napi_callback_info info);
#ifdef NETMANAGER_BASE_EDM_ENABLE
    static bool ParseHttpProxyParam(napi_env env, napi_value argv, NetManagerStandard::HttpProxy &httpProxy);
    static napi_value ConvertHttpProxyToJS(napi_env env, const OHOS::NetManagerStandard::HttpProxy &httpProxy);
    static void NativeSetGlobalHttpProxy(napi_env env, void *data);
    static void NativeGetGlobalHttpProxy(napi_env env, void *data);
    static void NativeHttpProxyCallbackComplete(napi_env env, napi_status status, void *data);
    static bool JsObjectToSecureData(napi_env env, napi_value object, const char *paramStr,
        OHOS::NetManagerStandard::SecureData &secureData);
    static bool ParseSecureData(napi_env env, OHOS::NetManagerStandard::SecureData &secureData, napi_value object);
    static bool GetSecureDataFromNAPI(napi_env env, napi_value object,
        OHOS::NetManagerStandard::SecureData &secureData);
#endif
    static napi_value GetAllNetworkInterfacesSync(napi_env env, napi_callback_info info);
    static napi_value GetIpAddressSync(napi_env env, napi_callback_info info);
    static napi_value GetMacSync(napi_env env, napi_callback_info info);
    static napi_value GetIpOrMacAddressSync(napi_env env, napi_callback_info info, int32_t networkAddress);
    static napi_value SetNetworkInterfaceDisabledSync(napi_env env, napi_callback_info info);
    static napi_value IsNetworkInterfaceDisabledSync(napi_env env, napi_callback_info info);
    static napi_value SetGlobalHttpProxySync(napi_env env, napi_callback_info info);
    static napi_value GetGlobalHttpProxySync(napi_env env, napi_callback_info info);
    static napi_value SetGlobalHttpProxyForAccountSync(napi_env env, napi_callback_info info);
    static napi_value GetGlobalHttpProxyForAccountSync(napi_env env, napi_callback_info info);
    static napi_value SetGlobalHttpProxyCommonLogic(napi_env env, napi_callback_info info,
        AddonMethodSign& addonMethodSign);
    static napi_value GetGlobalHttpProxyCommon(napi_env env, napi_value *argv, size_t argc, bool hasAdmin,
        OHOS::AppExecFwk::ElementName &elementName, int32_t accountId);
    static void SetNetworkInterfaceDisabledCommon(AddonMethodSign &addonMethodSign, const std::string &apiVersionTag);
    static void GetIpOrMacAddressCommon(AddonMethodSign &addonMethodSign, const std::string &apiVersionTag);
    static void IsNetworkInterfaceDisabledCommon(AddonMethodSign &addonMethodSign, const std::string &apiVersionTag);
    static void SetGlobalHttpProxyCommon(AddonMethodSign &addonMethodSign);
    static void SetGlobalHttpProxyCommonForAccount(AddonMethodSign &addonMethodSign);
    static napi_value TurnOnMobileData(napi_env env, napi_callback_info info);
    static napi_value TurnOffMobileData(napi_env env, napi_callback_info info);
    static bool CheckParameters(const std::map<std::string, std::string> &parameters);
    static napi_value AddApn(napi_env env, napi_callback_info info);
    static napi_value DeleteApn(napi_env env, napi_callback_info info);
    static napi_value UpdateApn(napi_env env, napi_callback_info info);
    static napi_value SetPreferApn(napi_env env, napi_callback_info info);
    static napi_value QueryApn(napi_env env, napi_callback_info info);
    static napi_value QueryApnInfoById(napi_env env, const OHOS::AppExecFwk::ElementName &admin, napi_value param);
    static napi_value QueryApnIds(napi_env env, const OHOS::AppExecFwk::ElementName &admin, napi_value param);
    static napi_value ConvertApnInfoToJS(napi_env env, const std::map<std::string, std::string> &apnInfo);
    static napi_value SetEthernetConfig(napi_env env, napi_callback_info info);
    static bool JsObjToInterfaceConfig(napi_env env, napi_value object, InterfaceConfig &config);
    static napi_value GetSharedPathList(napi_env env, napi_callback_info info);
    static napi_value ConvertSharedPathListToJS(
        napi_env env, const std::vector<PathSharedData> &result);
    static napi_value ClearDnsCache(napi_env env, napi_callback_info info);
    static napi_value SetNetworkInterfaceState(napi_env env, napi_callback_info info);
    static void NativeSetNetworkInterfaceState(napi_env env, void *data);
    static napi_value GetNetworkInterfaceState(napi_env env, napi_callback_info info);
    static void NativeGetNetworkInterfaceState(napi_env env, void *data);
};
} // namespace EDM
} // namespace OHOS

#endif // INTERFACES_KITS_NETWORK_MANAGER_INCLUDE_NETWORK_MANAGER_ADDON_H
