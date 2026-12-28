/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "set_domain_account_policy_plugin.h"

#include "domain_account_client.h"
#include "domain_account_common.h"
#include "domain_account_policy.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "edm_json_builder.h"
#include "edm_log.h"
#include "func_code_utils.h"
#include "iextra_policy_notification.h"
#include "iplugin_manager.h"
#include "override_interface_name.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(std::make_shared<SetDomainAccountPolicyPlugin>());

SetDomainAccountPolicyPlugin::SetDomainAccountPolicyPlugin()
{
    policyCode_ = EdmInterfaceCode::DOMAIN_ACCOUNT_POLICY;
    policyName_ = PolicyName::POLICY_SET_DOMAIN_ACCOUNT_POLICY;
    permissionConfig_.typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_SET_ACCOUNT_POLICY);
    permissionConfig_.apiType = IPlugin::ApiType::PUBLIC;
    needSave_ = false;
}

ErrCode SetDomainAccountPolicyPlugin::OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data, MessageParcel &reply,
    HandlePolicyData &policyData, int32_t userId)
{
    uint32_t typeCode = FUNC_TO_OPERATE(funcCode);
    FuncOperateType type = FuncCodeUtils::ConvertOperateType(typeCode);
    if (type == FuncOperateType::SET) {
        return SetPolicy(data);
    }
    EDMLOGE("SetDomainAccountPolicyPlugin::OnHandlePolicy unsupported operate type: %{public}u", typeCode);
    return EdmReturnErrCode::SYSTEM_ABNORMALLY;
}

ErrCode SetDomainAccountPolicyPlugin::SetPolicy(MessageParcel &data)
{
    OHOS::AccountSA::DomainAccountInfo domainAccountInfo;
    if (!domainAccountInfo.ReadFromParcel(data)) {
        EDMLOGE("SetDomainAccountPolicyPlugin domainAccountInfo ReadFromParcel error");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    DomainAccountPolicy domainAccountPolicy;
    if (!DomainAccountPolicy::Unmarshalling(data, domainAccountPolicy)) {
        EDMLOGE("SetDomainAccountPolicyPlugin domainAccountpolicy Unmarshalling error");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    if (!domainAccountPolicy.CheckParameterValidity()) {
        EDMLOGE("SetDomainAccountPolicyPlugin domainAccountpolicy param invalid");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::string policy;
    if (!domainAccountPolicy.ConvertDomainAccountPolicyToJsonStr(policy)) {
        EDMLOGE("SetDomainAccountPolicyPlugin ConvertDomainAccountPolicyToJsonStr error, should not happen");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    int32_t ret = OHOS::AccountSA::DomainAccountClient::GetInstance().SetAccountPolicy(domainAccountInfo, policy);
    if (FAILED(ret)) {
        EDMLOGE("SetDomainAccountPolicyPlugin SetAccountPolicy error: %{public}d", ret);
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    std::string domainAccountInfoJson = EdmJsonBuilder()
        .Add("domain", domainAccountInfo.domain_)
        .Add("accountName", domainAccountInfo.accountName_)
        .Build();
    std::string policyJson = EdmJsonBuilder()
        .Add("authenticationValidityPeriod", domainAccountPolicy.authenticationValidityPeriod)
        .Add("passwordValidityPeriod", domainAccountPolicy.passwordValidityPeriod)
        .Add("passwordExpirationNotification", domainAccountPolicy.passwordExpirationNotification)
        .Add("supportUKeyAuthentication", domainAccountPolicy.supportUKeyAuthentication)
        .Build();
    std::string params = EdmJsonBuilder()
        .AddRawJson("domainAccountInfo", domainAccountInfoJson)
        .AddRawJson("policy", policyJson)
        .Build();
    IExtraPolicyNotification::GetInstance()->NotifyPolicyChanged(
        OverrideInterfaceName::AccountManager::SET_DOMAIN_ACCOUNT_POLICY, params);
    return ERR_OK;
}

ErrCode SetDomainAccountPolicyPlugin::OnGetPolicy(std::string &policyData, MessageParcel &data, MessageParcel &reply,
    int32_t userId)
{
    OHOS::AccountSA::DomainAccountInfo domainAccountInfo;
    if (!domainAccountInfo.ReadFromParcel(data)) {
        EDMLOGE("SetDomainAccountPolicyPlugin::OnGetPolicy domainAccountInfo ReadFromParcel error");
        reply.WriteInt32(EdmReturnErrCode::PARAM_ERROR);
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::string policy;
    int32_t ret = OHOS::AccountSA::DomainAccountClient::GetInstance().GetAccountPolicy(domainAccountInfo, policy);
    if (FAILED(ret)) {
        EDMLOGE("SetDomainAccountPolicyPlugin::OnGetPolicy GetAccountPolicy error: %{public}d", ret);
        reply.WriteInt32(EdmReturnErrCode::SYSTEM_ABNORMALLY);
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    DomainAccountPolicy domainAccountPolicy;
    if (!DomainAccountPolicy::JsonStrToDomainAccountPolicy(policy, domainAccountPolicy)) {
        EDMLOGE("SetDomainAccountPolicyPlugin::OnGetPolicy JsonStrToDomainAccountPolicy error");
        reply.WriteInt32(EdmReturnErrCode::SYSTEM_ABNORMALLY);
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    reply.WriteInt32(ERR_OK);
    if (!domainAccountPolicy.Marshalling(reply)) {
        EDMLOGE("SetDomainAccountPolicyPlugin::OnGetPolicy Marshalling error");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}
} // namespace EDM
} // namespace OHOS