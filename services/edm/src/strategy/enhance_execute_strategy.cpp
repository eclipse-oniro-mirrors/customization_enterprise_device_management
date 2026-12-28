/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "enhance_execute_strategy.h"

#include "edm_log.h"
#include "edm_event_data.h"
#include "plugin_manager.h"

namespace OHOS {
namespace EDM {
ErrCode EnhanceExecuteStrategy::OnGetExecute(std::uint32_t funcCode, std::string &policyData, MessageParcel &data,
    MessageParcel &reply, int32_t userId)
{
    auto plugin = PluginManager::GetInstance()->GetPluginByFuncCode(funcCode);
    if (plugin != nullptr) {
        EDMLOGD("EnhanceExecuteStrategy::OnGetExecute plugin %{public}d execute enhance strategy.", plugin->GetCode());
        ErrCode ret = plugin->OnGetPolicy(policyData, data, reply, userId);
        if (FAILED(ret) && ret != EdmReturnErrCode::INTERFACE_UNSUPPORTED) {
            return ret;
        }
        auto extensionPlugin = plugin->GetExtensionPlugin();
        if (extensionPlugin != nullptr && extensionPlugin->GetPluginType() == IPlugin::PluginType::EXTENSION) {
            EDMLOGD("EnhanceExecuteStrategy::OnGetExecute extensionPlugin %{public}d start execute.",
                extensionPlugin->GetCode());
            ret = extensionPlugin->OnGetPolicy(policyData, data, reply, userId);
        }
        return ret;
    }
    EDMLOGE("EnhanceExecuteStrategy::OnGetExecute plugin %{public}d is not exist.", funcCode);
    return ERR_EDM_GET_POLICY_FAILED;
}

ErrCode EnhanceExecuteStrategy::OnSetExecute(std::uint32_t funcCode, MessageParcel &data, MessageParcel &reply,
    HandlePolicyData &policyData, int32_t userId)
{
    auto plugin = PluginManager::GetInstance()->GetPluginByFuncCode(funcCode);
    if (plugin != nullptr) {
        EDMLOGD("EnhanceExecuteStrategy::OnSetExecute plugin %{public}d execute enhance strategy.", plugin->GetCode());
        ErrCode ret = plugin->OnHandlePolicyPrepare(funcCode, data, reply, policyData, userId);
        if (FAILED(ret) && ret != EdmReturnErrCode::INTERFACE_UNSUPPORTED) {
            EDMLOGE("edm OnHandlePolicyPrepare failed.");
            return ret;
        }
        auto extensionPlugin = plugin->GetExtensionPlugin();
        if (extensionPlugin != nullptr && extensionPlugin->GetPluginType() == IPlugin::PluginType::EXTENSION) {
            EDMLOGD("EnhanceExecuteStrategy::OnSetExecute extensionPlugin %{public}d start prepare.",
                extensionPlugin->GetCode());
            ret = extensionPlugin->OnHandlePolicyPrepare(funcCode, data, reply, policyData, userId);
            if (FAILED(ret) && ret != EdmReturnErrCode::INTERFACE_UNSUPPORTED) {
                EDMLOGE("edm extra OnHandlePolicyPrepare failed.");
                return ret;
            }
        }

        ret = plugin->OnHandlePolicy(funcCode, data, reply, policyData, userId);
        if (FAILED(ret) && ret != EdmReturnErrCode::INTERFACE_UNSUPPORTED) {
            EDMLOGE("EnhanceExecuteStrategy::OnSetExecute OnHandlePolicy failed: %{public}d", ret);
            return ret;
        }
        if (extensionPlugin != nullptr && extensionPlugin->GetPluginType() == IPlugin::PluginType::EXTENSION) {
            EDMLOGD("EnhanceExecuteStrategy::OnSetExecute extensionPlugin %{public}d start execute.",
                extensionPlugin->GetCode());
            ret = extensionPlugin->OnHandlePolicy(funcCode, data, reply, policyData, userId);
        }
        return ret;
    }
    EDMLOGE("EnhanceExecuteStrategy::OnSetExecute plugin %{public}d is not exist.", funcCode);
    return ERR_EDM_HANDLE_POLICY_FAILED;
}

// LCOV_EXCL_START
ErrCode EnhanceExecuteStrategy::OnInitExecute(std::uint32_t funcCode, const std::string &adminName, int32_t userId)
{
    auto plugin = PluginManager::GetInstance()->GetPluginByFuncCode(funcCode);
    if (plugin == nullptr) {
        EDMLOGE("EnhanceExecuteStrategy::OnInitExecute get plugin failed, funcCode: %{public}u", funcCode);
        return ERR_EDM_HANDLE_POLICY_FAILED;
    }
    auto extensionPlugin = plugin->GetExtensionPlugin();
    if (extensionPlugin != nullptr && extensionPlugin->GetPluginType() == IPlugin::PluginType::EXTENSION) {
        EDMLOGD("EnhanceExecuteStrategy::OnInitExecute extensionPlugin %{public}d start execute.",
            extensionPlugin->GetCode());
        extensionPlugin->OnOtherServiceStartForAdmin(adminName, userId);
        return ERR_OK;
    }
    plugin->OnOtherServiceStartForAdmin(adminName, userId);
    return ERR_OK;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
ErrCode EnhanceExecuteStrategy::OnAdminRemoveExecute(std::uint32_t funcCode, const std::string &adminName,
    const std::string &policyValue, const std::string &mergedPolicyData, int32_t userId)
{
    std::shared_ptr<IPlugin> plugin = PluginManager::GetInstance()->GetPluginByFuncCode(funcCode);
    if (plugin == nullptr) {
        EDMLOGW("RemoveAdminItem: Get plugin by policy failed: %{public}d", funcCode);
        return ERR_EDM_GET_PLUGIN_MGR_FAILED;
    }
    auto extensionPlugin = plugin->GetExtensionPlugin();
    if (extensionPlugin != nullptr && extensionPlugin->GetPluginType() == IPlugin::PluginType::EXTENSION) {
        EDMLOGI("EnhanceExecuteStrategy::OnAdminRemoveExecute extensionPlugin %{public}d start execute.",
            extensionPlugin->GetCode());
        extensionPlugin->OnAdminRemove(adminName, policyValue, mergedPolicyData, userId);
    }
    ErrCode ret = plugin->OnAdminRemove(adminName, policyValue, mergedPolicyData, userId);
    if (ret != ERR_OK) {
        EDMLOGE("OnAdminRemoveExecute failed, admin:%{public}s, res:%{public}d", adminName.c_str(), ret);
        return ERR_EDM_HANDLE_POLICY_FAILED;
    }
    return ERR_OK;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void EnhanceExecuteStrategy::OnPluginEventExecute(const std::string &adminName, std::uint32_t funcCode,
    HandlePolicyData &policyData, const EdmEventData &data, int32_t userId)
{
    auto plugin = PluginManager::GetInstance()->GetPluginByFuncCode(funcCode);
    if (plugin == nullptr) {
        EDMLOGW("EnhanceExecuteStrategy::OnPluginEventExecute plugin not found: %{public}d", funcCode);
        return;
    }
    auto extensionPlugin = plugin->GetExtensionPlugin();
    if (extensionPlugin != nullptr && extensionPlugin->GetPluginType() == IPlugin::PluginType::EXTENSION) {
        EDMLOGI("EnhanceExecuteStrategy::OnPluginEventExecute extensionPlugin %{public}d execute.",
            extensionPlugin->GetCode());
        extensionPlugin->OnPluginEvent(adminName, policyData, data, userId);
    }
    plugin->OnPluginEvent(adminName, policyData, data, userId);
}
// LCOV_EXCL_STOP

} // namespace EDM
} // namespace OHOS
