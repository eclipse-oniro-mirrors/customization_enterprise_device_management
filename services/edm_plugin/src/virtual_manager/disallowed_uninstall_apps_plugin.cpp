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

#include "disallowed_uninstall_apps_plugin.h"

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "iplugin_manager.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT =
    IPluginManager::GetInstance()->AddPlugin(DisallowedUninstallAppsPlugin::GetPlugin());

void DisallowedUninstallAppsPlugin::InitPlugin(
    std::shared_ptr<IPluginTemplate<DisallowedUninstallAppsPlugin, std::vector<std::string>>> ptr)
{
    EDMLOGI("DisallowedUninstallAppsPlugin InitPlugin...");
    ptr->InitAttribute(EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS, PolicyName::POLICY_DISALLOWED_UNINSTALL_APPS,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL,
        IPlugin::PermissionType::SUPER_DEVICE_ADMIN, true);
    ptr->SetSerializer(ArrayStringSerializer::GetInstance());
    ptr->SetOnHandlePolicyListener(&DisallowedUninstallAppsPlugin::OnSetPolicy, FuncOperateType::SET);
    ptr->SetOnHandlePolicyListener(&DisallowedUninstallAppsPlugin::OnRemovePolicy, FuncOperateType::REMOVE);
}

ErrCode DisallowedUninstallAppsPlugin::OnSetPolicy(std::vector<std::string> &data,
    std::vector<std::string> &currentData, std::vector<std::string> &mergeData, int32_t userId)
{
    EDMLOGI("DisallowedUninstallAppsPlugin OnSetPolicy");
    if (data.empty()) {
        EDMLOGW("DisallowedUninstallAppsPlugin OnSetPolicy data is empty");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    if (data.size() > EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE) {
        EDMLOGE("DisallowedUninstallAppsPlugin OnSetPolicy data size=[%{public}zu] is too large", data.size());
        return EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    }
    if (data.size() + currentData.size() > EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE) {
        EDMLOGE("DisallowedUninstallAppsPlugin OnSetPolicy current admin total size=[%{public}zu] exceeds limit",
            data.size() + currentData.size());
        return EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    }
    if (data.size() + mergeData.size() > EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE) {
        EDMLOGE("DisallowedUninstallAppsPlugin OnSetPolicy current device total size=[%{public}zu] exceeds limit",
            data.size() + mergeData.size());
        return EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    }

    std::vector<std::string> afterHandle =
        ArrayStringSerializer::GetInstance()->SetUnionPolicyData(currentData, data);
    std::vector<std::string> afterMerge =
        ArrayStringSerializer::GetInstance()->SetUnionPolicyData(mergeData, afterHandle);

    currentData = afterHandle;
    mergeData = afterMerge;
    return ERR_OK;
}

ErrCode DisallowedUninstallAppsPlugin::OnRemovePolicy(std::vector<std::string> &data,
    std::vector<std::string> &currentData, std::vector<std::string> &mergeData, int32_t userId)
{
    EDMLOGI("DisallowedUninstallAppsPlugin OnRemovePolicy");
    if (data.empty()) {
        EDMLOGW("DisallowedUninstallAppsPlugin OnRemovePolicy data is empty");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    if (data.size() > EdmConstants::DISALLOWED_UNINSTALL_APPS_MAX_SIZE) {
        EDMLOGE("DisallowedUninstallAppsPlugin OnRemovePolicy data size=[%{public}zu] is too large", data.size());
        return EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    }

    std::vector<std::string> afterHandle =
        ArrayStringSerializer::GetInstance()->SetDifferencePolicyData(data, currentData);
    std::vector<std::string> afterMerge =
        ArrayStringSerializer::GetInstance()->SetUnionPolicyData(mergeData, afterHandle);

    currentData = afterHandle;
    mergeData = afterMerge;
    return ERR_OK;
}
} // namespace EDM
} // namespace OHOS
