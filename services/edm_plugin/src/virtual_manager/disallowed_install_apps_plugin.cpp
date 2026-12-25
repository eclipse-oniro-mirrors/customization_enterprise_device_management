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

#include "disallowed_install_apps_plugin.h"

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "iplugin_manager.h"
#include "ipolicy_manager.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(DisallowedInstallAppsPlugin::GetPlugin());

namespace {
ErrCode ValidateInstallAppsPackageNames(const std::vector<std::string> &data)
{
    if (data.empty()) {
        EDMLOGE("DisallowedInstallAppsPlugin packageNames is empty");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    for (const auto &packageName : data) {
        if (packageName.empty()) {
            EDMLOGE("DisallowedInstallAppsPlugin packageNames contains empty item");
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
    }
    return ERR_OK;
}
}

void DisallowedInstallAppsPlugin::InitPlugin(
    std::shared_ptr<IPluginTemplate<DisallowedInstallAppsPlugin, std::vector<std::string>>> ptr)
{
    EDMLOGI("DisallowedInstallAppsPlugin InitPlugin");
    ptr->InitAttribute(EdmInterfaceCode::DISALLOWED_INSTALL_APPS, PolicyName::POLICY_DISALLOWED_INSTALL_APPS,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL, IPlugin::PermissionType::SUPER_DEVICE_ADMIN, true);
    ptr->SetSerializer(ArrayStringSerializer::GetInstance());
    ptr->SetOnHandlePolicyListener(&DisallowedInstallAppsPlugin::OnBasicSetPolicy, FuncOperateType::SET);
    ptr->SetOnHandlePolicyListener(&DisallowedInstallAppsPlugin::OnBasicRemovePolicy, FuncOperateType::REMOVE);
    ptr->SetOnAdminRemoveListener(&DisallowedInstallAppsPlugin::OnBasicAdminRemove);
    maxListSize_ = EdmConstants::APPID_MAX_SIZE;
    overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
}

ErrCode DisallowedInstallAppsPlugin::OnBasicSetPolicy(std::vector<std::string> &data, 
    std::vector<std::string> &currentData, std::vector<std::string> &mergeData, int32_t userId)
{
    ErrCode ret = ValidateInstallAppsPackageNames(data);
    if (FAILED(ret)) {
        return ret;
    }
    return BasicArrayStringPlugin::OnBasicSetPolicy(data, currentData, mergeData, userId);
}

ErrCode DisallowedInstallAppsPlugin::OnBasicRemovePolicy(std::vector<std::string> &data, 
    std::vector<std::string> &currentData, std::vector<std::string> &mergeData, int32_t userId)
{
    ErrCode ret = ValidateInstallAppsPackageNames(data);
    if (FAILED(ret)) {
        return ret;
    }
    return BasicArrayStringPlugin::OnBasicRemovePolicy(data, currentData, mergeData, userId);
}

ErrCode DisallowedInstallAppsPlugin::SetOtherModulePolicy(const std::vector<std::string> &data, int32_t userId,
    std::vector<std::string> &failedData)
{
    if (HasConflictPolicy(userId)) {
        EDMLOGE("DisallowedInstallAppsPlugin set policy conflict: allowed install apps is not empty");
        return EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED;
    }
    return ERR_OK;
}

bool DisallowedInstallAppsPlugin::HasConflictPolicy(int32_t userId)
{
    auto policyManager = IPolicyManager::GetInstance();
    std::string policyValue;
    policyManager->GetPolicy("", PolicyName::POLICY_ALLOWED_INSTALL_APPS, policyValue, userId);
    if (!policyValue.empty()) {
        EDMLOGW("DisallowedInstallAppsPlugin policy conflict!");
        return true;
    }
    return false;
}
} // namespace EDM
} // namespace OHOS
