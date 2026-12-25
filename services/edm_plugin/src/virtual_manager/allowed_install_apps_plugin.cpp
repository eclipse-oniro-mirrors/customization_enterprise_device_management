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

#include "allowed_install_apps_plugin.h"

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "iplugin_manager.h"
#include "ipolicy_manager.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(AllowedInstallAppsPlugin::GetPlugin());

namespace {
ErrCode ValidateInstallAppsPackageNames(const std::vector<std::string> &data)
{
    if (data.empty()) {
        EDMLOGE("AllowedInstallAppsPlugin packageNames is empty");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    for (const auto &packageName : data) {
        if (packageName.empty()) {
            EDMLOGE("AllowedInstallAppsPlugin packageNames contains empty item");
            return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
        }
    }
    return ERR_OK;
}
}

void AllowedInstallAppsPlugin::InitPlugin(
    std::shared_ptr<IPluginTemplate<AllowedInstallAppsPlugin, std::vector<std::string>>> ptr)
{
    EDMLOGI("AllowedInstallAppsPlugin InitPlugin");
    ptr->InitAttribute(EdmInterfaceCode::ALLOWED_INSTALL_APPS, PolicyName::POLICY_ALLOWED_INSTALL_APPS,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL, IPlugin::PermissionType::SUPER_DEVICE_ADMIN, true);
    ptr->SetSerializer(ArrayStringSerializer::GetInstance());
    ptr->SetOnHandlePolicyListener(&AllowedInstallAppsPlugin::OnBasicSetPolicy, FuncOperateType::SET);
    ptr->SetOnHandlePolicyListener(&AllowedInstallAppsPlugin::OnBasicRemovePolicy, FuncOperateType::REMOVE);
    ptr->SetOnAdminRemoveListener(&AllowedInstallAppsPlugin::OnBasicAdminRemove);
    maxListSize_ = EdmConstants::APPID_MAX_SIZE;
    overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
}

ErrCode AllowedInstallAppsPlugin::OnBasicSetPolicy(std::vector<std::string> &data, 
    std::vector<std::string> &currentData, std::vector<std::string> &mergeData, int32_t userId)
{
    ErrCode ret = ValidateInstallAppsPackageNames(data);
    if (FAILED(ret)) {
        return ret;
    }
    return BasicArrayStringPlugin::OnBasicSetPolicy(data, currentData, mergeData, userId);
}

ErrCode AllowedInstallAppsPlugin::OnBasicRemovePolicy(std::vector<std::string> &data, 
    std::vector<std::string> &currentData, std::vector<std::string> &mergeData, int32_t userId)
{
    ErrCode ret = ValidateInstallAppsPackageNames(data);
    if (FAILED(ret)) {
        return ret;
    }
    return BasicArrayStringPlugin::OnBasicRemovePolicy(data, currentData, mergeData, userId);
}

ErrCode AllowedInstallAppsPlugin::SetOtherModulePolicy(const std::vector<std::string> &data, int32_t userId,
    std::vector<std::string> &failedData)
{
    if (HasConflictPolicy(userId)) {
        EDMLOGE("AllowedInstallAppsPlugin set policy conflict: disallowed install apps is not empty");
        return EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED;
    }
    return ERR_OK;
}

bool AllowedInstallAppsPlugin::HasConflictPolicy(int32_t userId)
{
    auto policyManager = IPolicyManager::GetInstance();
    std::string policyValue;
    policyManager->GetPolicy("", PolicyName::POLICY_DISALLOWED_INSTALL_APPS, policyValue, userId);
    if (!policyValue.empty()) {
        EDMLOGW("AllowedInstallAppsPlugin policy conflict!");
        return true;
    }
    return false;
}
} // namespace EDM
} // namespace OHOS
