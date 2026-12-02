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

#include "allowed_odd_erase_apps_plugin.h"

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "iplugin_manager.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(AllowedOddEraseAppsPlugin::GetPlugin());

void AllowedOddEraseAppsPlugin::InitPlugin(
    std::shared_ptr<IPluginTemplate<AllowedOddEraseAppsPlugin, std::vector<std::string>>> ptr)
{
    EDMLOGI("AllowedOddEraseAppsPlugin InitPlugin...");
    ptr->InitAttribute(EdmInterfaceCode::ALLOWED_ODD_ERASE_APPS, PolicyName::POLICY_ALLOWED_ODD_ERASE_APPS,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION, IPlugin::PermissionType::SUPER_DEVICE_ADMIN, true);
    ptr->SetSerializer(ArrayStringSerializer::GetInstance());
    ptr->SetOnHandlePolicyListener(&AllowedOddEraseAppsPlugin::OnBasicSetPolicy, FuncOperateType::SET);
    ptr->SetOnHandlePolicyListener(&AllowedOddEraseAppsPlugin::OnBasicRemovePolicy, FuncOperateType::REMOVE);
    ptr->SetOnAdminRemoveListener(&AllowedOddEraseAppsPlugin::OnBasicAdminRemove);
    maxListSize_ = EdmConstants::APPID_MAX_SIZE;
    overMaxReturnErrCode_ = EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
}

ErrCode AllowedOddEraseAppsPlugin::OnBasicSetPolicy(std::vector<std::string> &data,
    std::vector<std::string> &currentData, std::vector<std::string> &mergeData, int32_t userId)
{
    if (data.empty()) {
        EDMLOGW("AllowedOddEraseAppsPlugin OnBasicSetPolicy data is empty");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    return BasicArrayStringPlugin::OnBasicSetPolicy(data, currentData, mergeData, userId);
}

ErrCode AllowedOddEraseAppsPlugin::OnBasicRemovePolicy(std::vector<std::string> &data,
    std::vector<std::string> &currentData, std::vector<std::string> &mergeData, int32_t userId)
{
    if (data.empty()) {
        EDMLOGW("AllowedOddEraseAppsPlugin OnBasicRemovePolicy data is empty");
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    return BasicArrayStringPlugin::OnBasicRemovePolicy(data, currentData, mergeData, userId);
}
} // namespace EDM
} // namespace OHOS