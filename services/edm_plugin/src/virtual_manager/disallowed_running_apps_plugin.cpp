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

#include "disallowed_running_apps_plugin.h"

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "iplugin_manager.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(DisallowedRunningAppsPlugin::GetPlugin());

void DisallowedRunningAppsPlugin::InitPlugin(
    std::shared_ptr<IPluginTemplate<DisallowedRunningAppsPlugin, std::vector<std::string>>> ptr)
{
    EDMLOGI("DisallowedRunningAppsPlugin InitPlugin");
    ptr->InitAttribute(EdmInterfaceCode::DISALLOWED_RUNNING_APPS, PolicyName::POLICY_DISALLOWED_RUNNING_APPS,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_VIRTUAL, IPlugin::PermissionType::SUPER_DEVICE_ADMIN, true);
    ptr->SetSerializer(ArrayStringSerializer::GetInstance());
    ptr->SetOnHandlePolicyListener(&DisallowedRunningAppsPlugin::OnBasicSetPolicy, FuncOperateType::SET);
    ptr->SetOnHandlePolicyListener(&DisallowedRunningAppsPlugin::OnBasicRemovePolicy, FuncOperateType::REMOVE);
    ptr->SetOnAdminRemoveListener(&DisallowedRunningAppsPlugin::OnBasicAdminRemove);
    maxListSize_ = EdmConstants::APPID_MAX_SIZE;
    overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
}

/*
 * Downstream dispose delivery (BundleBrokerInfoManager::SetDispose/DeleteDispose) is implemented by
 * the closed-source extension plugin registered via AddExtensionPlugin with ExecuteStrategy::REPLACE
 * in the vendor repository. The open-source side only persists and queries the list.
 */
ErrCode DisallowedRunningAppsPlugin::SetOtherModulePolicy(const std::vector<std::string> &data, int32_t userId,
    std::vector<std::string> &failedData)
{
    EDMLOGI("DisallowedRunningAppsPlugin SetOtherModulePolicy delta size = %{public}zu", data.size());
    return ERR_OK;
}

ErrCode DisallowedRunningAppsPlugin::RemoveOtherModulePolicy(const std::vector<std::string> &data, int32_t userId,
    std::vector<std::string> &failedData)
{
    EDMLOGI("DisallowedRunningAppsPlugin RemoveOtherModulePolicy delta size = %{public}zu", data.size());
    return ERR_OK;
}
} // namespace EDM
} // namespace OHOS
