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

#include "install_inhouse_apps_plugin.h"

#include <unistd.h>

#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "iplugin_manager.h"

namespace OHOS {
namespace EDM {

const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(InstallInhouseAppsPlugin::GetPlugin());

void InstallInhouseAppsPlugin::InitPlugin(std::shared_ptr<IPluginTemplate<InstallInhouseAppsPlugin,
    InstallInhouseAppsInfo>> ptr)
{
    EDMLOGI("InstallInhouseAppsPlugin InitPlugin...");
    ptr->InitAttribute(EdmInterfaceCode::INSTALL_INHOUSE_APPS, PolicyName::POLICY_INSTALL_INHOUSE_APPS,
        EdmPermission::PERMISSION_ENTERPRISE_INSTALL_BUNDLE, IPlugin::PermissionType::SUPER_DEVICE_ADMIN, false);
    ptr->SetSerializer(InstallInhouseAppsSerializer::GetInstance());
    ptr->SetOnHandlePolicyListener(&InstallInhouseAppsPlugin::OnSetPolicy, FuncOperateType::SET);
}

ErrCode InstallInhouseAppsPlugin::OnSetPolicy(InstallInhouseAppsInfo &info)
{
    /*
     * Reaching this baseline means no closed-source replacement plugin is installed on the device,
     * so the policy is not supported.
     */
    EDMLOGI("InstallInhouseApps: handled by the closed-source extension plugin");
    // The serializer has already read the offline package handles before OnSetPolicy is called and
    // InstallInhouseAppsInfo does not own them, so they must be closed here on the unsupported path.
    for (auto &moduleInfo : info.moduleInfos) {
        if (moduleInfo.fd >= 0) {
            fdsan_exchange_owner_tag(moduleInfo.fd, 0, EdmConstants::LOG_DOMAINID);
            fdsan_close_with_tag(moduleInfo.fd, EdmConstants::LOG_DOMAINID);
            moduleInfo.fd = -1;
        }
    }
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
}

ErrCode InstallInhouseAppsPlugin::OnGetPolicy(std::string &value, MessageParcel &data,
    MessageParcel &reply, int32_t userId)
{
    reply.WriteInt32(EdmReturnErrCode::INTERFACE_UNSUPPORTED);
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
}
} // namespace EDM
} // namespace OHOS
