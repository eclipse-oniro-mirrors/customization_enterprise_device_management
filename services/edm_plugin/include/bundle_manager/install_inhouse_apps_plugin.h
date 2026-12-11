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

#ifndef SERVICES_EDM_PLUGIN_BUNDLE_MANAGER_INSTALL_INHOUSE_APPS_PLUGIN_H
#define SERVICES_EDM_PLUGIN_BUNDLE_MANAGER_INSTALL_INHOUSE_APPS_PLUGIN_H

#include "install_inhouse_apps_serializer.h"
#include "plugin_singleton.h"

namespace OHOS {
namespace EDM {

/*
 * Registration shell of the inhouse silent install policy.
 *
 * The request handling is implemented by the closed-source replacement plugin, which registers
 * itself as the extension of this policy. This class only publishes the policy code, name,
 * permission and serializer so that the plugin manager can route
 * EdmInterfaceCode::INSTALL_INHOUSE_APPS and so that permission checking keeps working when no
 * extension is installed.
 */
class InstallInhouseAppsPlugin : public PluginSingleton<InstallInhouseAppsPlugin, InstallInhouseAppsInfo> {
public:
    void InitPlugin(std::shared_ptr<IPluginTemplate<InstallInhouseAppsPlugin, InstallInhouseAppsInfo>> ptr) override;
    ErrCode OnSetPolicy(InstallInhouseAppsInfo &info);
    ErrCode OnGetPolicy(std::string &value, MessageParcel &data, MessageParcel &reply, int32_t userId) override;
};
} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_PLUGIN_BUNDLE_MANAGER_INSTALL_INHOUSE_APPS_PLUGIN_H
