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

#ifndef INTERFACES_INNER_API_BUNDLE_MANAGER_INCLUDE_INSTALL_INHOUSE_APPS_SERIALIZER_H
#define INTERFACES_INNER_API_BUNDLE_MANAGER_INCLUDE_INSTALL_INHOUSE_APPS_SERIALIZER_H

#include <string>
#include <vector>

#include "ipolicy_serializer.h"
#include "singleton.h"

namespace OHOS {
namespace EDM {
struct InstallInhouseModuleInfo {
    std::string name;
    int32_t fd = -1;
};

/*
 * One inhouse install request, which is the appInfo object the caller submits: manifest is the
 * JSON text of the manifest object and carries the bundle name of the application to install,
 * moduleInfos are the offline packages. A single request installs a single application.
 */
struct InstallInhouseAppsInfo {
    std::string manifest;
    // Distinguishes "moduleInfos not provided" from "provided as an empty array", so the offline
    // packages the caller meant to submit are forwarded without being flattened by EDM.
    bool hasModuleInfos = false;
    std::vector<InstallInhouseModuleInfo> moduleInfos;
    int32_t userId = 0;
};

/*
 * Policy data serializer of the inhouse silent install request.
 */
class InstallInhouseAppsSerializer : public IPolicySerializer<InstallInhouseAppsInfo>,
    public DelayedSingleton<InstallInhouseAppsSerializer> {
public:
    bool Deserialize(const std::string &jsonString, InstallInhouseAppsInfo &dataObj) override;

    bool Serialize(const InstallInhouseAppsInfo &dataObj, std::string &jsonString) override;

    bool GetPolicy(MessageParcel &data, InstallInhouseAppsInfo &result) override;

    bool WritePolicy(MessageParcel &reply, InstallInhouseAppsInfo &result) override;

    bool MergePolicy(std::vector<InstallInhouseAppsInfo> &data, InstallInhouseAppsInfo &result) override;
};
} // namespace EDM
} // namespace OHOS

#endif // INTERFACES_INNER_API_BUNDLE_MANAGER_INCLUDE_INSTALL_INHOUSE_APPS_SERIALIZER_H
