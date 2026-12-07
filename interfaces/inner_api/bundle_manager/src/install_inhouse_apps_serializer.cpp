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

#include "install_inhouse_apps_serializer.h"

#include "edm_log.h"

namespace OHOS {
namespace EDM {
namespace {
/*
 * Cross-process protocol of EdmInterfaceCode::INSTALL_INHOUSE_APPS (SET), written by the
 * applicationManager addon in this exact order and read here. Once merged, only tail appending
 * behind a presence flag is allowed — never a reorder or a reuse of an existing field slot.
 *
 *   manifest(string), hasModuleInfos(int32), moduleCount(int32),
 *   and per module: name(string), fd
 *
 * One request carries one application, the appInfo object of the public interface. The bundle name
 * of that application is not a field of its own: it travels inside the manifest text, whose
 * app.bundleName the plugin reads out for the downstream request and for the held handles.
 * The submitting admin's package name is deliberately absent as well - the service derives it from
 * the IPC identity, so a value self-reported in the payload could not be trusted.
 *
 * Handles read here stay in the returned structure on failure as well; who closes them, and when,
 * is decided by the plugin, which owns them for the whole request and beyond an accepted task.
 */
bool IsCountInPayloadBound(int32_t count)
{
    return count >= 0 && count <= EdmConstants::DEFAULT_LOOP_MAX_SIZE;
}
} // namespace

bool InstallInhouseAppsSerializer::Deserialize(const std::string &jsonString, InstallInhouseAppsInfo &config)
{
    return true;
}

bool InstallInhouseAppsSerializer::Serialize(const InstallInhouseAppsInfo &config, std::string &jsonString)
{
    return true;
}

bool InstallInhouseAppsSerializer::GetPolicy(MessageParcel &data, InstallInhouseAppsInfo &result)
{
    result.manifest = data.ReadString();
    result.hasModuleInfos = (data.ReadInt32() != 0);
    int32_t moduleCount = data.ReadInt32();
    if (!IsCountInPayloadBound(moduleCount)) {
        EDMLOGE("InstallInhouseAppsSerializer GetPolicy invalid moduleCount: %{public}d", moduleCount);
        return false;
    }
    // Modules are kept exactly as submitted, name and handle pair included. Nothing of the manifest
    // content is reconciled against them - the downstream resolves packages itself.
    for (int32_t i = 0; i < moduleCount; ++i) {
        InstallInhouseModuleInfo module;
        module.name = data.ReadString();
        module.fd = data.ReadFileDescriptor();
        result.moduleInfos.emplace_back(std::move(module));
    }
    return true;
}

bool InstallInhouseAppsSerializer::WritePolicy(MessageParcel &reply, InstallInhouseAppsInfo &result)
{
    return true;
}

bool InstallInhouseAppsSerializer::MergePolicy(std::vector<InstallInhouseAppsInfo> &data,
    InstallInhouseAppsInfo &result)
{
    return true;
}
} // namespace EDM
} // namespace OHOS
