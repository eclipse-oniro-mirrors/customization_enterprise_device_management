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

#ifndef INTERFACES_INNER_API_VIRTUAL_MANAGER_INCLUDE_VIRTUAL_MANAGER_PROXY_H
#define INTERFACES_INNER_API_VIRTUAL_MANAGER_INCLUDE_VIRTUAL_MANAGER_PROXY_H

#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "edm_constants.h"
#include "enterprise_device_mgr_proxy.h"
#include "func_code.h"
#include "message_parcel.h"

namespace OHOS {
namespace EDM {
class VirtualManagerProxy {
public:
    static std::shared_ptr<VirtualManagerProxy> GetVirtualManagerProxy();
    int32_t AddOrRemoveDisallowedInstallApps(MessageParcel &data, FuncOperateType operateType);
    int32_t GetDisallowedInstallApps(MessageParcel &data, std::vector<std::string> &apps);
    int32_t GetDisallowedInstallApps(int32_t userId, QueryPolicy queryPolicy,
        std::vector<std::string> &apps);
    int32_t AddOrRemoveAllowedInstallApps(MessageParcel &data, FuncOperateType operateType);
    int32_t GetAllowedInstallApps(MessageParcel &data, std::vector<std::string> &apps);
    int32_t GetAllowedInstallApps(int32_t userId, QueryPolicy queryPolicy,
        std::vector<std::string> &apps);
    int32_t AddDisallowedUninstallApps(MessageParcel &data);
    int32_t RemoveDisallowedUninstallApps(MessageParcel &data);
    int32_t GetDisallowedUninstallApps(MessageParcel &data, MessageParcel &reply);
    int32_t GetDisallowedUninstallAppSync(std::vector<std::string> &packageNames, int32_t accountId);

    int32_t InstallVirtualApp(std::vector<std::string> &filePaths, int32_t accountId);

    int32_t AddOrRemoveDisallowedRunningApps(MessageParcel &data, FuncOperateType operateType);
    int32_t GetDisallowedRunningApps(MessageParcel &data, std::vector<std::string> &apps);
    int32_t GetDisallowedRunningApps(int32_t userId, QueryPolicy queryPolicy,
        std::vector<std::string> &apps);
private:
    static ErrCode OpenVirtualAppFile(const std::string &filePath, std::string &realPath, int32_t &fd);
    static std::shared_ptr<VirtualManagerProxy> instance_;
    static std::once_flag flag_;
};
} // namespace EDM
} // namespace OHOS
#endif // INTERFACES_INNER_API_VIRTUAL_MANAGER_INCLUDE_VIRTUAL_MANAGER_PROXY_H
