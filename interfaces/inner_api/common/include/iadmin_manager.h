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

#ifndef INTERFACES_INNER_API_COMMON_INCLUDE_IADMIN_MANAGER_H
#define INTERFACES_INNER_API_COMMON_INCLUDE_IADMIN_MANAGER_H

#include <string>
#include <utility>
#include <vector>

#include "admin_type.h"
#include "errors.h"

namespace OHOS {
namespace EDM {
class IAdminManager {
public:
    virtual ~IAdminManager() = default;

    static IAdminManager *GetInstance();

    virtual AdminType GetAdminTypeByName(const std::string &bundleName, int32_t userId);

    virtual void GetAdminPackageNames(std::vector<std::string> &packageNames, int32_t currentUserId) {}

    virtual void GetKeepAliveByodAdmins(std::vector<std::pair<std::string, int32_t>> &admins) {}

    virtual ErrCode SaveSubscribeEvents(const std::vector<uint32_t> &events, const std::string &bundleName,
        int32_t userId)
    {
        return ERR_OK;
    }

    virtual ErrCode RemoveSubscribeEvents(const std::vector<uint32_t> &events, const std::string &bundleName,
        int32_t userId)
    {
        return ERR_OK;
    }

    static IAdminManager* adminManagerInstance_;
};

} // namespace EDM
} // namespace OHOS

#endif // INTERFACES_INNER_API_COMMON_INCLUDE_IADMIN_MANAGER_H
