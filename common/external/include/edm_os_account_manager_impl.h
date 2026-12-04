/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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

#ifndef COMMON_EXTERNAL_INCLUDE_EDM_OS_ACCOUNT_MANAGER_IMPL_H
#define COMMON_EXTERNAL_INCLUDE_EDM_OS_ACCOUNT_MANAGER_IMPL_H

#include "iedm_os_account_manager.h"

namespace OHOS {
namespace EDM {
class EdmOsAccountManagerImpl : public IEdmOsAccountManager {
public:
    ~EdmOsAccountManagerImpl() override = default;
    ErrCode QueryActiveOsAccountIds(std::vector<int32_t> &ids) override;
    ErrCode IsOsAccountExists(int32_t id, bool &isExist) override;
#ifdef OS_ACCOUNT_EDM_ENABLE
    bool GetCallingUserId(int32_t &callerUserId) override;
    bool GetOsAccountType(int32_t id, OHOS::AccountSA::OsAccountType &type) override;
    ErrCode CreateOsAccount(const std::string &name, const OHOS::AccountSA::OsAccountType &type,
        OHOS::AccountSA::OsAccountInfo &osAccountInfo) override;
#endif
    int32_t GetCurrentUserId() override;
};
} // namespace EDM
} // namespace OHOS

#endif // COMMON_EXTERNAL_INCLUDE_EDM_OS_ACCOUNT_MANAGER_IMPL_H
