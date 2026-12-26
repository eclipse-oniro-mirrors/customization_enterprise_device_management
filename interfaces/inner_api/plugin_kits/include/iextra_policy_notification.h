/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#ifndef SERVICES_EDM_INCLUDE_EDM_IEXTRA_POLICY_NOTIFICATION_H
#define SERVICES_EDM_INCLUDE_EDM_IEXTRA_POLICY_NOTIFICATION_H

#include <string>
#include "edm_constants.h"
#include "edm_errors.h"
#include "virtual_app_install_result.h"

namespace OHOS {
namespace EDM {
class IExtraPolicyNotification {
public:
    static IExtraPolicyNotification *GetInstance();
    
    virtual ErrCode Notify(const std::string &adminName, int32_t userId, bool isSuccess)
    {
        return ERR_OK;
    }

    virtual ErrCode ReportKeyEvent(const std::string &adminName, int32_t userId, const std::string &keyEvent)
    {
        return ERR_OK;
    }

    /**
     * @brief Notify the admin extension that a virtual app installation finished, the notification is
     *        relayed to the JS callback onVirtualAppInstallResult(bundleName, accountId, result).
     *        When the installation failed and result.errMsg is not empty, errMsg replaces
     *        result.message of the JS callback.
     * @param adminName Package name of the admin which initiated the virtual app installation.
     * @param userId OS account id where the admin resides.
     * @param installResult Installation result reported by the plugin, see VirtualAppInstallResult;
     *        errMsg is truncated to EdmConstants::VIRTUAL_INSTALL_ERR_MSG_MAX_SIZE bytes.
     * @return ERR_OK on success, other error codes on failure.
     */
    virtual ErrCode NotifyVirtualAppInstallResult(const std::string &adminName, int32_t userId,
        const VirtualAppInstallResult &installResult)
    {
        return ERR_OK;
    }

    virtual bool NotifyPolicyChanged(const std::string &interfaceName, const std::string &parameters)
    {
        return true;
    }

    virtual bool NotifyControlPanelRestrictedChanged()
    {
        return true;
    }

    static IExtraPolicyNotification* instance_;
};

} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_INCLUDE_EDM_IEXTRA_POLICY_NOTIFICATION_H
