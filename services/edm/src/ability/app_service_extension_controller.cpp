/*
 * Copyright (c) 2025-2025 Huawei Device Co., Ltd.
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

#include "app_service_extension_controller.h"

#include "ability_manager_client.h"
#include "app_service_connection_manager.h"
#include "edm_errors.h"
#include "edm_log.h"
#include "ipc_skeleton.h"
#include "permission_checker.h"

namespace OHOS {
namespace EDM {
ErrCode AppServiceExtensionController::StartAbilityByAdmin(const AAFwk::Want &want, int32_t userId)
{
    auto ret = AAFwk::AbilityManagerClient::GetInstance()->StartExtensionAbility(want, nullptr, userId,
        AppExecFwk::ExtensionAbilityType::APP_SERVICE);
    if (FAILED(ret)) {
        EDMLOGE("AppServiceExtensionController::StartAbilityByAdmin fail ret: %{public}d", ret);
        return ret;
    }
    return ERR_OK;
}

bool AppServiceExtensionController::VerifyPermission(const std::string &callerName)
{
    if (callerName == abilityInfo_.bundleName) {
        return true;
    }

    return abilityInfo_.visible;
}

ErrCode AppServiceExtensionController::VerifyConnectPermission(const std::string &callerName)
{
    if (callerName == abilityInfo_.bundleName) {
        return ERR_OK;
    }

    if (!abilityInfo_.visible) {
        EDMLOGE("VerifyConnectPermission: target ability not visible");
        return EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_NOT_VISIBLE;
    }

    if (abilityInfo_.permissions.empty()) {
        return ERR_OK;
    }

    Security::AccessToken::AccessTokenID tokenId = IPCSkeleton::GetCallingTokenID();
    for (const auto &permission : abilityInfo_.permissions) {
        if (!PermissionChecker::GetInstance()->VerifyCallingPermission(tokenId, permission)) {
            EDMLOGE("VerifyConnectPermission: %{public}s DENIED", permission.c_str());
            return EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_PERMISSION_DENIED;
        }
    }
    return ERR_OK;
}

ErrCode AppServiceExtensionController::ConnectAbility(const AAFwk::Want &want, int32_t accountId,
    const sptr<IEdmConnectionCallback> &callback, const std::string &adminBundleName,
    int32_t &connectionId)
{
#ifdef FEATURE_PHONE_PAD_ONLY
    auto indirectCallerInfo = std::make_shared<AAFwk::IndirectCallerInfo>();
    indirectCallerInfo->tokenId = IPCSkeleton::GetCallingTokenID();
    indirectCallerInfo->callerUid = IPCSkeleton::GetCallingUid();
    indirectCallerInfo->callerPid = IPCSkeleton::GetCallingPid();
    return AppServiceConnectionManager::GetInstance().ConnectAppServiceExtensionAbilityByOsAccount(
        want, accountId, callback, adminBundleName, indirectCallerInfo, connectionId);
#else
    EDMLOGW("AppServiceExtensionController::ConnectAbility Unsupported Capabilities.");
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
#endif
}

ErrCode AppServiceExtensionController::DisconnectAbility(int32_t connectionId)
{
#ifdef FEATURE_PHONE_PAD_ONLY
    return AppServiceConnectionManager::GetInstance().DisconnectAppServiceExtensionAbility(connectionId);
#else
    EDMLOGW("AppServiceExtensionController::DisconnectAbility Unsupported Capabilities.");
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
#endif
}
} // namespace EDM
} // namespace OHOS