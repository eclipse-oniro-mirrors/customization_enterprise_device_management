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

#include "ability_controller.h"

#include "admin_manager.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_log.h"
#include "ipc_skeleton.h"
#include "permission_checker.h"

namespace OHOS {
namespace EDM {
ErrCode AbilityController::StartAbilityByAdmin(const AAFwk::Want &want, int32_t userId)
{
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
}

bool AbilityController::VerifyPermission(const std::string &callerName)
{
    return true;
}

ErrCode AbilityController::VerifyConnectPermission(const std::string &callerName)
{
    EDMLOGE("VerifyConnectPermission not supported for non-AppServiceExtension ability");
    return EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_INVALID_TYPE;
}

ErrCode AbilityController::ConnectAbility(const AAFwk::Want &want, int32_t accountId,
    const sptr<IEdmConnectionCallback> &callback, const std::string &adminBundleName,
    int32_t &connectionId)
{
#ifdef FEATURE_PHONE_PAD_ONLY
    EDMLOGE("ConnectAbility not supported for non-AppServiceExtension ability");
    return EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_INVALID_TYPE;
#else
    EDMLOGW("AbilityController::ConnectAbility Unsupported Capabilities.");
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
#endif
}

ErrCode AbilityController::DisconnectAbility(int32_t connectionId)
{
#ifdef FEATURE_PHONE_PAD_ONLY
    EDMLOGE("DisconnectAbility not supported for non-AppServiceExtension ability");
    return EdmReturnErrCode::CONNECT_APP_SERVICE_EXTENSION_INVALID_TYPE;
#else
    EDMLOGW("AbilityController::ConnectAbility Unsupported Capabilities.");
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
#endif
}
} // namespace EDM
} // namespace OHOS