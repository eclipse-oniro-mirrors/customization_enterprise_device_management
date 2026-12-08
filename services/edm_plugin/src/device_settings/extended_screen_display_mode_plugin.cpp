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

#include "extended_screen_display_mode_plugin.h"

#include <vector>

#include "display_manager.h"
#include "dm_common.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "iplugin_manager.h"
#include "screen.h"
#include "screen_manager.h"

namespace OHOS {
namespace EDM {
namespace {
constexpr int32_t EXTEND_POLICY_MIRROR = 0;
constexpr int32_t EXTEND_POLICY_EXTEND = 1;
// Screen id 0 means applying the policy to all extended screens.
constexpr std::uint64_t ALL_SCREENS_ID = 0;
constexpr size_t MIN_MULTI_SCREEN_COUNT = 2;
}

const bool REGISTER_RESULT =
    IPluginManager::GetInstance()->AddPlugin(std::make_shared<ExtendedScreenDisplayModePlugin>());

ExtendedScreenDisplayModePlugin::ExtendedScreenDisplayModePlugin()
{
    EDMLOGI("ExtendedScreenDisplayModePlugin InitPlugin...");
    std::map<IPlugin::PermissionType, std::string> typePermissions;
    typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SETTINGS);
    policyCode_ = EdmInterfaceCode::EXTENDED_SCREEN_DISPLAY_MODE;
    policyName_ = PolicyName::POLICY_EXTENDED_SCREEN_DISPLAY_MODE;
    permissionConfig_ = IPlugin::PolicyPermissionConfig(typePermissions, IPlugin::ApiType::PUBLIC);
    // Runtime-only policy: it becomes invalid after reboot and is never persisted.
    needSave_ = false;
}

ErrCode ExtendedScreenDisplayModePlugin::QueryAllScreens(std::vector<sptr<Rosen::Screen>> &screens)
{
    auto dmRet = Rosen::ScreenManager::GetInstance().GetAllScreens(screens);
    if (dmRet != Rosen::DMError::DM_OK) {
        EDMLOGE("ExtendedScreenDisplayModePlugin QueryAllScreens failed ret=%{public}d",
            static_cast<int32_t>(dmRet));
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}

Rosen::ScreenId ExtendedScreenDisplayModePlugin::ResolveMainScreenId(
    const std::vector<sptr<Rosen::Screen>> &screens)
{
    Rosen::ScreenId mainScreenId = Rosen::DisplayManager::GetInstance().GetDefaultDisplayId();
    if (mainScreenId == Rosen::DISPLAY_ID_INVALID) {
        mainScreenId = screens[0]->GetId();
    }
    return mainScreenId;
}

bool ExtendedScreenDisplayModePlugin::IsScreenPresent(const std::vector<sptr<Rosen::Screen>> &screens,
    std::uint64_t screenId)
{
    for (const auto &screen : screens) {
        if (screen != nullptr && screen->GetId() == screenId) {
            return true;
        }
    }
    return false;
}

Rosen::MultiScreenMode ExtendedScreenDisplayModePlugin::ToMultiScreenMode(int32_t extendPolicy)
{
    return extendPolicy == EXTEND_POLICY_MIRROR ?
        Rosen::MultiScreenMode::SCREEN_MIRROR : Rosen::MultiScreenMode::SCREEN_EXTEND;
}

ErrCode ExtendedScreenDisplayModePlugin::ApplyPolicyToAllExtendedScreens(
    const std::vector<sptr<Rosen::Screen>> &screens, Rosen::ScreenId mainScreenId,
    Rosen::MultiScreenMode screenMode)
{
    ErrCode result = ERR_OK;
    for (const auto &screen : screens) {
        if (screen == nullptr || screen->GetId() == mainScreenId) {
            continue;
        }
        auto ret = Rosen::ScreenManager::GetInstance().SetMultiScreenMode(
            mainScreenId, screen->GetId(), screenMode);
        if (ret != Rosen::DMError::DM_OK) {
            EDMLOGE("ExtendedScreenDisplayModePlugin set policy failed screen=%{public}llu ret=%{public}d",
                static_cast<unsigned long long>(screen->GetId()), static_cast<int32_t>(ret));
            result = EdmReturnErrCode::EXECUTE_TIME_OUT;
        }
    }
    return result;
}

ErrCode ExtendedScreenDisplayModePlugin::ApplyDisplayMode(std::uint64_t screenId, int32_t extendPolicy)
{
    std::vector<sptr<Rosen::Screen>> screens;
    ErrCode ret = QueryAllScreens(screens);
    if (ret != ERR_OK) {
        return ret;
    }
    if (screens.empty()) {
        EDMLOGW("ExtendedScreenDisplayModePlugin::ApplyDisplayMode no screens");
        return screenId == ALL_SCREENS_ID ? EdmReturnErrCode::MAIN_SCREEN_EXTEND_POLICY_NOT_ALLOWED :
            EdmReturnErrCode::SCREEN_NOT_EXIST;
    }

    Rosen::ScreenId mainScreenId = ResolveMainScreenId(screens);
    if (screenId != ALL_SCREENS_ID) {
        if (screenId == mainScreenId) {
            EDMLOGW("ExtendedScreenDisplayModePlugin cannot set main screen id=%{public}llu",
                static_cast<unsigned long long>(screenId));
            return EdmReturnErrCode::MAIN_SCREEN_EXTEND_POLICY_NOT_ALLOWED;
        }
        if (!IsScreenPresent(screens, screenId)) {
            EDMLOGW("ExtendedScreenDisplayModePlugin screen not found id=%{public}llu",
                static_cast<unsigned long long>(screenId));
            return EdmReturnErrCode::SCREEN_NOT_EXIST;
        }
    }
    if (screens.size() < MIN_MULTI_SCREEN_COUNT) {
        EDMLOGW("ExtendedScreenDisplayModePlugin no extended screen, size=%{public}zu", screens.size());
        return EdmReturnErrCode::MAIN_SCREEN_EXTEND_POLICY_NOT_ALLOWED;
    }

    Rosen::MultiScreenMode screenMode = ToMultiScreenMode(extendPolicy);
    if (screenId == ALL_SCREENS_ID) {
        return ApplyPolicyToAllExtendedScreens(screens, mainScreenId, screenMode);
    }
    auto setRet = Rosen::ScreenManager::GetInstance().SetMultiScreenMode(mainScreenId, screenId, screenMode);
    if (setRet != Rosen::DMError::DM_OK) {
        EDMLOGE("ExtendedScreenDisplayModePlugin set policy failed screen=%{public}llu ret=%{public}d",
            static_cast<unsigned long long>(screenId), static_cast<int32_t>(setRet));
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}

ErrCode ExtendedScreenDisplayModePlugin::OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data,
    MessageParcel &reply, HandlePolicyData &policyData, int32_t userId)
{
    std::uint64_t screenId = data.ReadUint64();
    int32_t extendPolicy = data.ReadInt32();
    EDMLOGI("ExtendedScreenDisplayModePlugin OnHandlePolicy screenId=%{public}llu extendPolicy=%{public}d",
        static_cast<unsigned long long>(screenId), extendPolicy);
    if (extendPolicy != EXTEND_POLICY_MIRROR && extendPolicy != EXTEND_POLICY_EXTEND) {
        EDMLOGE("ExtendedScreenDisplayModePlugin invalid extendPolicy %{public}d", extendPolicy);
        return EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED;
    }
    return ApplyDisplayMode(screenId, extendPolicy);
}
} // namespace EDM
} // namespace OHOS
