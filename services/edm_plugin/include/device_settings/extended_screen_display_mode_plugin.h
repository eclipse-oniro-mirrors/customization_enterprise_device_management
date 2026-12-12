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

#ifndef SERVICES_EDM_PLUGIN_INCLUDE_EXTENDED_SCREEN_DISPLAY_MODE_PLUGIN_H
#define SERVICES_EDM_PLUGIN_INCLUDE_EXTENDED_SCREEN_DISPLAY_MODE_PLUGIN_H

#include <cstdint>
#include <vector>

#include "dm_common.h"
#include "iplugin.h"
#include "screen.h"

namespace OHOS {
namespace EDM {
class ExtendedScreenDisplayModePlugin : public IPlugin {
public:
    ExtendedScreenDisplayModePlugin();
    ~ExtendedScreenDisplayModePlugin() override = default;

    ErrCode OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data, MessageParcel &reply,
        HandlePolicyData &policyData, int32_t userId) override;

private:
    // Applies the policy to one extended screen. screenId 0 applies it to all extended screens.
    ErrCode ApplyDisplayMode(std::uint64_t screenId, int32_t extendPolicy);
    // Obtains all screens.
    ErrCode QueryAllScreens(std::vector<sptr<Rosen::Screen>> &screens);
    // Returns the main screen id, falling back to the first screen when the default display is invalid.
    Rosen::ScreenId ResolveMainScreenId(const std::vector<sptr<Rosen::Screen>> &screens);
    bool IsScreenPresent(const std::vector<sptr<Rosen::Screen>> &screens, std::uint64_t screenId);
    Rosen::MultiScreenMode ToMultiScreenMode(int32_t extendPolicy);
    ErrCode ApplyPolicyToAllExtendedScreens(const std::vector<sptr<Rosen::Screen>> &screens,
        Rosen::ScreenId mainScreenId, Rosen::MultiScreenMode screenMode);
};
} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_PLUGIN_INCLUDE_EXTENDED_SCREEN_DISPLAY_MODE_PLUGIN_H
