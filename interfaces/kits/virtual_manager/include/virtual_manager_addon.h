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

#ifndef INTERFACES_KITS_VIRTUAL_MANAGER_INCLUDE_VIRTUAL_MANAGER_ADDON_H
#define INTERFACES_KITS_VIRTUAL_MANAGER_INCLUDE_VIRTUAL_MANAGER_ADDON_H

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_utils.h"
#include "func_code.h"
#include "napi_edm_adapter.h"
#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi/native_node_api.h"
#include "napi_edm_common.h"
#include "napi_edm_error.h"
#include "virtual_manager_proxy.h"

namespace OHOS {
namespace EDM {
struct AsyncVirtualInstallCallbackInfo : AsyncCallbackInfo {
    std::vector<std::string> filePaths;
    int32_t accountId = EdmConstants::DEFAULT_USER_ID;
};

class VirtualManagerAddon {
public:
    VirtualManagerAddon() = default;
    ~VirtualManagerAddon() = default;

    static napi_value Init(napi_env env, napi_value exports);

    static napi_value AddDisallowedInstallApps(napi_env env, napi_callback_info info);
    static napi_value RemoveDisallowedInstallApps(napi_env env, napi_callback_info info);
    static napi_value GetDisallowedInstallApps(napi_env env, napi_callback_info info);
    static napi_value AddAllowedInstallApps(napi_env env, napi_callback_info info);
    static napi_value RemoveAllowedInstallApps(napi_env env, napi_callback_info info);
    static napi_value GetAllowedInstallApps(napi_env env, napi_callback_info info);
    static napi_value AddDisallowedUninstallApps(napi_env env, napi_callback_info info);
    static napi_value RemoveDisallowedUninstallApps(napi_env env, napi_callback_info info);
    static napi_value GetDisallowedUninstallApps(napi_env env, napi_callback_info info);
    static napi_value InstallVirtualApp(napi_env env, napi_callback_info info);
    static void NativeInstallVirtualApp(napi_env env, void *data);

    static napi_value AddDisallowedRunningApps(napi_env env, napi_callback_info info);
    static napi_value RemoveDisallowedRunningApps(napi_env env, napi_callback_info info);
    static napi_value GetDisallowedRunningApps(napi_env env, napi_callback_info info);

private:
    static OHOS::ErrCode ConvertPackageNamesToParcelData(napi_env env, napi_value argv, OHOS::MessageParcel &data,
        const AddonMethodSign &methodSign);
    static napi_value AddOrRemoveDisallowedInstallApps(napi_env env, napi_callback_info info,
        FuncOperateType operateType);
    static napi_value AddOrRemoveAllowedInstallApps(napi_env env, napi_callback_info info,
        FuncOperateType operateType);
    static napi_value AddOrRemoveDisallowedUninstallApps(napi_env env, napi_callback_info info, bool isAdd);
    static int32_t ParsePackageNameArray(napi_env env, std::vector<std::string> &packageNames, napi_value object);
    static OHOS::ErrCode ParseFilePathArray(napi_env env, napi_value arg, std::vector<std::string> &filePaths);

    static napi_value AddOrRemoveDisallowedRunningApps(napi_env env, napi_callback_info info,
        FuncOperateType operateType);
};
} // namespace EDM
} // namespace OHOS

#endif // INTERFACES_KITS_VIRTUAL_MANAGER_INCLUDE_VIRTUAL_MANAGER_ADDON_H
