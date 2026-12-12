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

#ifndef COMMON_NATIVE_INCLUDE_VIRTUAL_APP_INSTALL_RESULT_H
#define COMMON_NATIVE_INCLUDE_VIRTUAL_APP_INSTALL_RESULT_H

#include <cstdint>
#include <string>

namespace OHOS {
namespace EDM {
/**
 * @brief 虚拟设备应用安装结果，由策略插件通过
 *        IExtraPolicyNotification::NotifyVirtualAppInstallResult 回传。
 */
struct VirtualAppInstallResult {
    /** 被安装的虚拟应用包名 */
    std::string bundleName;
    /** 虚拟应用安装到的 OS 账号 ID */
    int32_t accountId = 0;
    /** 安装状态，取值同 common.InstallationResult.result，0 表示成功 */
    int32_t status = 0;
    /** 插件回传的详细错误信息，成功时为空串，超过
     *  EdmConstants::VIRTUAL_INSTALL_ERR_MSG_MAX_SIZE 字节会被截断 */
    std::string errMsg;
};

} // namespace EDM
} // namespace OHOS

#endif // COMMON_NATIVE_INCLUDE_VIRTUAL_APP_INSTALL_RESULT_H
