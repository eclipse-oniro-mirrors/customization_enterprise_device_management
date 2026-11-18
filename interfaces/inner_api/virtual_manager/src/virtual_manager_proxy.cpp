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

#include "virtual_manager_proxy.h"

#include "edm_ipc_interface_code.h"
#include "edm_log.h"

namespace OHOS {
namespace EDM {
std::shared_ptr<VirtualManagerProxy> VirtualManagerProxy::instance_ = nullptr;
std::once_flag VirtualManagerProxy::flag_;

std::shared_ptr<VirtualManagerProxy> VirtualManagerProxy::GetVirtualManagerProxy()
{
    std::call_once(flag_, []() {
        if (instance_ == nullptr) {
            instance_ = std::make_shared<VirtualManagerProxy>();
        }
    });
    return instance_;
}

int32_t VirtualManagerProxy::AddOrRemoveDisallowedUninstallApps(MessageParcel &data, FuncOperateType operateType)
{
    EDMLOGD("VirtualManagerProxy::AddOrRemoveDisallowedUninstallApps");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(operateType),
        EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t VirtualManagerProxy::GetDisallowedUninstallApps(MessageParcel &data, std::vector<std::string> &apps)
{
    EDMLOGD("VirtualManagerProxy::GetDisallowedUninstallApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    int32_t ret = proxy->GetPolicyNew(EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS, data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicyNew fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&apps);
    return ERR_OK;
}

int32_t VirtualManagerProxy::AddOrRemoveAllowedInstallApps(MessageParcel &data, FuncOperateType operateType)
{
    EDMLOGD("VirtualManagerProxy::AddOrRemoveAllowedInstallApps");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(operateType),
        EdmInterfaceCode::ALLOWED_INSTALL_APPS);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t VirtualManagerProxy::GetAllowedInstallApps(MessageParcel &data, std::vector<std::string> &apps)
{
    EDMLOGD("VirtualManagerProxy::GetAllowedInstallApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    int32_t ret = proxy->GetPolicyNew(EdmInterfaceCode::ALLOWED_INSTALL_APPS, data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicyNew fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&apps);
    return ERR_OK;
}
} // namespace EDM
} // namespace OHOS
