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

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "array_string_serializer.h"
#include "directory_ex.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"

namespace {
const std::u16string DESCRIPTOR = u"ohos.edm.IEnterpriseDeviceMgr";
const std::string SEPARATOR = "/";
}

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

int32_t VirtualManagerProxy::AddOrRemoveDisallowedInstallApps(MessageParcel &data, FuncOperateType operateType)
{
    EDMLOGD("VirtualManagerProxy::AddOrRemoveDisallowedInstallApps");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(operateType),
        EdmInterfaceCode::DISALLOWED_INSTALL_APPS);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t VirtualManagerProxy::GetDisallowedInstallApps(MessageParcel &data, std::vector<std::string> &apps)
{
    EDMLOGD("VirtualManagerProxy::GetDisallowedInstallApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    int32_t ret = proxy->GetPolicyNew(EdmInterfaceCode::DISALLOWED_INSTALL_APPS, data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicyNew fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&apps);
    return ERR_OK;
}

int32_t VirtualManagerProxy::GetDisallowedInstallApps(int32_t userId, QueryPolicy queryPolicy,
    std::vector<std::string> &apps)
{
    EDMLOGD("VirtualManagerProxy::GetDisallowedInstallApps userId:%{public}d", userId);
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(userId);
    data.WriteInt32(static_cast<int32_t>(queryPolicy));
    return GetDisallowedInstallApps(data, apps);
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

int32_t VirtualManagerProxy::GetAllowedInstallApps(int32_t userId, QueryPolicy queryPolicy,
    std::vector<std::string> &apps)
{
    EDMLOGD("VirtualManagerProxy::GetAllowedInstallApps userId:%{public}d", userId);
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(userId);
    data.WriteInt32(static_cast<int32_t>(queryPolicy));
    return GetAllowedInstallApps(data, apps);
}
int32_t VirtualManagerProxy::AddDisallowedUninstallApps(MessageParcel &data)
{
    EDMLOGI("VirtualManagerProxy::AddDisallowedUninstallApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS);
    return proxy->HandleDevicePolicyNew(funcCode, data);
}

int32_t VirtualManagerProxy::RemoveDisallowedUninstallApps(MessageParcel &data)
{
    EDMLOGI("VirtualManagerProxy::RemoveDisallowedUninstallApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::REMOVE,
        EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS);
    return proxy->HandleDevicePolicyNew(funcCode, data);
}

int32_t VirtualManagerProxy::GetDisallowedUninstallApps(MessageParcel &data, MessageParcel &reply)
{
    EDMLOGI("VirtualManagerProxy::GetDisallowedUninstallApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    int32_t ret = proxy->GetPolicyNew(EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS, data, reply);
    if (ret != ERR_OK) {
        EDMLOGW("VirtualManagerProxy:GetDisallowedUninstallApps fail. %{public}d", ret);
        return ret;
    }
    return ERR_OK;
}

int32_t VirtualManagerProxy::GetDisallowedUninstallAppSync(std::vector<std::string> &packageNames,
    int32_t accountId)
{
    EDMLOGI("VirtualManagerProxy::GetDisallowedUninstallAppSync accountId=%{public}d", accountId);
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(accountId);
    data.WriteInt32(static_cast<int32_t>(QueryPolicy::ALL));
    int32_t ret = proxy->GetPolicyNew(EdmInterfaceCode::DISALLOWED_UNINSTALL_APPS, data, reply);
    if (ret != ERR_OK) {
        EDMLOGW("VirtualManagerProxy:GetDisallowedUninstallAppSync fail. %{public}d", ret);
        return ret;
    }
    if (!ArrayStringSerializer::GetInstance()->GetPolicy(reply, packageNames)) {
        EDMLOGE("VirtualManagerProxy:GetDisallowedUninstallAppSync GetPolicy failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}

ErrCode VirtualManagerProxy::OpenVirtualAppFile(const std::string &filePath, std::string &realPath, int32_t &fd)
{
    if (!PathToRealPath(filePath, realPath)) {
        EDMLOGE("InstallVirtualApp failed due to invalid filePath");
        return EdmReturnErrCode::INVALID_PATH;
    }
    size_t pos = realPath.find_last_of(SEPARATOR);
    if (pos == std::string::npos || pos == realPath.size() - 1) {
        EDMLOGE("InstallVirtualApp failed due to invalid file name");
        return EdmReturnErrCode::INVALID_PATH;
    }
    fd = open(realPath.c_str(), O_RDONLY);
    if (fd < 0) {
        EDMLOGE("InstallVirtualApp open file failed, errno=%{public}d", errno);
        return EdmReturnErrCode::INVALID_PATH;
    }
    fdsan_exchange_owner_tag(fd, 0, EdmConstants::LOG_DOMAINID);
    return ERR_OK;
}

int32_t VirtualManagerProxy::InstallVirtualApp(std::vector<std::string> &filePaths, int32_t accountId)
{
    EDMLOGI("VirtualManagerProxy::InstallVirtualApp called");
    if (filePaths.empty()) {
        EDMLOGE("InstallVirtualApp failed due to empty filePaths");
        return EdmReturnErrCode::INVALID_PATH;
    }
    if (filePaths.size() > EdmConstants::VIRTUAL_INSTALL_APPS_MAX_SIZE) {
        EDMLOGE("InstallVirtualApp failed due to too many filePaths: %{public}zu", filePaths.size());
        return EdmReturnErrCode::INSTALL_APP_PACKAGE_NUMBER_UPPER_LIMIT;
    }
    std::vector<std::string> realPaths;
    std::vector<int32_t> fds;
    for (const auto &filePath : filePaths) {
        std::string realPath;
        int32_t fd = -1;
        ErrCode openRet = OpenVirtualAppFile(filePath, realPath, fd);
        if (openRet != ERR_OK) {
            for (const auto &openedFd : fds) {
                fdsan_close_with_tag(openedFd, EdmConstants::LOG_DOMAINID);
            }
            return openRet;
        }
        realPaths.emplace_back(realPath);
        fds.emplace_back(fd);
    }
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(accountId);
    bool parcelOk = data.WriteStringVector(realPaths) &&
        data.WriteInt32(static_cast<int32_t>(fds.size()));
    for (size_t i = 0; i < fds.size(); i++) {
        if (parcelOk && !data.WriteFileDescriptor(fds[i])) {
            EDMLOGE("InstallVirtualApp write fd failed, index=%{public}zu", i);
            parcelOk = false;
        }
        if (!parcelOk) {
            for (size_t j = i; j < fds.size(); j++) {
                fdsan_close_with_tag(fds[j], EdmConstants::LOG_DOMAINID);
            }
            return EdmReturnErrCode::EXECUTE_TIME_OUT;
        }
        fdsan_close_with_tag(fds[i], EdmConstants::LOG_DOMAINID);
    }
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::VIRTUAL_INSTALL);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t VirtualManagerProxy::AddOrRemoveDisallowedRunningApps(MessageParcel &data, FuncOperateType operateType)
{
    EDMLOGD("VirtualManagerProxy::AddOrRemoveDisallowedRunningApps");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(operateType),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t VirtualManagerProxy::GetDisallowedRunningApps(MessageParcel &data, std::vector<std::string> &apps)
{
    EDMLOGD("VirtualManagerProxy::GetDisallowedRunningApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    int32_t ret = proxy->GetPolicyNew(EdmInterfaceCode::DISALLOWED_RUNNING_APPS, data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicyNew fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&apps);
    return ERR_OK;
}

int32_t VirtualManagerProxy::GetDisallowedRunningApps(int32_t userId, QueryPolicy queryPolicy,
    std::vector<std::string> &apps)
{
    EDMLOGD("VirtualManagerProxy::GetDisallowedRunningApps userId:%{public}d", userId);
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(userId);
    data.WriteInt32(static_cast<int32_t>(queryPolicy));
    return GetDisallowedRunningApps(data, apps);
}
} // namespace EDM
} // namespace OHOS
