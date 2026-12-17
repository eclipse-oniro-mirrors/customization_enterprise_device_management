/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "application_manager_proxy.h"

#include <algorithm>

#include "edm_bundle_manager_impl.h"
#include "edm_constants.h"
#include "edm_log.h"
#include "edm_os_account_manager_impl.h"
#include "func_code.h"
#include "message_parcel_utils.h"

namespace OHOS {
namespace EDM {
std::shared_ptr<ApplicationManagerProxy> ApplicationManagerProxy::instance_ = nullptr;
std::once_flag ApplicationManagerProxy::flag_;
const std::u16string DESCRIPTOR = u"ohos.edm.IEnterpriseDeviceMgr";

std::shared_ptr<ApplicationManagerProxy> ApplicationManagerProxy::GetApplicationManagerProxy()
{
    std::call_once(flag_, []() {
        if (instance_ == nullptr) {
            instance_ = std::make_shared<ApplicationManagerProxy>();
        }
    });
    return instance_;
}

int32_t ApplicationManagerProxy::AddDisallowedRunningBundles(AppExecFwk::ElementName &admin,
    std::vector<std::string> &bundles, int32_t userId, bool isSync)
{
    EDMLOGD("ApplicationManagerProxy::AddDisallowedRunningBundles");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::DISALLOW_RUNNING_BUNDLES);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteParcelable(&admin);
    data.WriteString(isSync ? EdmConstants::PERMISSION_TAG_VERSION_12 : EdmConstants::PERMISSION_TAG_VERSION_11);
    data.WriteStringVector(bundles);
    return proxy->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::RemoveDisallowedRunningBundles(AppExecFwk::ElementName &admin,
    std::vector<std::string> &bundles, int32_t userId, bool isSync)
{
    EDMLOGD("ApplicationManagerProxy::RemoveDisallowedRunningBundles");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::DISALLOW_RUNNING_BUNDLES);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteParcelable(&admin);
    data.WriteString(isSync ? EdmConstants::PERMISSION_TAG_VERSION_12 : EdmConstants::PERMISSION_TAG_VERSION_11);
    data.WriteStringVector(bundles);
    return proxy->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::GetDisallowedRunningBundles(AppExecFwk::ElementName &admin, int32_t userId,
    std::vector<std::string> &bundles, bool isSync)
{
    return GetDisallowedRunningBundles(&admin, userId, bundles, isSync);
}

int32_t ApplicationManagerProxy::GetDisallowedRunningBundles(const AppExecFwk::ElementName *admin, int32_t userId,
    std::vector<std::string> &bundles, bool isSync)
{
    EDMLOGD("ApplicationManagerProxy::GetDisallowedRunningBundles");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteString(isSync ? EdmConstants::PERMISSION_TAG_VERSION_12 : EdmConstants::PERMISSION_TAG_VERSION_11);
    if (admin != nullptr) {
        data.WriteInt32(HAS_ADMIN);
        data.WriteParcelable(admin);
    } else {
        data.WriteInt32(WITHOUT_ADMIN);
    }
    proxy->GetPolicy(EdmInterfaceCode::DISALLOW_RUNNING_BUNDLES, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy:GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&bundles);
    return ERR_OK;
}

int32_t ApplicationManagerProxy::DealAllowedRunningBundles(AppExecFwk::ElementName &admin,
    std::vector<std::string> &bundles, int32_t userId, bool isAdd)
{
    EDMLOGD("ApplicationManagerProxy::AddAllowedRunningBundles");
    EDMLOGE("AddAllowedRunningBundles data size=[%{public}zu]", bundles.size());
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    FuncOperateType operateType = isAdd ? FuncOperateType::SET : FuncOperateType::REMOVE;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)operateType, EdmInterfaceCode::ALLOW_RUNNING_BUNDLES);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteParcelable(&admin);
    data.WriteString(EdmConstants::PERMISSION_TAG_NORMAL);
    data.WriteStringVector(bundles);
    return proxy->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::GetAllowedRunningBundles(MessageParcel &data, std::vector<std::string> &bundles)
{
    EDMLOGD("ApplicationManagerProxy::GetAllowedRunningBundles with MessageParcel");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    proxy->GetPolicy(EdmInterfaceCode::ALLOW_RUNNING_BUNDLES, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy:GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&bundles);
    return ERR_OK;
}

int32_t ApplicationManagerProxy::AddOrRemoveAutoStartApps(MessageParcel &data, bool isAdd, std::string &retMessage)
{
    EDMLOGD("ApplicationManagerProxy::AddOrRemoveAutoStartApps");
    FuncOperateType operateType = isAdd ? FuncOperateType::SET : FuncOperateType::REMOVE;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)operateType, EdmInterfaceCode::MANAGE_AUTO_START_APPS);
    MessageParcel reply;
    ErrCode ret = EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data, reply);
    if (ret != ERR_OK) {
        retMessage = reply.ReadString();
        return ret;
    }
    return ERR_OK;
}

int32_t ApplicationManagerProxy::GetAutoStartApps(MessageParcel &data,
    std::vector<OHOS::EDM::EdmElementName> &autoStartApps)
{
    EDMLOGD("ApplicationManagerProxy::GetAutoStartApps");
    MessageParcel reply;
    EnterpriseDeviceMgrProxy::GetInstance()->GetPolicy(EdmInterfaceCode::MANAGE_AUTO_START_APPS, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy:GetPolicy fail. %{public}d", ret);
        return ret;
    }
    std::vector<std::string> autoStartAppsString;
    reply.ReadStringVector(&autoStartAppsString);
    for (size_t i = 0; i < autoStartAppsString.size(); i++) {
        size_t index = autoStartAppsString[i].find("/");
        std::string bundleName;
        std::string abilityName;
        std::string isHiddenStartString;
        if (index != autoStartAppsString[i].npos) {
            bundleName = autoStartAppsString[i].substr(0, index);
            std::string abilityAndHidden = autoStartAppsString[i].substr(index + 1);
            size_t index_child = abilityAndHidden.find("/");
            abilityName = abilityAndHidden.substr(0, index_child);
            isHiddenStartString = abilityAndHidden.substr(index_child + 1);
        } else {
            EDMLOGE("GetAutoStartApps parse auto start app want failed");
            return EdmReturnErrCode::SYSTEM_ABNORMALLY;
        }
        OHOS::EDM::EdmElementName element;
        element.SetBundleName(bundleName);
        element.SetAbilityName(abilityName);
        element.SetIsHiddenStart(isHiddenStartString == "true");
        EDMLOGD("GetAutoStartApps parse auto start app set isHiddenStart OK");
        autoStartApps.push_back(element);
    }
    return ERR_OK;
}

int32_t ApplicationManagerProxy::IsModifyAutoStartAppsDisallowed(MessageParcel &data, bool &isDisallowModify)
{
    EDMLOGD("ApplicationManagerProxy::IsModifyAutoStartAppsDisallowed");
    MessageParcel reply;
    EnterpriseDeviceMgrProxy::GetInstance()->GetPolicy(EdmInterfaceCode::MANAGE_AUTO_START_APPS, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy:GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadBool(isDisallowModify);
    return ERR_OK;
}

int32_t ApplicationManagerProxy::AddKeepAliveApps(const AppExecFwk::ElementName &admin,
    const std::vector<std::string> &keepAliveApps, bool disallowModify, int32_t userId, std::string &retMessage)
{
    EDMLOGD("ApplicationManagerProxy::AddKeepAliveAppsWithDisallowModify");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::MANAGE_KEEP_ALIVE_APPS);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteStringVector(keepAliveApps);
    data.WriteBool(disallowModify);
    ErrCode ret = proxy->HandleDevicePolicy(funcCode, data, reply);
    if (ret != ERR_OK) {
        retMessage = reply.ReadString();
        return ret;
    }
    return ERR_OK;
}

int32_t ApplicationManagerProxy::RemoveKeepAliveApps(const AppExecFwk::ElementName &admin,
    const std::vector<std::string> &keepAliveApps, int32_t userId)
{
    EDMLOGD("ApplicationManagerProxy::RemoveKeepAliveApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::MANAGE_KEEP_ALIVE_APPS);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteStringVector(keepAliveApps);
    return proxy->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::GetKeepAliveApps(MessageParcel &data, std::vector<std::string> &keepAliveApps)
{
    EDMLOGD("ApplicationManagerProxy::GetKeepAliveApps with MessageParcel");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    proxy->GetPolicy(EdmInterfaceCode::MANAGE_KEEP_ALIVE_APPS, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&keepAliveApps);
    return ERR_OK;
}

int32_t ApplicationManagerProxy::SetKioskFeatures(MessageParcel &data)
{
    EDMLOGD("ApplicationManagerProxy::SetKioskFeatures");
    MessageParcel reply;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::SET_KIOSK_FEATURE);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::SetAllowedKioskApps(
    const AppExecFwk::ElementName &admin, const std::vector<std::string> &appIdentifiers)
{
    EDMLOGI("ApplicationManagerProxy::SetAllowedKioskApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    std::uint32_t funcCode =
            POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::ALLOWED_KIOSK_APPS);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteStringVector(appIdentifiers);
    return proxy->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::GetAllowedKioskApps(MessageParcel &data, std::vector<std::string> &appIdentifiers)
{
    EDMLOGI("ApplicationManagerProxy::GetAllowedKioskApps with MessageParcel");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    proxy->GetPolicy(EdmInterfaceCode::ALLOWED_KIOSK_APPS, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&appIdentifiers);
    return ERR_OK;
}

int32_t ApplicationManagerProxy::IsAppKioskAllowed(const std::string &appIdentifier, bool &isAllowed)
{
    EDMLOGI("ApplicationManagerProxy::IsAppKioskAllowed");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteInt32(WITHOUT_ADMIN);
    data.WriteString(appIdentifier);
    proxy->GetPolicy(EdmInterfaceCode::IS_APP_KIOSK_ALLOWED, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    int32_t readRet = reply.ReadInt32(ret);
    if (readRet && (ret == EdmReturnErrCode::ADMIN_INACTIVE)) {
        isAllowed = false;
        return ERR_OK;
    }
    bool blRes = readRet && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("ApplicationManagerProxy::IsAppKioskAllowed fail. %{public}d", ret);
        return ret;
    }
    reply.ReadBool(isAllowed);
    return ERR_OK;
}

int32_t ApplicationManagerProxy::GetApplicationIconData(MessageParcel &data, std::string &iconData)
{
    EDMLOGI("ApplicationManagerProxy::GetApplicationIconData");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    int32_t ret = proxy->GetPolicyNew(EdmInterfaceCode::GET_APPLICATION_ICON_DATA, data, reply);
    if (FAILED(ret)) {
        EDMLOGW("ApplicationManagerProxy::GetApplicationIconData fail. %{public}d", ret);
        return ret;
    }
    int32_t dataSize = -1;
    if (!reply.ReadInt32(dataSize) || dataSize < 0) {
        EDMLOGE("ApplicationManagerProxy::GetApplicationIconData read iconData size failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    if (static_cast<size_t>(dataSize) > EdmConstants::MAX_IPC_RAWDATA_SIZE) {
        EDMLOGE("ApplicationManagerProxy::GetApplicationIconData invalid iconData size:%{public}d", dataSize);
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    iconData.clear();
    if (dataSize == 0) {
        return ERR_OK;
    }
    const void *rawData = reply.ReadRawData(static_cast<size_t>(dataSize));
    if (rawData == nullptr) {
        EDMLOGE("ApplicationManagerProxy::GetApplicationIconData read iconData failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    iconData.assign(static_cast<const char *>(rawData), static_cast<size_t>(dataSize));
    return ERR_OK;
}

int32_t ApplicationManagerProxy::ClearUpApplicationData(
    const AppExecFwk::ElementName &admin, const ClearUpApplicationDataParam &param)
{
    EDMLOGI("ApplicationManagerProxy::ClearUpApplicationData");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::CLEAR_UP_APPLICATION_DATA);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    MessageParcelUtils::WriteClearUpApplicationDataParam(param, data);
    return proxy->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::IsModifyKeepAliveAppsDisallowed(const AppExecFwk::ElementName &admin,
    std::string &keepAliveApp, int32_t userId, bool &disallowModify)
{
    EDMLOGD("ApplicationManagerProxy::IsModifyKeepAliveAppsDisallowed");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteInt32(HAS_ADMIN);
    data.WriteParcelable(&admin);
    data.WriteString(EdmConstants::KeepAlive::GET_MANAGE_KEEP_ALIVE_APP_DISALLOW_MODIFY);
    data.WriteString(keepAliveApp);
    proxy->GetPolicy(EdmInterfaceCode::MANAGE_KEEP_ALIVE_APPS, data, reply);
    
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadBool(disallowModify);
    return ERR_OK;
}

int32_t ApplicationManagerProxy::AddFreezeExemptedApps(const AppExecFwk::ElementName &admin,
    const std::vector<ApplicationInstance> &freezeExemptedApps)
{
    EDMLOGI("ApplicationManagerProxy::AddFreezeExemptedApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::MANAGE_FREEZE_EXEMPTED_APPS);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    ApplicationInstanceHandle::WriteApplicationInstanceVector(data, freezeExemptedApps);
    ErrCode ret = proxy->HandleDevicePolicy(funcCode, data, reply);
    if (ret != ERR_OK) {
        return ret;
    }
    return ERR_OK;
}

int32_t ApplicationManagerProxy::RemoveFreezeExemptedApps(const AppExecFwk::ElementName &admin,
    const std::vector<ApplicationInstance> &freezeExemptedApps)
{
    EDMLOGI("ApplicationManagerProxy::RemoveFreezeExemptedApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::MANAGE_FREEZE_EXEMPTED_APPS);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    ApplicationInstanceHandle::WriteApplicationInstanceVector(data, freezeExemptedApps);
    return proxy->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::GetFreezeExemptedApps(MessageParcel &data,
    std::vector<ApplicationInstance> &freezeExemptedApps)
{
    EDMLOGI("ApplicationManagerProxy::GetFreezeExemptedApps with MessageParcel");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    proxy->GetPolicy(EdmInterfaceCode::MANAGE_FREEZE_EXEMPTED_APPS, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetFreezeExemptedApps GetPolicy failed. %{public}d", ret);
        return ret;
    }
    if (!ApplicationInstanceHandle::ReadApplicationInstanceVector(reply, freezeExemptedApps)) {
        EDMLOGE("ApplicationManagerProxy::GetFreezeExemptedApps read freezeExemptedApps failed");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

int32_t ApplicationManagerProxy::AddUserNonStopApps(const AppExecFwk::ElementName &admin,
    const std::vector<ApplicationInstance> &userNonStopApps)
{
    EDMLOGI("ApplicationManagerProxy::userNonStopApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::MANAGE_USER_NON_STOP_APPS);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    ApplicationInstanceHandle::WriteApplicationInstanceVector(data, userNonStopApps);
    ErrCode ret = proxy->HandleDevicePolicy(funcCode, data, reply);
    if (ret != ERR_OK) {
        return ret;
    }
    return ERR_OK;
}

int32_t ApplicationManagerProxy::RemoveUserNonStopApps(const AppExecFwk::ElementName &admin,
    const std::vector<ApplicationInstance> &userNonStopApps)
{
    EDMLOGI("ApplicationManagerProxy::RemoveUserNonStopApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::MANAGE_USER_NON_STOP_APPS);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    ApplicationInstanceHandle::WriteApplicationInstanceVector(data, userNonStopApps);
    return proxy->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::GetUserNonStopApps(MessageParcel &data,
    std::vector<ApplicationInstance> &userNonStopApps)
{
    EDMLOGI("ApplicationManagerProxy::GetUserNonStopApps with MessageParcel");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    proxy->GetPolicy(EdmInterfaceCode::MANAGE_USER_NON_STOP_APPS, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    if (!ApplicationInstanceHandle::ReadApplicationInstanceVector(reply, userNonStopApps)) {
        EDMLOGE("ApplicationManagerProxy::GetUserNonStopApps read userNonStopApps failed");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

int32_t ApplicationManagerProxy::SetAbilityDisabled(MessageParcel &data)
{
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::SET_ABILITY_ENABLED);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::IsAbilityDisabled(MessageParcel &data, bool &isDisabled)
{
    MessageParcel reply;
    EnterpriseDeviceMgrProxy::GetInstance()->GetPolicy(EdmInterfaceCode::SET_ABILITY_ENABLED, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadBool(isDisabled);
    return ERR_OK;
}

#ifdef FEATURE_PC_ONLY
int32_t ApplicationManagerProxy::AddDockApp(const AppExecFwk::ElementName &admin, const std::string &bundleName,
    const std::string &abilityName, bool hasIndex, int32_t index)
{
    EDMLOGI("ApplicationManagerProxy::AddDockApp");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::ADD_DOCK_APP);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteString(bundleName);
    data.WriteString(abilityName);
    data.WriteBool(hasIndex);
    if (hasIndex) {
        data.WriteInt32(index);
    }
    return proxy->HandleDevicePolicy(funcCode, data, reply);
}

int32_t ApplicationManagerProxy::RemoveDockApp(const AppExecFwk::ElementName &admin, const std::string &bundleName,
    const std::string &abilityName)
{
    EDMLOGI("ApplicationManagerProxy::RemoveDockApp");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::ADD_DOCK_APP);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteString(bundleName);
    data.WriteString(abilityName);
    return proxy->HandleDevicePolicy(funcCode, data, reply);
}

int32_t ApplicationManagerProxy::GetDockApps(const AppExecFwk::ElementName &admin, std::vector<DockInfo> &dockInfos)
{
    EDMLOGI("ApplicationManagerProxy::GetDockApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteInt32(HAS_ADMIN);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    proxy->GetPolicy(EdmInterfaceCode::ADD_DOCK_APP, data, reply);

    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    if (!ParseDockInfos(reply, dockInfos)) {
        EDMLOGE("GetDockApps parse dock infos failed");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

bool ApplicationManagerProxy::ParseDockInfos(MessageParcel &reply, std::vector<DockInfo> &dockInfos)
{
    int32_t size = reply.ReadInt32();
    if (size < 0 || size > static_cast<int32_t>(EdmConstants::POLICIES_MAX_SIZE)) {
        return false;
    }
    dockInfos.clear();
    dockInfos.reserve(size);
    for (int32_t i = 0; i < size; i++) {
        DockInfo dockInfo;
        if (!reply.ReadString(dockInfo.bundleName)) {
            return false;
        }
        if (!reply.ReadString(dockInfo.abilityName)) {
            return false;
        }
        if (!reply.ReadInt32(dockInfo.index)) {
            return false;
        }
        dockInfos.emplace_back(std::move(dockInfo));
    }
    return true;
}
#endif

int32_t ApplicationManagerProxy::AddAllowedNotificationBundles(MessageParcel &data)
{
    EDMLOGI("ApplicationManagerProxy::AddAllowedNotificationBundles");
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::ALLOWED_NOTIFICATION_BUNDLES);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::RemoveAllowedNotificationBundles(MessageParcel &data)
{
    EDMLOGI("ApplicationManagerProxy::RemoveAllowedNotificationBundles");
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE,
        EdmInterfaceCode::ALLOWED_NOTIFICATION_BUNDLES);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::GetAllowedNotificationBundles(MessageParcel &data,
    std::vector<std::string> &bundleNames)
{
    EDMLOGI("ApplicationManagerProxy::GetAllowedNotificationBundles");
    MessageParcel reply;
    EnterpriseDeviceMgrProxy::GetInstance()->GetPolicy(EdmInterfaceCode::ALLOWED_NOTIFICATION_BUNDLES, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&bundleNames);
    return ERR_OK;
}

int32_t ApplicationManagerProxy::QueryTrafficStats(const AppExecFwk::ElementName &admin,
    const NetStatsNetwork &networkInfo, NetStatsInfo &netStatsInfo)
{
    EDMLOGI("ApplicationManagerProxy::QueryTrafficStats");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteInt32(HAS_ADMIN);
    data.WriteParcelable(&admin);
    networkInfo.Marshalling(data);
    proxy->GetPolicy(EdmInterfaceCode::QUERY_TRAFFIC_STATS, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    if (!NetStatsInfo::Unmarshalling(reply, netStatsInfo)) {
        EDMLOGE("NetStatsInfo::Unmarshalling fail");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

int32_t ApplicationManagerProxy::QueryBundleStatsInfos(MessageParcel &data,
    std::vector<BundleStatsInfo> &bundleStatsInfos)
{
    EDMLOGI("ApplicationManagerProxy::QueryBundleStatsInfos");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    proxy->GetPolicy(EdmInterfaceCode::QUERY_BUNDLE_STATS_INFOS, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    if (!ParseBundleStatsInfos(reply, bundleStatsInfos)) {
        EDMLOGE("QueryBundleStatsInfos parse bundleStats infos failed");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

bool ApplicationManagerProxy::ParseBundleStatsInfos(MessageParcel &reply,
    std::vector<BundleStatsInfo> &bundleStatsInfos)
{
    uint32_t size = 0;
    if (!reply.ReadUint32(size)) {
        return false;
    }
    if (size == 0 || size > EdmConstants::POLICIES_MAX_SIZE) {
        EDMLOGE("QueryBundleStatsInfos size invalid: %{public}u", size);
        return false;
    }
    
    bundleStatsInfos.clear();
    bundleStatsInfos.reserve(size);
    for (uint32_t i = 0; i < size; i++) {
        BundleStatsInfo bundleStatsInfo;
        if (!reply.ReadString(bundleStatsInfo.bundleName)) {
            return false;
        }
        if (!reply.ReadInt64(bundleStatsInfo.abilityInFgTotalTime)) {
            return false;
        }
        if (!reply.ReadInt32(bundleStatsInfo.appIndex)) {
            return false;
        }
        bundleStatsInfos.emplace_back(std::move(bundleStatsInfo));
    }
    return true;
}

int32_t ApplicationManagerProxy::GetApplicationWindowStates(const AppExecFwk::ElementName &admin,
    std::string &bundleName, int32_t appIndex, std::vector<WindowStateInfo> &windowStateInfos)
{
    EDMLOGI("ApplicationManagerProxy::GetApplicationWindowStates");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteInt32(HAS_ADMIN);
    data.WriteParcelable(&admin);
    data.WriteString(bundleName);
    data.WriteInt32(appIndex);
    proxy->GetPolicy(EdmInterfaceCode::GET_APPLICATION_WINDOW_STATES, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    if (!WindowStateInfoHandle::ReadWindowStateInfoVector(reply, windowStateInfos)) {
        EDMLOGE("ApplicationManagerProxy::GetApplicationWindowStates read windowStateInfos failed");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

int32_t ApplicationManagerProxy::GetAllMainWindowStates(MessageParcel &data,
    std::vector<MainWindowStates> &mainWindowStates)
{
    EDMLOGI("ApplicationManagerProxy::GetAllMainWindowStates");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    int32_t ret = proxy->GetPolicyNew(EdmInterfaceCode::GET_ALL_MAIN_WINDOW_STATES, data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("ApplicationManagerProxy::GetAllMainWindowStates fail. %{public}d", ret);
        return ret;
    }
    if (!MainWindowStatesHandle::ReadMainWindowStatesVector(reply, mainWindowStates)) {
        EDMLOGE("ApplicationManagerProxy::GetAllMainWindowStates read mainWindowStates failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}

#ifdef FEATURE_PHONE_PAD_ONLY
int32_t ApplicationManagerProxy::AddOrRemoveHideLauncherIcon(const AppExecFwk::ElementName &admin, int32_t userId,
    const std::vector<std::string> &bundleNames, bool isAdd)
{
    EDMLOGD("ApplicationManagerProxy::AddOrRemoveHideLauncherIcon");
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteParcelable(&admin);
    data.WriteString(EdmConstants::PERMISSION_TAG_VERSION_23);
    data.WriteStringVector(bundleNames);
    FuncOperateType operateType = isAdd ? FuncOperateType::SET : FuncOperateType::REMOVE;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)operateType,
        EdmInterfaceCode::POLICY_CODE_END + EdmConstants::PolicyCode::HIDE_LAUNCHER_ICON);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::GetHideLauncherIcon(const AppExecFwk::ElementName *admin, int32_t userId,
    std::vector<std::string> &bundleNames)
{
    EDMLOGD("ApplicationManagerProxy::GetHideLauncherIcon");
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteString(EdmConstants::PERMISSION_TAG_VERSION_23);
    if (admin != nullptr) {
        data.WriteInt32(HAS_ADMIN);
        data.WriteParcelable(admin);
    } else {
        data.WriteInt32(WITHOUT_ADMIN);
    }
    EnterpriseDeviceMgrProxy::GetInstance()->GetPolicy(
        EdmInterfaceCode::POLICY_CODE_END + EdmConstants::PolicyCode::HIDE_LAUNCHER_ICON, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&bundleNames);
    return ERR_OK;
}
#endif

int32_t ApplicationManagerProxy::AddOrRemoveAllowedDistributeAbilityConnBundles(MessageParcel &data, bool isAdd)
{
    EDMLOGI("ApplicationManagerProxy::AddOrRemoveAllowedDistributeAbilityConnBundles");
    FuncOperateType operateType = isAdd ? FuncOperateType::SET : FuncOperateType::REMOVE;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)operateType,
        EdmInterfaceCode::ALLOWED_COLLABORATION_SERVICE_BUNDLES);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t ApplicationManagerProxy::GetAllowedDistributeAbilityConnBundles(MessageParcel &data,
    std::vector<std::string> &appIdentifiers)
{
    EDMLOGI("ApplicationManagerProxy::GetAllowedDistributeAbilityConnBundles");
    MessageParcel reply;
    EnterpriseDeviceMgrProxy::GetInstance()->GetPolicy(EdmInterfaceCode::ALLOWED_COLLABORATION_SERVICE_BUNDLES,
        data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGW("EnterpriseDeviceMgrProxy::GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&appIdentifiers);
    return ERR_OK;
}

int32_t ApplicationManagerProxy::GetAllowedDistributeAbilityConnBundles(int32_t serviceType, int32_t accountId,
    std::vector<std::string> &appIdentifiers)
{
    EDMLOGI("ApplicationManagerProxy::GetAllowedDistributeAbilityConnBundles type: %d", serviceType);
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteUint32(HAS_USERID);
    data.WriteUint32(accountId);
    data.WriteString(EdmConstants::PERMISSION_TAG_VERSION_23);
    data.WriteInt32(WITHOUT_ADMIN);
    return GetAllowedDistributeAbilityConnBundles(data, appIdentifiers);
}

int32_t ApplicationManagerProxy::PublishFormToDesktop(MessageParcel &data, std::string &formId)
{
    EDMLOGI("ApplicationManagerProxy::PublishFormToDesktop");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::PUBLISH_FORM_TO_DESKTOP);
    MessageParcel reply;
    int32_t ret = proxy->HandleDevicePolicyNew(funcCode, data, reply);
    if (SUCCEEDED(ret)) {
        formId = reply.ReadString();
    }
    return ret;
}

int32_t ApplicationManagerProxy::ExemptionResource(MessageParcel &data, FuncOperateType operateType)
{
    EDMLOGD("ApplicationManagerProxy::ExemptionResource operateType=%{public}u", static_cast<uint32_t>(operateType));
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(operateType),
        EdmInterfaceCode::EXEMPTION_RESOURCE);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t ApplicationManagerProxy::RemoveAllNotifications(MessageParcel &data)
{
    EDMLOGI("ApplicationManagerProxy::RemoveAllNotifications");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::REMOVE_ALL_NOTIFICATIONS);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t ApplicationManagerProxy::AddOrRemoveOptimizationBatteryExclusionApps(MessageParcel &data,
    FuncOperateType operateType)
{
    EDMLOGD("ApplicationManagerProxy::AddOrRemoveOptimizationBatteryExclusionApps");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(operateType),
        EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t ApplicationManagerProxy::GetOptimizationBatteryExclusionApps(MessageParcel &data,
    std::vector<std::string> &apps)
{
    EDMLOGD("ApplicationManagerProxy::GetOptimizationBatteryExclusionApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    int32_t ret = proxy->GetPolicyNew(EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS, data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicyNew fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&apps);
    return ERR_OK;
}

ErrCode ApplicationManagerProxy::GetOptimizationBatteryExclusionApps(std::vector<std::string> &apps)
{
    EDMLOGI("ApplicationManagerProxy::GetOptimizationBatteryExclusionApps (cross-module)");
    int32_t userId = std::make_shared<EdmOsAccountManagerImpl>()->GetCurrentUserId();
    if (userId < 0) {
        EDMLOGE("GetOptimizationBatteryExclusionApps: GetCurrentUserId failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(userId);
    data.WriteInt32(static_cast<int32_t>(QueryPolicy::ALL));
    return GetOptimizationBatteryExclusionApps(data, apps);
}

int32_t ApplicationManagerProxy::AddOrRemoveEnabledNotificationBundles(MessageParcel &data,
    FuncOperateType operateType)
{
    EDMLOGD("ApplicationManagerProxy::AddOrRemoveEnabledNotificationBundles");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(operateType),
        EdmInterfaceCode::ENABLED_NOTIFICATION_BUNDLES);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t ApplicationManagerProxy::GetEnabledNotificationBundles(MessageParcel &data,
    std::vector<std::string> &bundleNames)
{
    EDMLOGD("ApplicationManagerProxy::GetEnabledNotificationBundles");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    int32_t ret = proxy->GetPolicyNew(EdmInterfaceCode::ENABLED_NOTIFICATION_BUNDLES, data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicyNew fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&bundleNames);
    return ERR_OK;
}

bool ApplicationManagerProxy::IsOptimizationBatteryExcluded(const std::string &bundleName)
{
    EDMLOGI("ApplicationManagerProxy::IsOptimizationBatteryExcluded bundleName=%{public}s", bundleName.c_str());
    auto osAccountMgr = std::make_shared<EdmOsAccountManagerImpl>();
    int32_t userId = osAccountMgr->GetCurrentUserId();
    if (userId < 0) {
        EDMLOGE("IsOptimizationBatteryExcluded: GetCurrentUserId failed");
        return false;
    }
    auto bundleMgr = std::make_shared<EdmBundleManagerImpl>();
    std::string appIdentifier = bundleMgr->GetAppIdentifierByBundleName(bundleName, userId);
    if (appIdentifier.empty()) {
        EDMLOGE("IsOptimizationBatteryExcluded: get appIdentifier failed for %{public}s", bundleName.c_str());
        return false;
    }
    std::vector<std::string> apps;
    ErrCode ret = GetOptimizationBatteryExclusionApps(apps);
    if (ret != ERR_OK) {
        EDMLOGE("GetOptimizationBatteryExclusionApps failed, ret=%{public}d", ret);
        return false;
    }
    return std::find(apps.begin(), apps.end(), appIdentifier) != apps.end();
}

int32_t ApplicationManagerProxy::RemoveNotification(MessageParcel &data)
{
    EDMLOGI("ApplicationManagerProxy::RemoveNotification");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::REMOVE_NOTIFICATION);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t ApplicationManagerProxy::AddOrRemoveAllowedOddApps(MessageParcel &data, FuncOperateType operateType,
    EdmInterfaceCode code)
{
    EDMLOGD("ApplicationManagerProxy::AddOrRemoveAllowedOddApps");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(operateType), code);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t ApplicationManagerProxy::GetAllowedOddApps(MessageParcel &data, std::vector<std::string> &apps,
    EdmInterfaceCode code)
{
    EDMLOGD("ApplicationManagerProxy::GetAllowedOddApps");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    int32_t ret = proxy->GetPolicyNew(code, data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicyNew fail. %{public}d", ret);
        return ret;
    }
    reply.ReadStringVector(&apps);
    return ERR_OK;
}

bool ApplicationManagerProxy::IsAllowedOddApp(int32_t controlType, const std::string &appIdentifier)
{
    EDMLOGI("ApplicationManagerProxy::IsAllowedOddApp controlType=%{public}d", controlType);
    if (controlType != EdmConstants::ODD_CONTROL_TYPE_BURN && controlType != EdmConstants::ODD_CONTROL_TYPE_ERASE) {
        EDMLOGE("ApplicationManagerProxy::IsAllowedOddApp invalid controlType");
        return false;
    }
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    if (proxy == nullptr) {
        EDMLOGE("can not get EnterpriseDeviceMgrProxy");
        return false;
    }
    if (!proxy->IsEdmEnabled()) {
        EDMLOGI("The device is not under control.");
        return true;
    }
    EdmInterfaceCode code = controlType == EdmConstants::ODD_CONTROL_TYPE_BURN ?
        EdmInterfaceCode::ALLOWED_ODD_BURN_APPS : EdmInterfaceCode::ALLOWED_ODD_ERASE_APPS;
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(DEFAULT_USER_ID);
    data.WriteInt32(static_cast<int32_t>(QueryPolicy::ALL));
    int32_t ret = proxy->GetPolicyNew(code, data, reply);
    if (ret != ERR_OK) {
        EDMLOGW("ApplicationManagerProxy:IsAllowedOddApp GetPolicyNew fail. %{public}d", ret);
        return false;
    }
    std::vector<std::string> apps;
    reply.ReadStringVector(&apps);
    bool isAllowed = apps.empty() || std::find(apps.begin(), apps.end(), appIdentifier) != apps.end();
    EDMLOGI("ApplicationManagerProxy:IsAllowedOddApp result=%{public}d", isAllowed);
    return isAllowed;
}
} // namespace EDM
} // namespace OHOS
