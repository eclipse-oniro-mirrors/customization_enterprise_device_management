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

#include "device_settings_proxy.h"

#include "edm_constants.h"
#include "edm_log.h"
#include "func_code.h"
#include "switch_param.h"

namespace OHOS {
namespace EDM {
std::shared_ptr<DeviceSettingsProxy> DeviceSettingsProxy::instance_ = nullptr;
std::once_flag DeviceSettingsProxy::flag_;
const std::u16string DESCRIPTOR = u"ohos.edm.IEnterpriseDeviceMgr";

std::shared_ptr<DeviceSettingsProxy> DeviceSettingsProxy::GetDeviceSettingsProxy()
{
    std::call_once(flag_, []() {
        if (instance_ == nullptr) {
            instance_ = std::make_shared<DeviceSettingsProxy>();
        }
    });
    return instance_;
}

int32_t DeviceSettingsProxy::SetScreenOffTime(const AppExecFwk::ElementName &admin, int32_t value,
    const std::string &permissionTag)
{
    EDMLOGD("DeviceSettingsProxy::SetScreenOffTime");
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(permissionTag);
    data.WriteInt32(value);
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::SCREEN_OFF_TIME);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t DeviceSettingsProxy::SetScreenOffTime(MessageParcel &data)
{
    EDMLOGD("DeviceSettingsProxy::SetScreenOffTime");
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::SCREEN_OFF_TIME);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t DeviceSettingsProxy::GetScreenOffTime(const AppExecFwk::ElementName &admin, int32_t &value,
    const std::string &permissionTag)
{
    EDMLOGD("DeviceSettingsProxy::GetScreenOffTime");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteString(permissionTag);
    data.WriteInt32(HAS_ADMIN);
    data.WriteParcelable(&admin);
    proxy->GetPolicy(EdmInterfaceCode::SCREEN_OFF_TIME, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadInt32(value);
    return ERR_OK;
}

int32_t DeviceSettingsProxy::GetScreenOffTime(MessageParcel &data, int32_t &value)
{
    EDMLOGD("DeviceSettingsProxy::GetScreenOffTime");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel reply;
    proxy->GetPolicy(EdmInterfaceCode::SCREEN_OFF_TIME, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadInt32(value);
    return ERR_OK;
}

int32_t DeviceSettingsProxy::InstallUserCertificate(MessageParcel &data, std::string &result, std::string &innerCodeMsg)
{
    EDMLOGD("DeviceSettingsProxy::InstallUserCertificate");
    MessageParcel reply;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::INSTALL_CERTIFICATE);
    ErrCode ret = EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data, reply);
    EDMLOGI("DeviceSettingsProxy::InstallUserCertificate : %{public}d.", ret);
    if (ret == ERR_OK) {
        result = reply.ReadString();
    } else if (ret == EdmReturnErrCode::MANAGED_CERTIFICATE_FAILED) {
        innerCodeMsg = reply.ReadString();
    }
    return ret;
}

int32_t DeviceSettingsProxy::UninstallUserCertificate(MessageParcel &data, std::string &innerCodeMsg)
{
    EDMLOGD("DeviceSettingsProxy::UninstallUserCertificate");
    MessageParcel reply;
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::INSTALL_CERTIFICATE);
    ErrCode ret = EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data, reply);
    if (ret == EdmReturnErrCode::MANAGED_CERTIFICATE_FAILED) {
        int32_t certRetCode = ERR_INVALID_VALUE;
        reply.ReadInt32(certRetCode);
        innerCodeMsg = std::to_string(certRetCode);
    }
    return ret;
}

int32_t DeviceSettingsProxy::SetPowerPolicy(const AppExecFwk::ElementName &admin, const PowerScene &powerScene,
    const PowerPolicy &powerPolicy)
{
    EDMLOGD("DeviceSettingsProxy::SetPowerPolicy");
    MessageParcel data;
    MessageParcel reply;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::POWER_POLICY);
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteUint32(static_cast<uint32_t>(powerScene));
    if (!powerPolicy.Marshalling(data)) {
        EDMLOGE("DeviceSettingsProxy::SetPowerPolicy Marshalling proxy fail.");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t DeviceSettingsProxy::SetPowerPolicy(MessageParcel &data)
{
    EDMLOGD("DeviceSettingsProxy::SetPowerPolicy");
    MessageParcel reply;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::POWER_POLICY);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t DeviceSettingsProxy::GetPowerPolicy(const AppExecFwk::ElementName &admin, const PowerScene &powerScene,
    PowerPolicy &powerPolicy)
{
    EDMLOGD("DeviceSettingsProxy::GetPowerPolicy");
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteInt32(HAS_ADMIN);
    data.WriteParcelable(&admin);
    data.WriteUint32(static_cast<uint32_t>(powerScene));
    EnterpriseDeviceMgrProxy::GetInstance()->GetPolicy(EdmInterfaceCode::POWER_POLICY, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGE("DeviceSettingsProxy:getPowerPolicy fail. %{public}d", ret);
        return ret;
    }
    if (!PowerPolicy::Unmarshalling(reply, powerPolicy)) {
        EDMLOGE("DeviceSettingsProxy::getPowerPolicy Unmarshalling power policy fail.");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

int32_t DeviceSettingsProxy::GetPowerPolicy(MessageParcel &data, PowerPolicy &powerPolicy)
{
    EDMLOGD("DeviceSettingsProxy::GetPowerPolicy");
    MessageParcel reply;
    EnterpriseDeviceMgrProxy::GetInstance()->GetPolicy(EdmInterfaceCode::POWER_POLICY, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGE("DeviceSettingsProxy:getPowerPolicy fail. %{public}d", ret);
        return ret;
    }
    if (!PowerPolicy::Unmarshalling(reply, powerPolicy)) {
        EDMLOGE("DeviceSettingsProxy::getPowerPolicy Unmarshalling power policy fail.");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    return ERR_OK;
}

int32_t DeviceSettingsProxy::SetWallPaper(MessageParcel &data, std::string &errMsg)
{
    EDMLOGD("DeviceSettingsProxy::SetWallPaper");
    MessageParcel reply;
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::SET_WALL_PAPER);
    int32_t ret = EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data, reply);
    if (ret == EdmReturnErrCode::PARAMETER_VERIFICATION_FAILED) {
        reply.ReadString(errMsg);
    }
    return ret;
}

int32_t DeviceSettingsProxy::SetHotspotPassword(MessageParcel &data)
{
    EDMLOGD("DeviceSettingsProxy::SetHotspotPassword");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::SET_HOTSPOT_PASSWORD);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t DeviceSettingsProxy::SetEyeComfortMode(const AppExecFwk::ElementName &admin, const std::string &value)
{
    EDMLOGD("DeviceSettingsProxy::SetEyeComfortMode");
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteString(value);
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::SET_EYE_COMFORT_MODE);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t DeviceSettingsProxy::GetEyeComfortMode(const AppExecFwk::ElementName &admin, std::string &value)
{
    EDMLOGD("DeviceSettingsProxy::GetEyeComfortMode");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteInt32(HAS_ADMIN);
    data.WriteParcelable(&admin);
    proxy->GetPolicy(EdmInterfaceCode::SET_EYE_COMFORT_MODE, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicy fail. %{public}d", ret);
        return ret;
    }
    value = reply.ReadString();
    return ERR_OK;
}

#ifdef FEATURE_PC_ONLY
int32_t DeviceSettingsProxy::SetScreenExtendPolicy(std::uint64_t screenId, ExtendPolicy extendPolicy)
{
    EDMLOGI("DeviceSettingsProxy::SetScreenExtendPolicy");
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    // NEW IPC: first int32 after token is userId (see HandleNewInterfacePolicy).
    data.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    data.WriteUint64(screenId);
    data.WriteInt32(static_cast<int32_t>(extendPolicy));
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::EXTENDED_SCREEN_DISPLAY_MODE);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}
#endif

int32_t DeviceSettingsProxy::SetDefaultInputMethod(const AppExecFwk::ElementName &admin, const std::string &value)
{
    EDMLOGD("DeviceSettingsProxy::SetDefaultInputMethod");
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(WITHOUT_USERID);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteString(value);
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::SET_DEFAULT_INPUT_METHOD);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t DeviceSettingsProxy::SetPowerModeValueForAccount(const AppExecFwk::ElementName &admin,
    int32_t accountId, SettingsItem item, const std::string &value)
{
    EDMLOGD("DeviceSettingsProxy::SetPowerModeValueForAccount");
    (void)admin;
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(accountId);
    data.WriteInt32(static_cast<int32_t>(item));
    data.WriteString(value);
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::POWER_MODE_SETTINGS);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t DeviceSettingsProxy::GetPowerModeValueForAccount(const AppExecFwk::ElementName &admin,
    int32_t accountId, SettingsItem item, std::string &value)
{
    EDMLOGD("DeviceSettingsProxy::GetPowerModeValueForAccount");
    (void)admin;
    (void)accountId;
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    data.WriteInt32(static_cast<int32_t>(QueryPolicy::SELF));
    data.WriteInt32(static_cast<int32_t>(item));
    int32_t ret = EnterpriseDeviceMgrProxy::GetInstance()->GetPolicyNew(EdmInterfaceCode::POWER_MODE_SETTINGS,
        data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("DeviceSettingsProxy:GetPowerModeValueForAccount fail. %{public}d", ret);
        return ret;
    }
    value = reply.ReadString();
    return ERR_OK;
}

int32_t DeviceSettingsProxy::SetValueForAccountWithoutAdmin(int32_t accountId, SettingsItem item,
    const std::string &value, std::uint32_t interfaceCode)
{
    EDMLOGD("DeviceSettingsProxy::SetValueForAccountWithoutAdmin");
    if (accountId < EdmConstants::DEFAULT_USER_ID) {
        EDMLOGE("DeviceSettingsProxy::SetValueForAccountWithoutAdmin: accountId %{public}d < %{public}d",
            accountId, EdmConstants::DEFAULT_USER_ID);
        return EdmReturnErrCode::UID_INVALID;
    }
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(accountId);
    if (interfaceCode != EdmInterfaceCode::SET_DEVICE_NAME &&
        interfaceCode != EdmInterfaceCode::SET_FLOATING_NAVIGATION) {
        data.WriteInt32(static_cast<int32_t>(item));
    }
    data.WriteString(value);
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET, interfaceCode);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t DeviceSettingsProxy::GetValueForAccountWithoutAdmin(int32_t accountId, SettingsItem item,
    std::string &value, std::uint32_t interfaceCode)
{
    EDMLOGD("DeviceSettingsProxy::GetValueForAccountWithoutAdmin");
    if (accountId < EdmConstants::DEFAULT_USER_ID) {
        EDMLOGE("DeviceSettingsProxy::GetValueForAccountWithoutAdmin: accountId %{public}d < %{public}d",
            accountId, EdmConstants::DEFAULT_USER_ID);
        return EdmReturnErrCode::UID_INVALID;
    }
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(accountId);
    data.WriteInt32(static_cast<int32_t>(QueryPolicy::SELF));
    if (interfaceCode != EdmInterfaceCode::SET_DEVICE_NAME &&
        interfaceCode != EdmInterfaceCode::SET_FLOATING_NAVIGATION) {
        data.WriteInt32(static_cast<int32_t>(item));
    }
    int32_t ret = EnterpriseDeviceMgrProxy::GetInstance()->GetPolicyNew(
        static_cast<int32_t>(interfaceCode), data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("DeviceSettingsProxy::GetValueForAccountWithoutAdmin fail. %{public}d", ret);
        return ret;
    }
    value = reply.ReadString();
    return ERR_OK;
}

int32_t DeviceSettingsProxy::SetValueForAccount(const AppExecFwk::ElementName &admin,
    int32_t accountId, const std::string &value, const std::string &permissionTag)
{
    EDMLOGD("DeviceSettingsProxy::SetValueForAccount");
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(accountId);
    data.WriteParcelable(&admin);
    data.WriteString(permissionTag);
    data.WriteString(value);

    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::SET_DEVICE_NAME);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t DeviceSettingsProxy::GetValueForAccount(const AppExecFwk::ElementName &admin,
    int32_t accountId, std::string &value, const std::string &permissionTag)
{
    EDMLOGD("DeviceSettingsProxy::GetValueForAccount");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(accountId);
    data.WriteString(permissionTag);
    data.WriteInt32(HAS_ADMIN);
    data.WriteParcelable(&admin);
    proxy->GetPolicy(EdmInterfaceCode::SET_DEVICE_NAME, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicy fail. %{public}d", ret);
        return ret;
    }
    value = reply.ReadString();
    return ERR_OK;
}

int32_t DeviceSettingsProxy::SetFloatingNavigationForAccount(const AppExecFwk::ElementName &admin,
    int32_t accountId, const std::string &value, const std::string &permissionTag)
{
    EDMLOGD("DeviceSettingsProxy::SetFloatingNavigationForAccount");
    MessageParcel data;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(accountId);
    data.WriteParcelable(&admin);
    data.WriteString(permissionTag);
    data.WriteString(value);
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET,
        EdmInterfaceCode::SET_FLOATING_NAVIGATION);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t DeviceSettingsProxy::GetFloatingNavigationForAccount(const AppExecFwk::ElementName &admin,
    int32_t accountId, std::string &value, const std::string &permissionTag)
{
    EDMLOGD("DeviceSettingsProxy::GetFloatingNavigationForAccount");
    auto proxy = EnterpriseDeviceMgrProxy::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(accountId);
    data.WriteString(permissionTag);
    data.WriteInt32(HAS_ADMIN);
    data.WriteParcelable(&admin);
    proxy->GetPolicy(EdmInterfaceCode::SET_FLOATING_NAVIGATION, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetPolicy fail. %{public}d", ret);
        return ret;
    }
    value = reply.ReadString();
    return ERR_OK;
}

int32_t DeviceSettingsProxy::GetHiddenSettingsMenu(
    const AppExecFwk::ElementName &admin, int32_t &userId, std::vector<int32_t> &hiddenSettingsMenu)
{
    EDMLOGD("DeviceSettingsProxy::GetHiddenSettingsMenu");
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteInt32(HAS_ADMIN);
    data.WriteParcelable(&admin);
    EnterpriseDeviceMgrProxy::GetInstance()->GetPolicy(EdmInterfaceCode::HIDDEN_SETTINGS_MENU, data, reply);
    int32_t ret = ERR_INVALID_VALUE;
    bool blRes = reply.ReadInt32(ret) && (ret == ERR_OK);
    if (!blRes) {
        EDMLOGE("EnterpriseDeviceMgrProxy:GetHiddenSettingsMenu GetPolicy fail. %{public}d", ret);
        return ret;
    }
    reply.ReadInt32Vector(&hiddenSettingsMenu);
    if (hiddenSettingsMenu.empty()) {
        return ERR_OK;
    }
    return ERR_OK;
}

int32_t DeviceSettingsProxy::AddHiddenSettingsMenu(
    const AppExecFwk::ElementName &admin, int32_t &userId, std::vector<int32_t> &hiddenSettingsMenu)
{
    EDMLOGD("DeviceSettingsProxy::AddHiddenSettingsMenu");
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteInt32Vector(hiddenSettingsMenu);
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::HIDDEN_SETTINGS_MENU);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data, reply);
}

int32_t DeviceSettingsProxy::RemoveHiddenSettingsMenu(
    const AppExecFwk::ElementName &admin, int32_t &userId, std::vector<int32_t> &hiddenSettingsMenu)
{
    EDMLOGD("DeviceSettingsProxy::RemoveHiddenSettingsMenu");
    MessageParcel data;
    MessageParcel reply;
    data.WriteInterfaceToken(DESCRIPTOR);
    data.WriteInt32(HAS_USERID);
    data.WriteInt32(userId);
    data.WriteParcelable(&admin);
    data.WriteString(WITHOUT_PERMISSION_TAG);
    data.WriteInt32Vector(hiddenSettingsMenu);
    std::uint32_t funcCode =
        POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::REMOVE, EdmInterfaceCode::HIDDEN_SETTINGS_MENU);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data, reply);
}

int32_t DeviceSettingsProxy::SetEnterpriseDisplayInfo(const std::string &displayInfo)
{
    EDMLOGD("DeviceSettingsProxy::SetEnterpriseDisplayInfo");
    return EnterpriseDeviceMgrProxy::GetInstance()->SetEnterpriseDisplayInfo(displayInfo);
}

int32_t DeviceSettingsProxy::GetEnterpriseDisplayInfo(std::string &displayInfo)
{
    EDMLOGD("DeviceSettingsProxy::GetEnterpriseDisplayInfo");
    return EnterpriseDeviceMgrProxy::GetInstance()->GetEnterpriseDisplayInfo(displayInfo);
}

int32_t DeviceSettingsProxy::SetDisallowedPolicyImplicitAdmin(MessageParcel &data, uint32_t policyCode)
{
    EDMLOGD("DeviceSettingsProxy::SetDisallowedPolicyImplicitAdmin");
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW((std::uint32_t)FuncOperateType::SET, policyCode);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicyNew(funcCode, data);
}

int32_t DeviceSettingsProxy::GetDisallowedPolicyImplicitAdmin(MessageParcel &data, uint32_t policyCode,
    bool &result)
{
    EDMLOGD("DeviceSettingsProxy::GetDisallowedPolicyImplicitAdmin");
    MessageParcel reply;
    int32_t ret = EnterpriseDeviceMgrProxy::GetInstance()->GetPolicyNew(policyCode, data, reply);
    if (ret != ERR_OK) {
        EDMLOGW("DeviceSettingsProxy::GetDisallowedPolicyImplicitAdmin GetPolicyNew fail. %{public}d", ret);
        return ret;
    }
    result = false;
    if (!reply.ReadBool(result)) {
        EDMLOGE("DeviceSettingsProxy::GetDisallowedPolicyImplicitAdmin ReadBool fail.");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}

int32_t DeviceSettingsProxy::GetArrayStringPolicyImplicitAdmin(MessageParcel &data, uint32_t policyCode,
    std::vector<std::string> &result)
{
    EDMLOGD("DeviceSettingsProxy::GetArrayStringPolicyImplicitAdmin");
    MessageParcel reply;
    int32_t ret = EnterpriseDeviceMgrProxy::GetInstance()->GetPolicyNew(policyCode, data, reply);
    if (ret != ERR_OK) {
        EDMLOGW("DeviceSettingsProxy::GetArrayStringPolicyImplicitAdmin GetPolicyNew fail. %{public}d", ret);
        return ret;
    }
    if (!reply.ReadStringVector(&result)) {
        EDMLOGW("DeviceSettingsProxy::GetArrayStringPolicyImplicitAdmin ReadStringVector fail.");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    return ERR_OK;
}

int32_t DeviceSettingsProxy::SetSwitchStatus(MessageParcel &data)
{
    EDMLOGD("DeviceSettingsProxy::SetSwitchStatus");
    std::uint32_t funcCode = POLICY_FUNC_CODE((std::uint32_t)FuncOperateType::SET, EdmInterfaceCode::SET_SWITCH_STATUS);
    return EnterpriseDeviceMgrProxy::GetInstance()->HandleDevicePolicy(funcCode, data);
}

int32_t DeviceSettingsProxy::GetSwitchStatus(MessageParcel &data, SwitchStatus &status)
{
    EDMLOGD("DeviceSettingsProxy::GetSwitchStatus");
    MessageParcel reply;
    int32_t ret = EnterpriseDeviceMgrProxy::GetInstance()->GetPolicyNew(
        EdmInterfaceCode::SET_SWITCH_STATUS, data, reply);
    if (ret != ERR_OK) {
        EDMLOGE("DeviceSettingsProxy::GetSwitchStatus fail. %{public}d", ret);
        return ret;
    }
    int32_t switchStatus = reply.ReadInt32();
    if (switchStatus < static_cast<int32_t>(SwitchStatus::UNKNOWN) ||
        switchStatus > static_cast<int32_t>(SwitchStatus::FORCE_ON)) {
        EDMLOGE("DeviceSettingsProxy::GetSwitchStatus fail. switchStatus invalid");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    status = static_cast<SwitchStatus>(switchStatus);
    return ERR_OK;
}
} // namespace EDM
} // namespace OHOS