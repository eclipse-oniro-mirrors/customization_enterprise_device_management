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

#include "set_hotspot_password_plugin.h"

#include <cstring>

#include "edm_ipc_interface_code.h"
#include "iplugin_manager.h"
#include "securec.h"

namespace OHOS {
namespace EDM {
const int32_t HOTSPOT_PASSWORD_MIN_LENGTH = 8;
const int32_t HOTSPOT_PASSWORD_MAX_LENGTH = 63;
const int32_t ASCII_VISIBLE_MIN = 0x20;
const int32_t ASCII_VISIBLE_MAX = 0x7E;

const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(std::make_shared<SetHotspotPasswordPlugin>());

SetHotspotPasswordPlugin::SetHotspotPasswordPlugin()
{
    std::map<IPlugin::PermissionType, std::string> typePermissions;
    typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SETTINGS);
    policyCode_ = EdmInterfaceCode::SET_HOTSPOT_PASSWORD;
    policyName_ = PolicyName::POLICY_SET_HOTSPOT_PASSWORD;
    permissionConfig_ = IPlugin::PolicyPermissionConfig(typePermissions, IPlugin::ApiType::PUBLIC);
    needSave_ = false;
}

ErrCode SetHotspotPasswordPlugin::OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data, MessageParcel &reply,
    HandlePolicyData &policyData, int32_t userId)
{
    EDMLOGI("SetHotspotPasswordPlugin start set hotspot password.");
    // 密码属于敏感数据，与APN密码采用相同的IPC方式：先读密码长度再读密码数据，
    // 再以C字符串读取密码数据，避免std::string堆拷贝导致密码残留在内存中
    int32_t pwdLen = data.ReadInt32();
    if (pwdLen < HOTSPOT_PASSWORD_MIN_LENGTH || pwdLen > HOTSPOT_PASSWORD_MAX_LENGTH) {
        EDMLOGE("OnHandlePolicy hotspot password length is invalid, length:%{public}d.", pwdLen);
        return EdmReturnErrCode::HOTSPOT_PASSWORD_LENGTH_OR_CHAR_TYPE_INVALID;
    }
    const char *pwdParcel = data.ReadCString();
    // 禁止打印密码内容，防止敏感信息泄露；读取失败或空密码同样属于长度不合法
    if (pwdParcel == nullptr) {
        EDMLOGE("OnHandlePolicy read hotspot password failed.");
        return EdmReturnErrCode::HOTSPOT_PASSWORD_LENGTH_OR_CHAR_TYPE_INVALID;
    }
    // IPC接收缓冲区由IPC框架管理（binder共享内存对服务进程为只读映射），禁止对pwdParcel做memset，
    // 敏感数据的清除仅针对本函数内的副本password
    // 长度与实际数据不一致视为非法，防止伪造parcel导致越界读
    if (static_cast<int32_t>(strlen(pwdParcel)) != pwdLen) {
        EDMLOGE("OnHandlePolicy hotspot password length mismatch.");
        return EdmReturnErrCode::HOTSPOT_PASSWORD_LENGTH_OR_CHAR_TYPE_INVALID;
    }
    // 将密码复制到局部字符数组中处理，函数返回前统一清除，避免明文残留
    char password[HOTSPOT_PASSWORD_MAX_LENGTH + 1] = {0};
    errno_t copyRet = memcpy_s(password, sizeof(password), pwdParcel, pwdLen + 1);
    if (copyRet != EOK) {
        EDMLOGE("OnHandlePolicy copy hotspot password failed, ret:%{public}d.", copyRet);
        (void)memset_s(password, sizeof(password), 0, sizeof(password));
        return EdmReturnErrCode::HOTSPOT_PASSWORD_LENGTH_OR_CHAR_TYPE_INVALID;
    }
    // 密码仅支持ASCII可见字符(0x20~0x7E)
    for (int32_t i = 0; i < pwdLen; ++i) {
        unsigned char uc = static_cast<unsigned char>(password[i]);
        if (uc < ASCII_VISIBLE_MIN || uc > ASCII_VISIBLE_MAX) {
            EDMLOGE("OnHandlePolicy hotspot password contains non-printable ASCII character.");
            (void)memset_s(password, sizeof(password), 0, sizeof(password));
            return EdmReturnErrCode::HOTSPOT_PASSWORD_LENGTH_OR_CHAR_TYPE_INVALID;
        }
    }
    ErrCode ret = SetHotspotPassword(password);
    // 密码属于敏感数据，函数结束前安全清除局部缓冲区中的明文
    (void)memset_s(password, sizeof(password), 0, sizeof(password));
    return ret;
}

ErrCode SetHotspotPasswordPlugin::SetHotspotPassword(const char *password)
{
    auto hotspot = Wifi::WifiHotspot::GetInstance(WIFI_HOTSPOT_ABILITY_ID);
    if (hotspot == nullptr) {
        EDMLOGE("SetHotspotPasswordPlugin WifiHotspot GetInstance null");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    Wifi::HotspotConfig hotspotConfig;
    int32_t ret = hotspot->GetHotspotConfig(hotspotConfig);
    if (ret != ERR_OK) {
        EDMLOGE("SetHotspotPasswordPlugin GetHotspotConfig error.%{public}d", ret);
        return EdmReturnErrCode::SET_HOTSPOT_PASSWORD_FAILED;
    }
    // 密码仅在WPA_PSK/WPA2_PSK安全类型下生效，当前类型不合法时设置为WPA2_PSK
    Wifi::KeyMgmt keyMgmt = hotspotConfig.GetSecurityType();
    if (keyMgmt != Wifi::KeyMgmt::WPA_PSK && keyMgmt != Wifi::KeyMgmt::WPA2_PSK) {
        EDMLOGI("SetHotspotPasswordPlugin key mgmt %{public}d is invalid, set to WPA2_PSK.",
            static_cast<int32_t>(keyMgmt));
        hotspotConfig.SetSecurityType(Wifi::KeyMgmt::WPA2_PSK);
    }
    hotspotConfig.SetPreSharedKey(password);
    return ApplyHotspotConfig(*hotspot, hotspotConfig);
}

ErrCode SetHotspotPasswordPlugin::ApplyHotspotConfig(Wifi::WifiHotspot &hotspot,
    const Wifi::HotspotConfig &hotspotConfig)
{
    bool isHotspotActive = false;
    int32_t ret = hotspot.IsHotspotActive(isHotspotActive);
    if (ret != ERR_OK) {
        EDMLOGE("SetHotspotPasswordPlugin ApplyHotspotConfig IsHotspotActive error.%{public}d", ret);
        return EdmReturnErrCode::SET_HOTSPOT_PASSWORD_FAILED;
    }
    if (isHotspotActive) {
        ret = hotspot.DisableHotspot();
        if (ret != ERR_OK) {
            EDMLOGE("SetHotspotPasswordPlugin ApplyHotspotConfig DisableHotspot error.%{public}d", ret);
            return EdmReturnErrCode::SET_HOTSPOT_PASSWORD_FAILED;
        }
        ret = hotspot.SetHotspotConfig(hotspotConfig);
        if (ret != ERR_OK) {
            EDMLOGE("SetHotspotPasswordPlugin ApplyHotspotConfig SetHotspotConfig error.%{public}d", ret);
            return EdmReturnErrCode::SET_HOTSPOT_PASSWORD_FAILED;
        }
        ret = hotspot.EnableHotspot();
        if (ret != ERR_OK) {
            EDMLOGE("SetHotspotPasswordPlugin ApplyHotspotConfig EnableHotspot error.%{public}d", ret);
            return EdmReturnErrCode::SET_HOTSPOT_PASSWORD_FAILED;
        }
    } else {
        ret = hotspot.SetHotspotConfig(hotspotConfig);
        if (ret != ERR_OK) {
            EDMLOGE("SetHotspotPasswordPlugin ApplyHotspotConfig SetHotspotConfig error.%{public}d", ret);
            return EdmReturnErrCode::SET_HOTSPOT_PASSWORD_FAILED;
        }
    }
    return ERR_OK;
}
} // namespace EDM
} // namespace OHOS