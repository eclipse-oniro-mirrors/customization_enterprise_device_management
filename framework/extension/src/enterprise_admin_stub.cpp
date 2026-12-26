/*
 * Copyright (c) 2022-2023 Huawei Device Co., Ltd.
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

#include "enterprise_admin_stub.h"

#include <accesstoken_kit.h>
#include <ipc_skeleton.h>
#include <memory>

#include "edm_errors.h"
#include "edm_log.h"
#include "external_storage_device_info.h"
#include "policy_changed_event.h"
#include "sms_receive_info.h"
#include "usb_device_info.h"

namespace OHOS {
namespace EDM {

constexpr const int EDM_UID = 3057;

EnterpriseAdminStub::EnterpriseAdminStub()
{
    EDMLOGI("EnterpriseAdminStub()");
    InitHandleFuncMap();
}

EnterpriseAdminStub::~EnterpriseAdminStub()
{
    EDMLOGI("~EnterpriseAdminStub()");
}

void EnterpriseAdminStub::InitHandleFuncMap()
{
    InitAdminHandleFuncs();
    InitBundleHandleFuncs();
    InitAppHandleFuncs();
    InitAccountHandleFuncs();
    InitKioskHandleFuncs();
    InitInstallHandleFuncs();
    InitSystemEventHandleFuncs();
}

void EnterpriseAdminStub::InitAdminHandleFuncs()
{
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_ADMIN_ENABLED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnAdminInner(code, data, reply); };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_ADMIN_DISABLED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnAdminInner(code, data, reply); };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_DEVICE_ADMIN_ENABLED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnDeviceAdminInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_DEVICE_ADMIN_DISABLED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnDeviceAdminInner(code, data, reply);
        };
}

void EnterpriseAdminStub::InitBundleHandleFuncs()
{
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_BUNDLE_ADDED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnBundleInner(code, data, reply); };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_BUNDLE_REMOVED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnBundleInner(code, data, reply); };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_BUNDLE_UPDATED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnBundleInner(code, data, reply); };
}

void EnterpriseAdminStub::InitAppHandleFuncs()
{
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_APP_START] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnAppInner(code, data, reply); };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_APP_STOP] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnAppInner(code, data, reply); };
}

void EnterpriseAdminStub::InitAccountHandleFuncs()
{
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_ACCOUNT_ADDED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnAccountInner(code, data, reply); };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_ACCOUNT_SWITCHED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnAccountInner(code, data, reply); };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_ACCOUNT_REMOVED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnAccountInner(code, data, reply); };
}

void EnterpriseAdminStub::InitKioskHandleFuncs()
{
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_KIOSK_MODE_ENTERING] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnKioskModeInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_KIOSK_MODE_EXITING] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnKioskModeInner(code, data, reply);
        };
}

void EnterpriseAdminStub::InitInstallHandleFuncs()
{
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_SYSTEM_UPDATE] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnSystemUpdateInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_MARKET_INSTALL_STATUS_CHANGED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnMarketAppsInstallStatusChangedInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_INHOUSE_INSTALL_STATUS_CHANGED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnInhouseAppsInstallStatusChangedInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_LOG_COLLECTED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnLogCollectedInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_VIRTUAL_APP_INSTALL_RESULT] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnVirtualAppInstallResultInner(code, data, reply);
        };
}

void EnterpriseAdminStub::InitSystemEventHandleFuncs()
{
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_KEY_EVENT] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) { return OnKeyEventInner(code, data, reply); };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_STARTUP_GUIDE_COMPLETED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnStartupGuideCompletedInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_DEVICE_BOOT_COMPLETED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnDeviceBootCompletedInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_POLICIES_CHANGED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnAdminPolicyChangedInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_UNMOUNT_EXTERNAL_STORAGE_DEVICE] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnUnmountExternalStorageDeviceInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_PASSWORD_FAILED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnPasswordFailedInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_SMS_RECEIVED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnSmsReceivedInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_USB_DEVICE_ADDED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnUsbDeviceAddedInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_NOTIFICATION_RECEIVED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnNotificationReceivedInner(code, data, reply);
        };
    handleFuncMap_[IEnterpriseAdmin::COMMAND_ON_NETWORK_INTERFACE_STATE_CHANGED] =
        [this](uint32_t code, MessageParcel& data, MessageParcel& reply) {
            return OnNetworkInterfaceStateChangeInner(code, data, reply);
        };
}

int32_t EnterpriseAdminStub::CallFuncByCode(uint32_t code, MessageParcel& data, MessageParcel& reply,
    MessageOption &option)
{
    auto it = handleFuncMap_.find(code);
    if (it == handleFuncMap_.end()) {
        EDMLOGE("EnterpriseAdminStub code %{public}u is not exist.", code);
        return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
    }
    EDMLOGI("EnterpriseAdminStub::CallFuncByCode %{public}u start.", code);
    if (!it->second(code, data, reply)) {
        EDMLOGE("EnterpriseAdminStub::CallFuncByCode %{public}u failed.", code);
        return CALL_FUN_FAILED;
    }
    return ERR_NONE;
}

bool EnterpriseAdminStub::OnSmsReceivedInner(uint32_t code, MessageParcel& data,
    MessageParcel& reply)
{
    EDMLOGI("EnterpriseAdminStub::OnSmsReceivedInner");
    std::unique_ptr<SmsReceiveInfo> smsInfo(SmsReceiveInfo::Unmarshalling(data));
    if (smsInfo == nullptr) {
        EDMLOGE("OnSmsReceivedInner read smsInfo failed");
        return false;
    }
    return OnSmsReceived(*smsInfo);
}

bool EnterpriseAdminStub::OnUsbDeviceAddedInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    EDMLOGI("EnterpriseAdminStub::OnUsbDeviceAddedInner");
    UsbDeviceInfo usbDeviceInfo;
    if (!UsbDeviceInfo::Unmarshalling(data, usbDeviceInfo)) {
        EDMLOGE("OnUsbDeviceAddedInner read usbDeviceInfo failed");
        return false;
    }
    return OnUsbDeviceAdded(usbDeviceInfo);
}

bool EnterpriseAdminStub::OnAdminInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    return OnAdmin(code);
}

bool EnterpriseAdminStub::OnBundleInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    std::string bundleName = data.ReadString();
    int32_t accountId = data.ReadInt32();
    return OnBundle(code, bundleName, accountId);
}

bool EnterpriseAdminStub::OnAppInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    std::string bundleName = data.ReadString();
    return OnApp(code, bundleName);
}

bool EnterpriseAdminStub::OnSystemUpdateInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    UpdateInfo updateInfo;
    updateInfo.version = data.ReadString();
    updateInfo.firstReceivedTime = data.ReadInt64();
    updateInfo.packageType = data.ReadString();
    return OnSystemUpdate(updateInfo);
}

bool EnterpriseAdminStub::OnAccountInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    int32_t accountId = data.ReadInt32();
    // oldAccountId（可选）为账号事件 parcel 的最后一个字段：旧版本 Proxy 未下发时
    // ReadInt32(value) 返回 false 且不修改出参，oldAccountId 保持 INVALID_ACCOUNT_ID，向前兼容
    int32_t oldAccountId = INVALID_ACCOUNT_ID;
    data.ReadInt32(oldAccountId);
    return OnAccount(code, accountId, oldAccountId);
}

bool EnterpriseAdminStub::OnKioskModeInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    std::string bundleName = data.ReadString();
    int32_t accountId = data.ReadInt32();
    return OnKioskMode(code, bundleName, accountId);
}

bool EnterpriseAdminStub::OnMarketAppsInstallStatusChangedInner(uint32_t code, MessageParcel& data,
    MessageParcel& reply)
{
    std::string bundleName = data.ReadString();
    int32_t status = data.ReadInt32();
    return OnMarketAppsInstallStatusChanged(bundleName, status);
}

bool EnterpriseAdminStub::OnVirtualAppInstallResultInner(uint32_t code, MessageParcel& data,
    MessageParcel& reply)
{
    std::string bundleName = data.ReadString();
    int32_t accountId = data.ReadInt32();
    int32_t status = data.ReadInt32();
    std::string errMsg = data.ReadString();
    return OnVirtualAppInstallResult(bundleName, accountId, status, errMsg);
}

bool EnterpriseAdminStub::OnInhouseAppsInstallStatusChangedInner(uint32_t code, MessageParcel& data,
    MessageParcel& reply)
{
    std::string bundleName = data.ReadString();
    int32_t accountId = data.ReadInt32();
    int32_t status = data.ReadInt32();
    return OnInhouseAppsInstallStatusChanged(bundleName, accountId, status);
}

bool EnterpriseAdminStub::OnDeviceAdminInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    std::string bundleName = data.ReadString();
    return OnDeviceAdmin(code, bundleName);
}

bool EnterpriseAdminStub::OnLogCollectedInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    bool isSuccess = data.ReadBool();
    return OnLogCollected(isSuccess);
}

bool EnterpriseAdminStub::OnKeyEventInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    std::string event = data.ReadString();
    return OnKeyEvent(event);
}

bool EnterpriseAdminStub::OnStartupGuideCompletedInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    int32_t type = data.ReadInt32();
    return OnStartupGuideCompleted(type);
}

bool EnterpriseAdminStub::OnDeviceBootCompletedInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    return OnDeviceBootCompleted();
}

bool EnterpriseAdminStub::OnAdminPolicyChangedInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    PolicyChangedEvent event;
    PolicyChangedEvent::Unmarshalling(data, event);
    return OnAdminPolicyChanged(event);
}

bool EnterpriseAdminStub::OnUnmountExternalStorageDeviceInner(uint32_t code, MessageParcel& data,
    MessageParcel& reply)
{
    EDMLOGI("EnterpriseAdminStub::OnUnmountExternalStorageDeviceInner");
    std::unique_ptr<ExternalStorageDeviceInfo> deviceInfo(ExternalStorageDeviceInfo::Unmarshalling(data));
    if (deviceInfo == nullptr) {
        EDMLOGE("OnUnmountExternalStorageDeviceInner read deviceInfo failed");
        return false;
    }
    return OnUnmountExternalStorageDevice(*deviceInfo);
}

bool EnterpriseAdminStub::OnPasswordFailedInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    EDMLOGI("EnterpriseAdminStub::OnPasswordFailedInner");
    int32_t cumulativeFailedCount = data.ReadInt32();
    int32_t userId = data.ReadInt32();
    return OnPasswordFailed(cumulativeFailedCount, userId);
}

bool EnterpriseAdminStub::OnNotificationReceivedInner(uint32_t code, MessageParcel& data, MessageParcel& reply)
{
    EDMLOGI("EnterpriseAdminStub::OnNotificationReceivedInner");
    std::unique_ptr<NotificationReceivedInfo> info(NotificationReceivedInfo::Unmarshalling(data));
    if (info == nullptr) {
        EDMLOGE("OnNotificationReceivedInner read info failed");
        return false;
    }
    return OnNotificationReceived(*info);
}

bool EnterpriseAdminStub::OnNetworkInterfaceStateChangeInner(uint32_t code, MessageParcel& data,
    MessageParcel& reply)
{
    EDMLOGI("EnterpriseAdminStub::OnNetworkInterfaceStateChangeInner");
    std::string interfaceName;
    if (!data.ReadString(interfaceName)) {
        EDMLOGE("OnNetworkInterfaceStateChangeInner read interface name failed");
        return false;
    }
    int32_t state = 0;
    if (!data.ReadInt32(state)) {
        EDMLOGE("OnNetworkInterfaceStateChangeInner read state failed");
        return false;
    }
    return OnNetworkInterfaceStateChange(interfaceName, state);
}

int32_t EnterpriseAdminStub::OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply,
    MessageOption &option)
{
    auto remoteDescriptor = data.ReadInterfaceToken();
    if (GetDescriptor() != remoteDescriptor) {
        EDMLOGE("EnterpriseAdminStub::OnRemoteRequest failed, descriptor is not matched!");
        return DESCRIPTOR_NOT_MATCHED;
    }

    Security::AccessToken::AccessTokenID callerToken = IPCSkeleton::GetCallingTokenID();
    Security::AccessToken::ATokenTypeEnum tokenType =
        Security::AccessToken::AccessTokenKit::GetTokenTypeFlag(callerToken);
    if (tokenType != Security::AccessToken::ATokenTypeEnum::TOKEN_NATIVE) {
        EDMLOGE("EnterpriseAdminStub::OnRemoteRequest failed, caller tokenType is not matched");
        return CALLER_TOKEN_TYPE_ERR;
    }
    int uid = GetCallingUid();
    if (uid != EDM_UID) {
        EDMLOGE("EnterpriseAdminStub::OnRemoteRequest failed, caller uid is not matched");
        return CALLER_UID_ERR;
    }
    return CallFuncByCode(code, data, reply, option);
}

} // namespace EDM
} // namespace OHOS
