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

#ifndef SERVICES_EDM_INCLUDE_CONNECTION_CALLBACK_STRATEGIES_H
#define SERVICES_EDM_INCLUDE_CONNECTION_CALLBACK_STRATEGIES_H

#include "icallback_strategy.h"
#include "ienterprise_admin.h"
#include "policy_struct.h"
#include "external_storage_device_info.h"
#include "notification_received_info.h"
#include "sms_receive_info.h"
#include "usb_device_info.h"

namespace OHOS {
namespace EDM {

class StartStrategy : public ICallbackStrategy {
private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override { return true; }
};

class AdminStrategy : public ICallbackStrategy {
public:
    explicit AdminStrategy(uint32_t code) : ICallbackStrategy(code) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
};

class DeviceAdminStrategy : public ICallbackStrategy {
public:
    DeviceAdminStrategy(uint32_t code, const std::string& bundleName)
        : ICallbackStrategy(code), bundleName_(bundleName) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    std::string bundleName_;
};

class BundleStrategy : public ICallbackStrategy {
public:
    BundleStrategy(uint32_t code, const std::string& bundleName, int32_t accountId)
        : ICallbackStrategy(code), bundleName_(bundleName), accountId_(accountId) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    std::string bundleName_;
    int32_t accountId_;
};

class AppStrategy : public ICallbackStrategy {
public:
    AppStrategy(uint32_t code, const std::string& bundleName)
        : ICallbackStrategy(code), bundleName_(bundleName) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    std::string bundleName_;
};

class SystemUpdateStrategy : public ICallbackStrategy {
public:
    explicit SystemUpdateStrategy(const UpdateInfo& updateInfo)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_SYSTEM_UPDATE), updateInfo_(updateInfo) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    UpdateInfo updateInfo_;
};

class AccountStrategy : public ICallbackStrategy {
public:
    AccountStrategy(uint32_t code, int32_t accountId, int32_t oldAccountId = INVALID_ACCOUNT_ID)
        : ICallbackStrategy(code), accountId_(accountId), oldAccountId_(oldAccountId) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    int32_t accountId_;
    int32_t oldAccountId_;
};

class KioskModeStrategy : public ICallbackStrategy {
public:
    KioskModeStrategy(uint32_t code, const std::string& bundleName, int32_t accountId)
        : ICallbackStrategy(code), bundleName_(bundleName), accountId_(accountId) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    std::string bundleName_;
    int32_t accountId_;
};

class MarketAppsInstallStatusChangedStrategy : public ICallbackStrategy {
public:
    MarketAppsInstallStatusChangedStrategy(const std::string& bundleName, int32_t status)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_MARKET_INSTALL_STATUS_CHANGED),
          bundleName_(bundleName), status_(status) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    std::string bundleName_;
    int32_t status_;
};

class InhouseAppsInstallStatusChangedStrategy : public ICallbackStrategy {
public:
    InhouseAppsInstallStatusChangedStrategy(const std::string& bundleName, int32_t accountId, int32_t status)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_INHOUSE_INSTALL_STATUS_CHANGED),
          bundleName_(bundleName), accountId_(accountId), status_(status) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    std::string bundleName_;
    int32_t accountId_;
    int32_t status_;
};

class VirtualAppInstallResultStrategy : public ICallbackStrategy {
public:
    VirtualAppInstallResultStrategy(const std::string& bundleName, int32_t accountId, int32_t status,
        const std::string& errMsg = "")
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_VIRTUAL_APP_INSTALL_RESULT),
          bundleName_(bundleName), accountId_(accountId), status_(status), errMsg_(errMsg) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    std::string bundleName_;
    int32_t accountId_;
    int32_t status_;
    std::string errMsg_;
};

class LogCollectedStrategy : public ICallbackStrategy {
public:
    explicit LogCollectedStrategy(bool isSuccess)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_LOG_COLLECTED), isSuccess_(isSuccess) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    bool isSuccess_;
};

class KeyEventStrategy : public ICallbackStrategy {
public:
    explicit KeyEventStrategy(const std::string& keyEvent)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_KEY_EVENT), keyEvent_(keyEvent) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    std::string keyEvent_;
};

class StartupGuideCompletedStrategy : public ICallbackStrategy {
public:
    explicit StartupGuideCompletedStrategy(int32_t type)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_STARTUP_GUIDE_COMPLETED), type_(type) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    int32_t type_;
};

class DeviceBootCompletedStrategy : public ICallbackStrategy {
public:
    DeviceBootCompletedStrategy()
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_DEVICE_BOOT_COMPLETED) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
};

class AdminPolicyChangedStrategy : public ICallbackStrategy {
public:
    explicit AdminPolicyChangedStrategy(const PolicyChangedEvent& event)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_POLICIES_CHANGED), event_(event) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    PolicyChangedEvent event_;
};

class UnmountExternalStorageDeviceStrategy : public ICallbackStrategy {
public:
    explicit UnmountExternalStorageDeviceStrategy(const ExternalStorageDeviceInfo& deviceInfo)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_UNMOUNT_EXTERNAL_STORAGE_DEVICE), deviceInfo_(deviceInfo) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    ExternalStorageDeviceInfo deviceInfo_;
};

class PasswordFailedStrategy : public ICallbackStrategy {
public:
    PasswordFailedStrategy(int32_t cumulativeFailedCount, int32_t userId)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_PASSWORD_FAILED),
          cumulativeFailedCount_(cumulativeFailedCount), userId_(userId) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    int32_t cumulativeFailedCount_;
    int32_t userId_;
};

class NotificationReceivedStrategy : public ICallbackStrategy {
public:
    explicit NotificationReceivedStrategy(const NotificationReceivedInfo &info)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_NOTIFICATION_RECEIVED), info_(info) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    NotificationReceivedInfo info_;
};

class SmsReceivedStrategy : public ICallbackStrategy {
public:
    explicit SmsReceivedStrategy(const SmsReceiveInfo& smsInfo)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_SMS_RECEIVED), smsInfo_(smsInfo) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    SmsReceiveInfo smsInfo_;
};

class UsbDeviceAddedStrategy : public ICallbackStrategy {
public:
    explicit UsbDeviceAddedStrategy(const UsbDeviceInfo &usbDeviceInfo)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_USB_DEVICE_ADDED), usbDeviceInfo_(usbDeviceInfo) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    UsbDeviceInfo usbDeviceInfo_;
};

class NetworkInterfaceStateChangedStrategy : public ICallbackStrategy {
public:
    NetworkInterfaceStateChangedStrategy(const std::string &interfaceName, int32_t state)
        : ICallbackStrategy(IEnterpriseAdmin::COMMAND_ON_NETWORK_INTERFACE_STATE_CHANGED),
          interfaceName_(interfaceName), state_(state) {}

private:
    bool ExecuteImpl(const sptr<EnterpriseAdminProxy>& proxy) override;
    std::string interfaceName_;
    int32_t state_;
};

} // namespace EDM
} // namespace OHOS
#endif // SERVICES_EDM_INCLUDE_CONNECTION_CALLBACK_STRATEGIES_H
