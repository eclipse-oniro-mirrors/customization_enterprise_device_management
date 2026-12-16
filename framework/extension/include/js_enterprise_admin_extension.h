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

#ifndef FRAMEWORK_EXTENSION_INCLUDE_JS_ENTERPRISE_ADMIN_EXTENSION_H
#define FRAMEWORK_EXTENSION_INCLUDE_JS_ENTERPRISE_ADMIN_EXTENSION_H

#include <string>

#include "enterprise_admin_extension.h"
#include "js_runtime.h"
#include "policy_changed_event.h"
#include "policy_struct.h"
#include "key_code.h"
#include "external_storage_device_info.h"
#include "notification_received_info.h"
#include "sms_receive_info.h"
#include "usb_device_info.h"

namespace OHOS {
namespace EDM {
/**
 * @brief js-level enterprise admin extension.
 */
class JsEnterpriseAdminExtension : public EnterpriseAdminExtension {
public:
    JsEnterpriseAdminExtension(AbilityRuntime::JsRuntime& jsRuntime);

    ~JsEnterpriseAdminExtension() override;

    /**
     * @brief Create JsEnterpriseAdminExtension.
     *
     * @param runtime The runtime.
     * @return The JsEnterpriseAdminExtension instance.
     */
    static JsEnterpriseAdminExtension* Create(const std::unique_ptr<AbilityRuntime::Runtime>& runtime);

    void Init(const std::shared_ptr<AppExecFwk::AbilityLocalRecord>& record,
              const std::shared_ptr<AppExecFwk::OHOSApplication>& application,
              std::shared_ptr<AppExecFwk::AbilityHandler>& handler,
              const sptr<IRemoteObject>& token) override;

    void OnStart(const AAFwk::Want& want) override;

    sptr<IRemoteObject> OnConnect(const AAFwk::Want& want) override;

    void OnDisconnect(const AAFwk::Want& want) override;

    void OnStop() override;

    void OnAdmin(uint32_t code);

    void OnBundle(uint32_t code, const std::string &bundleName, int32_t accountId);

    void OnApp(uint32_t code, const std::string &bundleName);

    void OnSystemUpdate(const UpdateInfo &updateInfo);

    void OnAccount(uint32_t code, const int32_t accountId, const int32_t oldAccountId);

    void OnKioskMode(uint32_t code, const std::string &bundleName, int32_t accountId);

    void OnMarketAppsInstallStatusChanged(const std::string &bundleName, int32_t status);

    void OnVirtualAppInstallResult(const std::string &bundleName, int32_t accountId, int32_t status,
        const std::string &errMsg);

    void OnInhouseAppsInstallStatusChanged(const std::string &bundleName, int32_t accountId, int32_t status);

    void OnDeviceAdmin(uint32_t code, const std::string &bundleName);

    void OnLogCollected(bool isSuccess);

    void OnKeyEvent(const std::string &event);

    void OnStartupGuideCompleted(int32_t type);

    void OnDeviceBootCompleted();

    void OnAdminPolicyChanged(const PolicyChangedEvent &policyChangedEvent);

    void OnUnmountExternalStorageDevice(const ExternalStorageDeviceInfo &deviceInfo);

    void OnPasswordFailed(int32_t cumulativeFailedCount, int32_t userId);

    void OnNotificationReceived(const NotificationReceivedInfo &info);

    void OnSmsReceived(const SmsReceiveInfo &smsInfo);

    void OnNetworkInterfaceStateChange(const std::string &interfaceName, int32_t state);

    void OnUsbDeviceAdded(const UsbDeviceInfo &usbDeviceInfo);

private:
    napi_value CallObjectMethod(const char* name, napi_value* argv, size_t argc);

    void BindContext(napi_env env, napi_value obj);

    void GetSrcPath(std::string& srcPath);

    napi_value CreateUpdateInfoObject(napi_env env, const UpdateInfo &updateInfo);

    napi_value CreateInstallationResultObject(napi_env env, const std::string &bundleName, int32_t status,
        const std::string &errMsg = "");

    napi_value CreateResultObject(napi_env env, int32_t success);

    napi_value CreateKeyEventInfoObject(napi_env env, const OHOS::EDM::KeyEvent &keyEventInfo);

    napi_value CreatePolicyChangedEvent(napi_env env, const PolicyChangedEvent &policyChangedEvent);

    napi_value CreateExternalStorageDeviceInfoObject(napi_env env, const ExternalStorageDeviceInfo &deviceInfo);

    napi_value CreateNotificationReceivedInfoObject(napi_env env, const NotificationReceivedInfo &info);

    napi_value CreateSmsReceiveInfoObject(napi_env env, const SmsReceiveInfo &smsInfo);

    napi_value CreateUsbInterfaceInfoObject(napi_env env, const USBInterfaceInfo &iface);

    napi_value CreateUsbConfigurationInfoObject(napi_env env, const USBConfigurationInfo &config);

    napi_value CreateUsbDeviceInfoObject(napi_env env, const UsbDeviceInfo &usbDeviceInfo);

    bool ParseKeyEventInfo(const std::string &jsonString, OHOS::EDM::KeyEvent &keyEventInfo);

    AbilityRuntime::JsRuntime& jsRuntime_;

    std::unique_ptr<NativeReference> jsObj_{nullptr};

    std::shared_ptr<NativeReference> shellContextRef_ = nullptr;
};
}  // namespace EDM
}  // namespace OHOS
#endif  // FRAMEWORK_EXTENSION_INCLUDE_JS_ENTERPRISE_ADMIN_EXTENSION_H
