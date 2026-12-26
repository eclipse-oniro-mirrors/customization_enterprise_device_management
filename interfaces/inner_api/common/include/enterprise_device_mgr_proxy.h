/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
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

#ifndef INTERFACES_INNER_API_INCLUDE_ENTERPRISE_DEVICE_MGR_PROXY_H
#define INTERFACES_INNER_API_INCLUDE_ENTERPRISE_DEVICE_MGR_PROXY_H

#include "enable_source.h"
#include <message_parcel.h>

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "ienterprise_device_mgr.h"
#include "external_storage_device_info.h"

namespace OHOS {
namespace EDM {
constexpr int32_t DEFAULT_USER_ID = 100;
constexpr int32_t HAS_ADMIN = 0;
constexpr int32_t WITHOUT_ADMIN = 1;
constexpr int32_t WITHOUT_USERID = 0;
constexpr int32_t HAS_USERID = 1;
constexpr const char *WITHOUT_PERMISSION_TAG = "";

class EnterpriseDeviceMgrProxy {
public:
    static std::shared_ptr<EnterpriseDeviceMgrProxy> GetInstance();
    static void DestroyInstance();

    ErrCode EnableAdmin(AppExecFwk::ElementName &admin, EntInfo &entInfo, AdminType type, int32_t userId,
        bool enableSelf = false, EnableSource enableSource = EnableSource::DEPLOY,
        const std::map<std::string, std::string> &parameters = {});
    ErrCode DisableAdmin(AppExecFwk::ElementName &admin, int32_t userId);
    ErrCode DisableSuperAdmin(const std::string &bundleName);
    ErrCode GetEnabledAdmin(AdminType type, std::vector<std::string> &enabledAdminList);
    ErrCode GetEnterpriseInfo(AppExecFwk::ElementName &admin, EntInfo &entInfo);
    ErrCode SetEnterpriseInfo(AppExecFwk::ElementName &admin, EntInfo &entInfo);
    ErrCode HandleManagedEvent(const AppExecFwk::ElementName &admin, const std::vector<uint32_t> &events,
        bool subscribe);
    ErrCode SubscribeSmsEvent();
    ErrCode UnsubscribeSmsEvent();
    ErrCode SubscribeNotificationEvent();
    ErrCode UnsubscribeNotificationEvent();
    ErrCode IsSuperAdmin(const std::string &bundleName, bool &result);
    ErrCode IsByodAdmin(const AppExecFwk::ElementName &admin, bool &result);
    ErrCode IsAdminEnabled(AppExecFwk::ElementName &admin, int32_t userId, bool &result);
    int32_t HandleDevicePolicy(int32_t policyCode, MessageParcel &data);
    int32_t HandleDevicePolicy(int32_t policyCode, MessageParcel &data, MessageParcel &reply);
    int32_t HandleDevicePolicyNew(int32_t policyCode, MessageParcel &data);
    int32_t HandleDevicePolicyNew(int32_t policyCode, MessageParcel &data, MessageParcel &reply);
    int32_t HandleDevicePolicyNew(int32_t policyCode, MessageParcel &data, MessageParcel &reply,
        int32_t timeoutMs);
    ErrCode AuthorizeAdmin(AppExecFwk::ElementName &admin, std::string &bundleName);
    ErrCode GetSuperAdmin(std::string &bundleName, std::string &abilityName);
    ErrCode GetEnterpriseManagedTips(std::string &tips);
    ErrCode SetEnterpriseDisplayInfo(const std::string &displayInfo);
    ErrCode GetEnterpriseDisplayInfo(std::string &displayInfo);
    ErrCode SetDelegatedPolicies(AppExecFwk::ElementName &parentAdmin, std::string &bundleName,
        std::vector<std::string> &policies);
    ErrCode GetDelegatedPolicies(AppExecFwk::ElementName &parentAdmin, std::string &bundleOrPolicyName, uint32_t code,
        std::vector<std::string> &result);
    ErrCode GetAdmins(std::vector<std::shared_ptr<AAFwk::Want>> &wants);
    ErrCode GetAdminInfos(std::vector<std::shared_ptr<AAFwk::Want>> &wants);
    ErrCode CheckAndGetAdminProvisionInfo(AppExecFwk::ElementName &admin, std::string &bundleName);
    ErrCode ReplaceSuperAdmin(AppExecFwk::ElementName &oldAdmin, AppExecFwk::ElementName &newAdmin, bool keepPolicy);
    ErrCode SetAdminRunningMode(AppExecFwk::ElementName &admin, uint32_t runningMode);
    ErrCode SetDelegatedPolicies(std::string &bundleName, std::vector<std::string> &policies, int32_t userId);
    ErrCode SetBundleInstallPolicies(std::vector<std::string> &bundles, int32_t userId, int32_t policyType);
    ErrCode EnableDeviceAdmin(AppExecFwk::ElementName &admin);
    ErrCode DisableDeviceAdmin(AppExecFwk::ElementName &admin);
    ErrCode StartAbilityByAdmin(const AppExecFwk::ElementName &admin, const AAFwk::Want &want);
    ErrCode EnableSelfDeviceAdmin(const AppExecFwk::ElementName &admin, std::string &credential);
    ErrCode UninstallSelf();
    ErrCode NotifyUnmountExternalStorageDeviceInfo(const ExternalStorageDeviceInfo &deviceInfo);

    void GetEnabledSuperAdmin(std::string &enabledAdmin);
    bool IsSuperAdminExist();
    ErrCode IsSelfSuperAdmin(bool &result);
    bool IsFeatureSupported(int32_t feature);
    void GetEnabledAdmins(std::vector<std::string> &enabledAdminList);
    int32_t SetPolicyDisabled(const AppExecFwk::ElementName &admin, bool isDisabled, uint32_t policyCode,
        std::string permissionTag = WITHOUT_PERMISSION_TAG);
    int32_t SetPolicyDisabled(MessageParcel &data, uint32_t policyCode);
    int32_t IsPolicyDisabled(const AppExecFwk::ElementName *admin, int policyCode, bool &result,
        std::string permissionTag = WITHOUT_PERMISSION_TAG);
    int32_t IsPolicyDisabled(MessageParcel &data, uint32_t policyCode, bool &result);
    bool GetPolicyValue(MessageParcel &data, uint32_t policyCode, std::string &policyData);
    bool GetPolicyArray(AppExecFwk::ElementName *admin, int policyCode, std::vector<std::string> &policyData,
        int32_t userId = DEFAULT_USER_ID);
    bool GetPolicyMap(AppExecFwk::ElementName *admin, int policyCode, std::map<std::string, std::string> &policyData,
        int32_t userId = DEFAULT_USER_ID);
    bool GetPolicyData(AppExecFwk::ElementName *admin, int policyCode, int32_t userId, MessageParcel &reply);
    bool GetPolicy(int policyCode, MessageParcel &data, MessageParcel &reply);
    int32_t GetPolicyNew(int policyCode, MessageParcel &data, MessageParcel &reply);
    bool IsEdmEnabled();
    bool IsEdmExtEnabled();
    bool CheckDataInEdmDisabled(MessageParcel &data);
    sptr<IRemoteObject> GetEdmRemoteObject();

private:
    sptr<IRemoteObject> LoadAndGetEdmService();
    void GetEnabledAdmins(AdminType type, std::vector<std::string> &enabledAdminList);

    static std::shared_ptr<EnterpriseDeviceMgrProxy> instance_;
    static std::mutex mutexLock_;
};
} // namespace EDM
} // namespace OHOS

#endif // INTERFACES_INNER_API_INCLUDE_ENTERPRISE_DEVICE_MGR_PROXY_H
