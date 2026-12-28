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
#ifndef TEST_FUZZTEST_COMMON_INCLUDE_EDM_ABILITY_FUZZ_HELPER_H
#define TEST_FUZZTEST_COMMON_INCLUDE_EDM_ABILITY_FUZZ_HELPER_H

#include <memory>
#include <string>
#include <vector>

#include "admin_manager.h"
#include "edm_constants.h"
#include "iexternal_manager_factory.h"

namespace OHOS {
namespace EDM {
// Mock fixture values shared by the ability part fuzzers.
constexpr const char* const FUZZ_APP_TYPE_ENTERPRISE_MDM = "enterprise_mdm"; // sync with APP_TYPE_ENTERPRISE_MDM
constexpr int32_t MOCK_TOKEN_ID = 1;
/*
 * Fuzz-controllable mocks shared by the enterprise_device_mgr_ability part fuzzers.
 * Inject them by assigning `ability->externalManagerFactory_` and
 * `PermissionChecker::GetInstance()->externalManagerFactory_` after including
 * enterprise_device_mgr_ability.h / permission_checker.h with private members exposed.
 */
class FuzzAccessTokenManager : public IEdmAccessTokenManager {
public:
    bool isDebug_ = false;
    bool isNativeCall_ = true;
    bool isSystemAppCall_ = true;
    bool verifyPermission_ = true;
    std::string hapBundleName_;

    bool IsDebug() override
    {
        return isDebug_;
    }

    bool IsNativeCall() override
    {
        return isNativeCall_;
    }

    bool IsSystemAppCall() override
    {
        return isSystemAppCall_;
    }

    bool IsSystemAppOrNative() override
    {
        return isNativeCall_ || isSystemAppCall_;
    }

    bool VerifyCallingPermission(Security::AccessToken::AccessTokenID tokenId,
        const std::string &permissionName) override
    {
        return verifyPermission_;
    }

    bool GetAccessTokenId(int32_t userId, const std::string &appId, int32_t appIndex,
        Security::AccessToken::AccessTokenID &accessTokenId) override
    {
        accessTokenId = MOCK_TOKEN_ID;
        return true;
    }

    std::string GetHapTokenBundleName(Security::AccessToken::AccessTokenID tokenId) override
    {
        return hapBundleName_;
    }
};

class FuzzBundleManager : public IEdmBundleManager {
public:
    bool queryExtensionOk_ = true;
    bool getBundleInfoOk_ = true;
    bool getBundleInfoV9Ok_ = true;
    bool isBundleInstalled_ = true;
    bool isSystemAppResult_ = false;
    bool setDisallowedUninstallOk_ = true;
    ErrCode getNameForUidRet_ = ERR_OK;
    std::string nameForUid_;
    std::string appDistributionType_ = FUZZ_APP_TYPE_ENTERPRISE_MDM;
    std::string appIdentifier_ = "fuzz_app_identifier";

    ErrCode GetNameForUid(int uid, std::string &name) override
    {
        name = nameForUid_;
        return getNameForUidRet_;
    }

    bool QueryExtensionAbilityInfos(const AAFwk::Want &want,
        const AppExecFwk::ExtensionAbilityType &extensionType, int32_t flag, int32_t userId,
        std::vector<AppExecFwk::ExtensionAbilityInfo> &extensionInfos) override
    {
        return BuildExtensionInfos(want, extensionInfos);
    }

    bool GetBundleInfo(const std::string &bundleName, const AppExecFwk::BundleFlag flag,
        AppExecFwk::BundleInfo &bundleInfo, int32_t userId) override
    {
        if (!getBundleInfoOk_) {
            return false;
        }
        bundleInfo.appId = "fuzz_app_id";
        bundleInfo.reqPermissions = { EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN };
        return true;
    }

    bool GetBundleInfoV9(const std::string &bundleName, int32_t flag,
        AppExecFwk::BundleInfo &bundleInfo, int32_t userId) override
    {
        if (!getBundleInfoV9Ok_) {
            return false;
        }
        AppExecFwk::ExtensionAbilityInfo extension;
        extension.bundleName = bundleName;
        extension.name = "FuzzExtensionAbility";
        extension.type = AppExecFwk::ExtensionAbilityType::ENTERPRISE_ADMIN;
        AppExecFwk::HapModuleInfo module;
        module.name = "fuzz_module";
        module.extensionInfos = { extension };
        bundleInfo.hapModuleInfos = { module };
        return true;
    }

    bool IsBundleInstalled(const std::string &bundleName, int32_t userId, int32_t appIndex) override
    {
        return isBundleInstalled_;
    }

    std::string GetApplicationInfo(const std::string &appName, int userId) override
    {
        return appDistributionType_;
    }

    int32_t GetApplicationUid(const std::string &appName, int userId, int appIndex) override
    {
        return EdmConstants::EDM_UID;
    }

    int32_t GetTokenId(const std::string &appName, int userId) override
    {
        return MOCK_TOKEN_ID;
    }

    ErrCode AddAppInstallControlRule(std::vector<std::string> &data,
        AppExecFwk::AppInstallControlRuleType controlRuleType, int32_t userId) override
    {
        return ERR_OK;
    }

    ErrCode DeleteAppInstallControlRule(AppExecFwk::AppInstallControlRuleType controlRuleType,
        std::vector<std::string> &data, int32_t userId) override
    {
        return ERR_OK;
    }

    bool SetDisallowedUninstall(const std::string &bundleName, bool state) override
    {
        return setDisallowedUninstallOk_;
    }

    bool QueryAbilityInfo(const AAFwk::Want &want, int32_t flags, int32_t userId,
        AppExecFwk::AbilityInfo &abilityInfo) override
    {
        abilityInfo.bundleName = "com.fuzz.ability";
        return true;
    }

    bool QueryExtensionAbilityInfos(const AAFwk::Want &want, int32_t flag, int32_t userId,
        std::vector<AppExecFwk::ExtensionAbilityInfo> &extensionInfos) override
    {
        return BuildExtensionInfos(want, extensionInfos);
    }

    ErrCode IsSystemApp(const std::string &bundleName, int userId, bool &isSystemApp) override
    {
        isSystemApp = isSystemAppResult_;
        return ERR_OK;
    }

    bool SetApplicationDisableForbidden(const std::string &bundleName,
        int32_t userId, int32_t appIndex, bool forbidden) override
    {
        return true;
    }

    std::string GetIconByBundleName(const std::string &bundleName) override
    {
        return "";
    }

    std::string GetAppNameByBundleName(const std::string &bundleName) override
    {
        return "fuzz_app";
    }

    bool GetBundleArchiveInfoV9(const std::string &hapFilePath, int32_t flags,
        AppExecFwk::BundleInfo &bundleInfo) override
    {
        return false;
    }

    std::string GetAppIdentifierByBundleName(const std::string &bundleName, int32_t userId) override
    {
        return appIdentifier_;
    }

    ErrCode GetBundleNameByAppId(const std::string &appIdentifier, std::string &bundleName) override
    {
        bundleName = nameForUid_;
        return ERR_OK;
    }

private:
    static bool BuildExtensionInfos(const AAFwk::Want &want,
        std::vector<AppExecFwk::ExtensionAbilityInfo> &extensionInfos)
    {
        AppExecFwk::ExtensionAbilityInfo info;
        info.bundleName = want.GetElement().GetBundleName();
        info.name = want.GetElement().GetAbilityName().empty() ? "FuzzAdminAbility"
            : want.GetElement().GetAbilityName();
        extensionInfos.push_back(info);
        return true;
    }
};

class FuzzOsAccountManager : public IEdmOsAccountManager {
public:
    ErrCode queryActiveIdsRet_ = ERR_OK;
    std::vector<int32_t> activeIds_ = { EdmConstants::DEFAULT_USER_ID };
    bool accountExist_ = true;
    int32_t currentUserId_ = EdmConstants::DEFAULT_USER_ID;
    bool getCallingUserIdOk_ = true;
    bool getOsAccountTypeOk_ = true;
#ifdef OS_ACCOUNT_EDM_ENABLE
    OHOS::AccountSA::OsAccountType osAccountType_ = OHOS::AccountSA::OsAccountType::NORMAL;
#endif

    ErrCode QueryActiveOsAccountIds(std::vector<int32_t> &ids) override
    {
        ids = activeIds_;
        return queryActiveIdsRet_;
    }

    ErrCode IsOsAccountExists(int32_t id, bool &isExist) override
    {
        isExist = accountExist_;
        return ERR_OK;
    }

#ifdef OS_ACCOUNT_EDM_ENABLE
    bool GetCallingUserId(int32_t &callerUserId) override
    {
        callerUserId = currentUserId_;
        return getCallingUserIdOk_;
    }

    bool GetOsAccountType(int32_t id, OHOS::AccountSA::OsAccountType &type) override
    {
        type = osAccountType_;
        return getOsAccountTypeOk_;
    }

    ErrCode CreateOsAccount(const std::string &name, const OHOS::AccountSA::OsAccountType &type,
        OHOS::AccountSA::OsAccountInfo &osAccountInfo) override
    {
        return ERR_OK;
    }
#endif

    int32_t GetCurrentUserId() override
    {
        return currentUserId_;
    }
};

class FuzzAppManager : public IEdmAppManager {
public:
    ErrCode registerRet_ = ERR_OK;
    ErrCode unregisterRet_ = ERR_OK;

    ErrCode RegisterApplicationStateObserver(const sptr<AppExecFwk::IApplicationStateObserver> &observer) override
    {
        return registerRet_;
    }

    ErrCode UnregisterApplicationStateObserver(const sptr<AppExecFwk::IApplicationStateObserver> &observer) override
    {
        return unregisterRet_;
    }
};

class FuzzExternalManagerFactory : public IExternalManagerFactory {
public:
    static std::shared_ptr<FuzzExternalManagerFactory> GetInstance()
    {
        static std::shared_ptr<FuzzExternalManagerFactory> instance =
            std::make_shared<FuzzExternalManagerFactory>();
        return instance;
    }

    std::shared_ptr<IEdmAppManager> CreateAppManager() override
    {
        return appManager_;
    }

    std::shared_ptr<IEdmBundleManager> CreateBundleManager() override
    {
        return bundleManager_;
    }

    std::shared_ptr<IEdmOsAccountManager> CreateOsAccountManager() override
    {
        return osAccountManager_;
    }

    std::shared_ptr<IEdmAccessTokenManager> CreateAccessTokenManager() override
    {
        return accessTokenManager_;
    }

    std::shared_ptr<FuzzBundleManager> bundleManager_ = std::make_shared<FuzzBundleManager>();
    std::shared_ptr<FuzzOsAccountManager> osAccountManager_ = std::make_shared<FuzzOsAccountManager>();
    std::shared_ptr<FuzzAppManager> appManager_ = std::make_shared<FuzzAppManager>();
    std::shared_ptr<FuzzAccessTokenManager> accessTokenManager_ = std::make_shared<FuzzAccessTokenManager>();
};

inline void FuzzSeedAdmin(const std::string &bundleName, const std::string &abilityName, AdminType adminType,
    int32_t userId, bool isDebug = false)
{
    AdminInfo adminInfo;
    adminInfo.packageName_ = bundleName;
    adminInfo.className_ = abilityName;
    adminInfo.adminType_ = adminType;
    adminInfo.isDebug_ = isDebug;
    adminInfo.enableSource_ = EnableSource::DEPLOY;
    adminInfo.permission_ = { EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN };
    AdminManager::GetInstance()->SetAdminValue(userId, adminInfo);
}

inline void FuzzClearAdmins()
{
    AdminManager::GetInstance()->ClearAdmins();
}
} // namespace EDM
} // namespace OHOS
#endif // TEST_FUZZTEST_COMMON_INCLUDE_EDM_ABILITY_FUZZ_HELPER_H
