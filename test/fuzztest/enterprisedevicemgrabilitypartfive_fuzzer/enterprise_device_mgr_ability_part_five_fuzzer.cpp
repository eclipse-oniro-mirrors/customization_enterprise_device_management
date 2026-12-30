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

#include "enterprise_device_mgr_ability_part_five_fuzzer.h"

#include "edm_ability_fuzz_helper.h"
#include "message_parcel.h"
#include "want.h"

#define private public
#define protected public
#include "enterprise_device_mgr_ability.h"
#include "permission_checker.h"
#undef private
#undef protected

#include "common_fuzzer.h"
#include "edm_ipc_interface_code.h"
#include "func_code.h"
#include "ienterprise_device_mgr.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 24;
constexpr size_t STRING_COUNT = 2;
constexpr size_t INT32_COUNT = 4;
constexpr int32_t SCENARIO_COUNT = 8;
constexpr int32_t SCENARIO_GET_ENABLED_ADMIN = 0;
constexpr int32_t SCENARIO_ENTERPRISE_INFO = 1;
constexpr int32_t SCENARIO_IS_SUPER_ADMIN = 2;
constexpr int32_t SCENARIO_IS_FEATURE_SUPPORTED = 3;
constexpr int32_t SCENARIO_IS_ADMIN_ENABLED = 4;
constexpr int32_t SCENARIO_GET_SUPER_AND_LISTS = 5;
constexpr int32_t SCENARIO_GET_EXTENSION_NAME = 6;
constexpr int32_t FEATURE_VALUE_COUNT = 12;
constexpr int32_t INVALID_ADMIN_TYPE_OFFSET = 10;
const char* const FUZZ_BUNDLE_NAME = "com.example.edmtest";
const char* const FUZZ_ABILITY_NAME = "com.example.edmtest.EnterpriseAdminAbility";

class AdminQueryFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void ResetMocks() const;
    void FuzzGetEnabledAdmin();
    void FuzzEnterpriseInfo();
    void FuzzIsSuperAdmin();
    void FuzzIsFeatureSupported();
    void FuzzIsAdminEnabled();
    void FuzzGetSuperAdminAndLists();
    void FuzzGetExtensionEnterpriseAdminName();
    void FuzzAuthorizeAdmin();
    AppExecFwk::ElementName BuildAdmin() const;

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t scenario_ = 0;
    int32_t userId_ = 0;
    int32_t feature_ = 0;
    int32_t typeValue_ = 0;
    std::string bundleName_;
    std::string abilityName_;
    sptr<EnterpriseDeviceMgrAbility> ability_ = EnterpriseDeviceMgrAbility::GetInstance();
};

void AdminQueryFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    switch (scenario_) {
        case SCENARIO_GET_ENABLED_ADMIN:
            FuzzGetEnabledAdmin();
            break;
        case SCENARIO_ENTERPRISE_INFO:
            FuzzEnterpriseInfo();
            break;
        case SCENARIO_IS_SUPER_ADMIN:
            FuzzIsSuperAdmin();
            break;
        case SCENARIO_IS_FEATURE_SUPPORTED:
            FuzzIsFeatureSupported();
            break;
        case SCENARIO_IS_ADMIN_ENABLED:
            FuzzIsAdminEnabled();
            break;
        case SCENARIO_GET_SUPER_AND_LISTS:
            FuzzGetSuperAdminAndLists();
            break;
        case SCENARIO_GET_EXTENSION_NAME:
            FuzzGetExtensionEnterpriseAdminName();
            break;
        default:
            FuzzAuthorizeAdmin();
            break;
    }
}

void AdminQueryFuzzer::ParseInput()
{
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    scenario_ = CommonFuzzer::GetU32Data(data_, pos, size_) % SCENARIO_COUNT;
    userId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    feature_ = CommonFuzzer::GetU32Data(data_, pos, size_) % FEATURE_VALUE_COUNT;
    typeValue_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    bundleName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    abilityName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
}

void AdminQueryFuzzer::ResetMocks() const
{
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    factory->bundleManager_->queryExtensionOk_ = true;
    factory->bundleManager_->getBundleInfoOk_ = true;
    factory->bundleManager_->getBundleInfoV9Ok_ = true;
    factory->accessTokenManager_->verifyPermission_ = true;
    factory->accessTokenManager_->isDebug_ = false;
    factory->accessTokenManager_->hapBundleName_ = "";
    factory->osAccountManager_->activeIds_ = { EdmConstants::DEFAULT_USER_ID };
}

AppExecFwk::ElementName AdminQueryFuzzer::BuildAdmin() const
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(bundleName_);
    admin.SetAbilityName(abilityName_);
    return admin;
}

void AdminQueryFuzzer::FuzzGetEnabledAdmin()
{
    ResetMocks();
    FuzzClearAdmins();
    std::vector<std::string> enabledAdminList;
    // Empty database: covers the empty-list merge branches for every admin type.
    ability_->GetEnabledAdmin(AdminType::NORMAL, enabledAdminList);
    ability_->GetEnabledAdmin(AdminType::ENT, enabledAdminList);
    ability_->GetEnabledAdmin(AdminType::BYOD, enabledAdminList);
    ability_->GetEnabledAdmin(AdminType::UNKNOWN, enabledAdminList);
    // Invalid admin type: covers the PARAM_ERROR branch.
    ability_->GetEnabledAdmin(static_cast<AdminType>(typeValue_ + INVALID_ADMIN_TYPE_OFFSET), enabledAdminList);
    // Seeded admins of each type: covers the non-empty list merge branches.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    FuzzSeedAdmin(std::string(FUZZ_BUNDLE_NAME) + ".normal", FUZZ_ABILITY_NAME, AdminType::NORMAL, userId_);
    FuzzSeedAdmin(std::string(FUZZ_BUNDLE_NAME) + ".byod", FUZZ_ABILITY_NAME, AdminType::BYOD, userId_);
    ability_->GetEnabledAdmin(AdminType::NORMAL, enabledAdminList);
    FuzzClearAdmins();
}

void AdminQueryFuzzer::FuzzEnterpriseInfo()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    EntInfo entInfo;
    entInfo.enterpriseName = bundleName_;
    entInfo.description = abilityName_;
    // Admin is not activated: covers the ADMIN_INACTIVE branch.
    FuzzClearAdmins();
    ability_->GetEnterpriseInfo(admin, entInfo);
    ability_->SetEnterpriseInfo(admin, entInfo);
    // Seeded admin: Get success + Set permission failure.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::NORMAL, userId_);
    AppExecFwk::ElementName seededAdmin;
    seededAdmin.SetBundleName(FUZZ_BUNDLE_NAME);
    seededAdmin.SetAbilityName(FUZZ_ABILITY_NAME);
    ability_->GetEnterpriseInfo(seededAdmin, entInfo);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->verifyPermission_ = false;
    ability_->SetEnterpriseInfo(seededAdmin, entInfo);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->verifyPermission_ = true;
    // Set success: SetEntInfo path.
    ability_->SetEnterpriseInfo(seededAdmin, entInfo);
    FuzzClearAdmins();
}

void AdminQueryFuzzer::FuzzIsSuperAdmin()
{
    ResetMocks();
    bool isSuper = false;
    // Bundle name is empty or not a super admin.
    ability_->IsSuperAdmin("", isSuper);
    ability_->IsSuperAdmin(bundleName_, isSuper);
    // Seeded super admin: covers the true result.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->IsSuperAdmin(FUZZ_BUNDLE_NAME, isSuper);
    // IsSelfSuperAdmin: hap bundle name empty (false) then matching the super admin (true).
    ability_->IsSelfSuperAdmin(isSuper);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->hapBundleName_ = FUZZ_BUNDLE_NAME;
    ability_->IsSelfSuperAdmin(isSuper);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->hapBundleName_ = "";
    FuzzClearAdmins();
}

void AdminQueryFuzzer::FuzzIsFeatureSupported()
{
    ResetMocks();
    bool supported = false;
    // Values in and out of the feature list (X_KEY / SUPER_PRIVACY have parameter branches).
    for (int32_t feature = 0; feature < FEATURE_VALUE_COUNT; ++feature) {
        ability_->IsFeatureSupported(feature, supported);
    }
    ability_->IsFeatureSupported(feature_, supported);
}

void AdminQueryFuzzer::FuzzIsAdminEnabled()
{
    ResetMocks();
    bool isEnabled = false;
    AppExecFwk::ElementName admin = BuildAdmin();
    // Not activated: covers the false branch.
    FuzzClearAdmins();
    ability_->IsAdminEnabled(admin, userId_, isEnabled);
    // Activated: covers the true branch.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::NORMAL, userId_);
    AppExecFwk::ElementName seededAdmin;
    seededAdmin.SetBundleName(FUZZ_BUNDLE_NAME);
    seededAdmin.SetAbilityName(FUZZ_ABILITY_NAME);
    ability_->IsAdminEnabled(seededAdmin, userId_, isEnabled);
    FuzzClearAdmins();
}

void AdminQueryFuzzer::FuzzGetSuperAdminAndLists()
{
    ResetMocks();
    // No super admin: covers the empty result branch.
    FuzzClearAdmins();
    std::string superBundleName;
    std::string superAbilityName;
    ability_->GetSuperAdmin(superBundleName, superAbilityName);
    std::vector<std::shared_ptr<AAFwk::Want>> wants;
    // GetAdminInfos: hap bundle name empty -> ADMIN_INACTIVE branch.
    ability_->GetAdminInfos(wants);
    // Seeded super admin: covers the non-empty branch and the admin list paths.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->GetSuperAdmin(superBundleName, superAbilityName);
    ability_->GetAdmins(wants);
    // GetAdminInfos: caller is the super admin (ENT) -> list branch; non-ENT -> denied branch.
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->hapBundleName_ = FUZZ_BUNDLE_NAME;
    ability_->GetAdminInfos(wants);
    FuzzSeedAdmin(std::string(FUZZ_BUNDLE_NAME) + ".normal", FUZZ_ABILITY_NAME, AdminType::NORMAL, userId_);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->hapBundleName_ =
        std::string(FUZZ_BUNDLE_NAME) + ".normal";
    ability_->GetAdminInfos(wants);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->hapBundleName_ = "";
    FuzzClearAdmins();
}

void AdminQueryFuzzer::FuzzGetExtensionEnterpriseAdminName()
{
    ResetMocks();
    // Bundle info query failure: covers the empty-name branch.
    FuzzExternalManagerFactory::GetInstance()->bundleManager_->getBundleInfoV9Ok_ = false;
    ability_->GetExtensionEnterpriseAdminName(bundleName_, userId_);
    // Query success: covers the ENTERPRISE_ADMIN extension lookup and the not-found branch.
    FuzzExternalManagerFactory::GetInstance()->bundleManager_->getBundleInfoV9Ok_ = true;
    ability_->GetExtensionEnterpriseAdminName(bundleName_, userId_);
}

void AdminQueryFuzzer::FuzzAuthorizeAdmin()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    // Parent admin is not activated: covers the ADMIN_INACTIVE branch.
    FuzzClearAdmins();
    ability_->AuthorizeAdmin(admin, bundleName_);
    // Seeded super parent: full authorize chain (query + SetAdminValue + OnAdminEnabled).
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    AppExecFwk::ElementName parentAdmin;
    parentAdmin.SetBundleName(FUZZ_BUNDLE_NAME);
    parentAdmin.SetAbilityName(FUZZ_ABILITY_NAME);
    ability_->AuthorizeAdmin(parentAdmin, bundleName_);
    FuzzClearAdmins();
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    sptr<EnterpriseDeviceMgrAbility> enterpriseDeviceMgrAbility = EnterpriseDeviceMgrAbility::GetInstance();
    enterpriseDeviceMgrAbility->OnStart();
    enterpriseDeviceMgrAbility->externalManagerFactory_ = FuzzExternalManagerFactory::GetInstance();
    PermissionChecker::GetInstance()->externalManagerFactory_ = FuzzExternalManagerFactory::GetInstance();
    return 0;
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    AdminQueryFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
