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

#include "enterprise_device_mgr_ability_part_four_fuzzer.h"

#include "edm_ability_fuzz_helper.h"
#include "message_parcel.h"
#include "parameters.h"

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
constexpr int32_t SCENARIO_DISABLE_ADMIN = 0;
constexpr int32_t SCENARIO_DISABLE_SUPER_ADMIN = 1;
constexpr int32_t SCENARIO_DO_DISABLE_ADMIN = 2;
constexpr int32_t SCENARIO_CHECK_DISABLE_ADMIN = 3;
constexpr int32_t SCENARIO_DISABLE_VIRTUAL_ADMIN = 4;
constexpr int32_t SCENARIO_UNINSTALL_SELF = 5;
constexpr int32_t SCENARIO_REPLACE_SUPER_ADMIN = 6;
const char* const FUZZ_BUNDLE_NAME = "com.example.edmtest";
const char* const FUZZ_ABILITY_NAME = "com.example.edmtest.EnterpriseAdminAbility";
const char* const PARAM_MAINTENANCE_MODE = "persist.hiviewcare.maintenancemode";

class AdminDisableFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void ResetMocks() const;
    void FuzzDisableAdmin();
    void FuzzDisableSuperAdmin();
    void FuzzDoDisableAdmin();
    void FuzzCheckDisableAdmin();
    void FuzzDisableVirtualAdmin();
    void FuzzUninstallSelf();
    void FuzzReplaceSuperAdmin();
    void FuzzUninstallByBundle();
    AppExecFwk::ElementName BuildAdmin() const;

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t scenario_ = 0;
    int32_t userId_ = 0;
    int32_t typeValue_ = 0;
    int32_t keepPolicy_ = 0;
    std::string bundleName_;
    std::string abilityName_;
    sptr<EnterpriseDeviceMgrAbility> ability_ = EnterpriseDeviceMgrAbility::GetInstance();
};

void AdminDisableFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    switch (scenario_) {
        case SCENARIO_DISABLE_ADMIN:
            FuzzDisableAdmin();
            break;
        case SCENARIO_DISABLE_SUPER_ADMIN:
            FuzzDisableSuperAdmin();
            break;
        case SCENARIO_DO_DISABLE_ADMIN:
            FuzzDoDisableAdmin();
            break;
        case SCENARIO_CHECK_DISABLE_ADMIN:
            FuzzCheckDisableAdmin();
            break;
        case SCENARIO_DISABLE_VIRTUAL_ADMIN:
            FuzzDisableVirtualAdmin();
            break;
        case SCENARIO_UNINSTALL_SELF:
            FuzzUninstallSelf();
            break;
        case SCENARIO_REPLACE_SUPER_ADMIN:
            FuzzReplaceSuperAdmin();
            break;
        default:
            FuzzUninstallByBundle();
            break;
    }
}

void AdminDisableFuzzer::ParseInput()
{
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    scenario_ = CommonFuzzer::GetU32Data(data_, pos, size_) % SCENARIO_COUNT;
    userId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    typeValue_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    keepPolicy_ = CommonFuzzer::GetU32Data(data_, pos, size_) % BINARY_DECISION_DIVISOR;
    bundleName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    abilityName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
}

void AdminDisableFuzzer::ResetMocks() const
{
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    factory->bundleManager_->queryExtensionOk_ = true;
    factory->bundleManager_->getBundleInfoOk_ = true;
    factory->accessTokenManager_->verifyPermission_ = true;
    factory->accessTokenManager_->isDebug_ = false;
    factory->accessTokenManager_->hapBundleName_ = "";
    factory->osAccountManager_->activeIds_ = { EdmConstants::DEFAULT_USER_ID };
}

AppExecFwk::ElementName AdminDisableFuzzer::BuildAdmin() const
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(bundleName_);
    admin.SetAbilityName(abilityName_);
    return admin;
}

void AdminDisableFuzzer::FuzzDisableAdmin()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    // Admin is not activated: covers the DISABLE_ADMIN_FAILED branch.
    FuzzClearAdmins();
    ability_->DisableAdmin(admin, userId_);
    // CheckDisableAdmin failure: debug caller cannot remove a non-debug admin.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::NORMAL, userId_);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->isDebug_ = true;
    AppExecFwk::ElementName seededAdmin;
    seededAdmin.SetBundleName(FUZZ_BUNDLE_NAME);
    seededAdmin.SetAbilityName(FUZZ_ABILITY_NAME);
    ability_->DisableAdmin(seededAdmin, userId_);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->isDebug_ = false;
    // Permission denied: covers the PERMISSION_DENIED branch.
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->verifyPermission_ = false;
    ability_->DisableAdmin(seededAdmin, userId_);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->verifyPermission_ = true;
    // Success path: DoDisableAdmin removes the seeded admin.
    ability_->DisableAdmin(seededAdmin, userId_);
    FuzzClearAdmins();
}

void AdminDisableFuzzer::FuzzDisableSuperAdmin()
{
    ResetMocks();
    // No admin: DoDisableAdmin(bundle, ...) covers the not-activated branch.
    FuzzClearAdmins();
    ability_->DisableSuperAdmin(bundleName_);
    // Seeded super admin: covers the removal success path.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->DisableSuperAdmin(FUZZ_BUNDLE_NAME);
    FuzzClearAdmins();
}

void AdminDisableFuzzer::FuzzDoDisableAdmin()
{
    ResetMocks();
    FuzzClearAdmins();
    // String overload: not activated branch.
    ability_->DoDisableAdmin(bundleName_, userId_, AdminType::NORMAL);
    // String overload: seeded admin success path (includes OnAdminDisabled).
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::NORMAL, userId_);
    ability_->DoDisableAdmin(FUZZ_BUNDLE_NAME, userId_, AdminType::NORMAL);
    // Shared-pointer overload: not activated + activated.
    FuzzClearAdmins();
    ability_->DoDisableAdmin(bundleName_, userId_, AdminType::NORMAL);
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    std::shared_ptr<Admin> admin = AdminManager::GetInstance()->GetAdminByPkgName(FUZZ_BUNDLE_NAME,
        EdmConstants::DEFAULT_USER_ID);
    if (admin != nullptr) {
        ability_->DoDisableAdmin(admin, EdmConstants::DEFAULT_USER_ID, admin->GetAdminType());
        // OnAdminDisabled direct call for the event-report branch.
        ability_->OnAdminDisabled(admin, EdmConstants::DEFAULT_USER_ID, admin->GetAdminType());
    }
    FuzzClearAdmins();
}

void AdminDisableFuzzer::FuzzCheckDisableAdmin()
{
    ResetMocks();
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::NORMAL, EdmConstants::DEFAULT_USER_ID);
    std::shared_ptr<Admin> admin = AdminManager::GetInstance()->GetAdminByPkgName(FUZZ_BUNDLE_NAME,
        EdmConstants::DEFAULT_USER_ID);
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    if (admin != nullptr) {
        // Debug caller + non-debug admin: DISABLE_ADMIN_FAILED branch.
        factory->accessTokenManager_->isDebug_ = true;
        ability_->CheckDisableAdmin(admin, AdminType::NORMAL);
        // Debug caller + debug admin: ERR_OK branch.
        FuzzSeedAdmin(std::string(FUZZ_BUNDLE_NAME) + ".debug", FUZZ_ABILITY_NAME, AdminType::ENT,
            EdmConstants::DEFAULT_USER_ID, true);
        std::shared_ptr<Admin> debugAdmin = AdminManager::GetInstance()->GetAdminByPkgName(
            std::string(FUZZ_BUNDLE_NAME) + ".debug", EdmConstants::DEFAULT_USER_ID);
        if (debugAdmin != nullptr) {
            ability_->CheckDisableAdmin(debugAdmin, AdminType::ENT);
        }
        factory->accessTokenManager_->isDebug_ = false;
        // Admin type mismatch: DISABLE_ADMIN_FAILED branch.
        ability_->CheckDisableAdmin(admin, AdminType::ENT);
        // Permission check passes: ERR_OK branch.
        ability_->CheckDisableAdmin(admin, AdminType::NORMAL);
        // Permission denied with a hap caller that is not the admin itself.
        factory->accessTokenManager_->hapBundleName_ = "com.other.bundle";
        ability_->CheckDisableAdmin(admin, AdminType::NORMAL);
        factory->accessTokenManager_->hapBundleName_ = "";
    }
    FuzzClearAdmins();
}

void AdminDisableFuzzer::FuzzDisableVirtualAdmin()
{
    ResetMocks();
    // No virtual admin: removal failure path.
    FuzzClearAdmins();
    ability_->DisableVirtualAdmin(bundleName_, FUZZ_BUNDLE_NAME);
    // Seeded virtual admin: covers the success path and the event report.
    AdminInfo adminInfo;
    adminInfo.packageName_ = bundleName_;
    adminInfo.className_ = FUZZ_ABILITY_NAME;
    adminInfo.adminType_ = AdminType::VIRTUAL_ADMIN;
    adminInfo.parentAdminName_ = FUZZ_BUNDLE_NAME;
    AdminManager::GetInstance()->SetAdminValue(EdmConstants::DEFAULT_USER_ID, adminInfo);
    ability_->DisableVirtualAdmin(bundleName_, FUZZ_BUNDLE_NAME);
    FuzzClearAdmins();
}

void AdminDisableFuzzer::FuzzUninstallSelf()
{
    ResetMocks();
    FuzzClearAdmins();
    // Native token: GetHapTokenInfo fails and covers the EXECUTE_TIME_OUT branch.
    ability_->UninstallSelf();
}

void AdminDisableFuzzer::FuzzReplaceSuperAdmin()
{
    ResetMocks();
    AppExecFwk::ElementName oldAdmin;
    oldAdmin.SetBundleName(FUZZ_BUNDLE_NAME);
    oldAdmin.SetAbilityName(FUZZ_ABILITY_NAME);
    AppExecFwk::ElementName newAdmin = BuildAdmin();
    std::vector<AppExecFwk::ExtensionAbilityInfo> abilityInfo;
    std::vector<std::string> permissionList;
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    // Maintenance mode: REPLACE_ADMIN_FAILED branch.
    system::SetParameter(PARAM_MAINTENANCE_MODE, "true");
    ability_->CheckReplaceAdmins(oldAdmin, newAdmin, abilityInfo, permissionList);
    system::SetParameter(PARAM_MAINTENANCE_MODE, "false");
    // Permission denied branch.
    factory->accessTokenManager_->verifyPermission_ = false;
    ability_->CheckReplaceAdmins(oldAdmin, newAdmin, abilityInfo, permissionList);
    factory->accessTokenManager_->verifyPermission_ = true;
    // Old admin is not the super admin: ADMIN_INACTIVE branch.
    ability_->CheckReplaceAdmins(oldAdmin, newAdmin, abilityInfo, permissionList);
    // Query failure: COMPONENT_INVALID branch.
    factory->bundleManager_->queryExtensionOk_ = false;
    ability_->CheckReplaceAdmins(oldAdmin, newAdmin, abilityInfo, permissionList);
    factory->bundleManager_->queryExtensionOk_ = true;
    // Seeded super admin matching oldAdmin: success path.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->CheckReplaceAdmins(oldAdmin, newAdmin, abilityInfo, permissionList);
    // ReplaceSuperAdmin with keepPolicy on and off.
    ability_->ReplaceSuperAdmin(oldAdmin, newAdmin, keepPolicy_ != 0);
    ability_->ReplaceSuperAdmin(oldAdmin, newAdmin, keepPolicy_ == 0);
    FuzzClearAdmins();
}

void AdminDisableFuzzer::FuzzUninstallByBundle()
{
    ResetMocks();
    // Retry loop and failure branches (real BMS in the fuzz environment).
    ability_->UninstallSelfByBundle(bundleName_, userId_);
    ability_->UninstallOnceByBundle(bundleName_, userId_);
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
    AdminDisableFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
