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

#include "enterprise_device_mgr_ability_part_three_fuzzer.h"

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
constexpr int32_t SCENARIO_PRE_CHECK = 0;
constexpr int32_t SCENARIO_VERIFY_ABILITY = 1;
constexpr int32_t SCENARIO_WITH_PERMISSION = 2;
constexpr int32_t SCENARIO_ENABLE_ADMIN = 3;
constexpr int32_t SCENARIO_ENABLE_FROM_BACKUP = 4;
constexpr int32_t SCENARIO_ENABLE_SELF = 5;
constexpr int32_t SCENARIO_SELF_DEVICE_ADMIN = 6;
constexpr int32_t ADMIN_TYPE_COUNT = 6;
const char* const FUZZ_BUNDLE_NAME = "com.example.edmtest";
const char* const FUZZ_ABILITY_NAME = "com.example.edmtest.EnterpriseAdminAbility";
const char* const PARAM_MAINTENANCE_MODE = "persist.hiviewcare.maintenancemode";
// Sentinel values driving the invalid-argument branches of the enable chain.
constexpr int32_t INVALID_ENABLE_SOURCE = -1;
constexpr int32_t ENABLE_SOURCE_OUT_OF_RANGE_OFFSET = 100;
constexpr int32_t OTHER_USER_ID_OFFSET = 1;
// Same value as MAX_SDA_AND_DA_COUNT in enterprise_device_mgr_ability.cpp.
constexpr int32_t MAX_SDA_AND_DA_COUNT = 10;

class AdminEnableFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void ResetMocks() const;
    void FuzzEnableAdminPreCheck();
    void FuzzVerifyEnableAdminAbility();
    void FuzzEnableAdminWithPermission();
    void FuzzEnableAdmin();
    void FuzzEnableAdminFromBackup();
    void FuzzEnableAdminEnableSelf();
    void FuzzEnableSelfDeviceAdmin();
    void FuzzEnableSuccessChain();
    AppExecFwk::ElementName BuildAdmin() const;

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t scenario_ = 0;
    int32_t userId_ = 0;
    int32_t typeValue_ = 0;
    int32_t sourceValue_ = 0;
    std::string bundleName_;
    std::string abilityName_;
    sptr<EnterpriseDeviceMgrAbility> ability_ = EnterpriseDeviceMgrAbility::GetInstance();
};

void AdminEnableFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    switch (scenario_) {
        case SCENARIO_PRE_CHECK:
            FuzzEnableAdminPreCheck();
            break;
        case SCENARIO_VERIFY_ABILITY:
            FuzzVerifyEnableAdminAbility();
            break;
        case SCENARIO_WITH_PERMISSION:
            FuzzEnableAdminWithPermission();
            break;
        case SCENARIO_ENABLE_ADMIN:
            FuzzEnableAdmin();
            break;
        case SCENARIO_ENABLE_FROM_BACKUP:
            FuzzEnableAdminFromBackup();
            break;
        case SCENARIO_ENABLE_SELF:
            FuzzEnableAdminEnableSelf();
            break;
        case SCENARIO_SELF_DEVICE_ADMIN:
            FuzzEnableSelfDeviceAdmin();
            break;
        default:
            FuzzEnableSuccessChain();
            break;
    }
}

void AdminEnableFuzzer::ParseInput()
{
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    scenario_ = CommonFuzzer::GetU32Data(data_, pos, size_) % SCENARIO_COUNT;
    userId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    typeValue_ = CommonFuzzer::GetU32Data(data_, pos, size_) % ADMIN_TYPE_COUNT;
    sourceValue_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    bundleName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    abilityName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
}

void AdminEnableFuzzer::ResetMocks() const
{
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    factory->bundleManager_->queryExtensionOk_ = true;
    factory->bundleManager_->getBundleInfoOk_ = true;
    factory->accessTokenManager_->verifyPermission_ = true;
    factory->accessTokenManager_->isDebug_ = false;
    factory->accessTokenManager_->hapBundleName_ = "";
    factory->osAccountManager_->activeIds_ = { EdmConstants::DEFAULT_USER_ID };
}

AppExecFwk::ElementName AdminEnableFuzzer::BuildAdmin() const
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(bundleName_);
    admin.SetAbilityName(abilityName_);
    return admin;
}

void AdminEnableFuzzer::FuzzEnableAdminPreCheck()
{
    ResetMocks();
    // Invalid admin type: covers the PARAM_ERROR branch.
    ability_->EnableAdminPreCheck(AdminType::UNKNOWN, EnableSource::DEPLOY);
    ability_->EnableAdminPreCheck(static_cast<AdminType>(typeValue_), EnableSource::DEPLOY);
    // Maintenance mode: covers the ENABLE_ADMIN_FAILED branch.
    system::SetParameter(PARAM_MAINTENANCE_MODE, "true");
    ability_->EnableAdminPreCheck(AdminType::NORMAL, EnableSource::DEPLOY);
    system::SetParameter(PARAM_MAINTENANCE_MODE, "false");
    // Invalid enable source: covers the source PARAM_ERROR branches.
    ability_->EnableAdminPreCheck(AdminType::NORMAL, static_cast<EnableSource>(INVALID_ENABLE_SOURCE));
    ability_->EnableAdminPreCheck(AdminType::BYOD,
        static_cast<EnableSource>(sourceValue_ + ENABLE_SOURCE_OUT_OF_RANGE_OFFSET));
    // All checks pass.
    ability_->EnableAdminPreCheck(AdminType::NORMAL, EnableSource::DEPLOY);
}

void AdminEnableFuzzer::FuzzVerifyEnableAdminAbility()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    std::vector<AppExecFwk::ExtensionAbilityInfo> abilityInfo;
    // QueryExtensionAbilityInfos failure: covers the COMPONENT_INVALID branch.
    FuzzExternalManagerFactory::GetInstance()->bundleManager_->queryExtensionOk_ = false;
    ability_->VerifyEnableAdminAbility(admin, AdminType::NORMAL, userId_, false, abilityInfo);
    FuzzExternalManagerFactory::GetInstance()->bundleManager_->queryExtensionOk_ = true;
    // VerifyEnableAdminCondition failure (super admin can only be enabled in the default user).
    ability_->VerifyEnableAdminAbility(admin, AdminType::ENT, userId_ + OTHER_USER_ID_OFFSET, false, abilityInfo);
    // Super admin already exists and the target admin does not: ENABLE_ADMIN_FAILED branch.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->VerifyEnableAdminAbility(admin, AdminType::ENT, EdmConstants::DEFAULT_USER_ID, false, abilityInfo);
    // All checks pass.
    FuzzClearAdmins();
    ability_->VerifyEnableAdminAbility(admin, AdminType::NORMAL, userId_, false, abilityInfo);
    FuzzClearAdmins();
}

void AdminEnableFuzzer::FuzzEnableAdminWithPermission()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    EntInfo entInfo;
    entInfo.enterpriseName = bundleName_;
    entInfo.description = abilityName_;
    std::unordered_map<std::string, std::string> parameters;
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    // PreCheck failure.
    ability_->EnableAdminWithPermission(admin, entInfo, AdminType::UNKNOWN, userId_,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN, EnableSource::DEPLOY, parameters);
    // Admin count reaches the upper limit: covers the MAX_SDA_AND_DA_COUNT branch.
    FuzzClearAdmins();
    for (int32_t i = 0; i < MAX_SDA_AND_DA_COUNT; ++i) {
        FuzzSeedAdmin(FUZZ_BUNDLE_NAME + std::to_string(i), FUZZ_ABILITY_NAME, AdminType::NORMAL,
            EdmConstants::DEFAULT_USER_ID);
    }
    ability_->EnableAdminWithPermission(admin, entInfo, AdminType::NORMAL, EdmConstants::DEFAULT_USER_ID,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN, EnableSource::DEPLOY, parameters);
    FuzzClearAdmins();
    // Permission denied: covers the PERMISSION_DENIED branch.
    factory->accessTokenManager_->verifyPermission_ = false;
    ability_->EnableAdminWithPermission(admin, entInfo, AdminType::NORMAL, userId_,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN, EnableSource::DEPLOY, parameters);
    factory->accessTokenManager_->verifyPermission_ = true;
    // Bundle query failure: covers the COMPONENT_INVALID branch.
    factory->bundleManager_->queryExtensionOk_ = false;
    ability_->EnableAdminWithPermission(admin, entInfo, AdminType::NORMAL, userId_,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN, EnableSource::DEPLOY, parameters);
    factory->bundleManager_->queryExtensionOk_ = true;
    // GetAllPermissionsByAdmin failure: covers the COMPONENT_INVALID branch.
    factory->bundleManager_->getBundleInfoOk_ = false;
    ability_->EnableAdminWithPermission(admin, entInfo, AdminType::NORMAL, userId_,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN, EnableSource::DEPLOY, parameters);
    factory->bundleManager_->getBundleInfoOk_ = true;
    // Debug admin: covers the CheckIsDebug branch.
    factory->accessTokenManager_->isDebug_ = true;
    ability_->EnableAdminWithPermission(admin, entInfo, AdminType::NORMAL, userId_,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN, EnableSource::DEPLOY, parameters);
    factory->accessTokenManager_->isDebug_ = false;
    // Success path: SetAdminValue + AfterEnableAdmin deep branches.
    ability_->EnableAdminWithPermission(admin, entInfo, AdminType::NORMAL, userId_,
        EdmPermission::PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN, EnableSource::DEPLOY, parameters);
    FuzzClearAdmins();
}

void AdminEnableFuzzer::FuzzEnableAdmin()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    EntInfo entInfo;
    entInfo.enterpriseName = bundleName_;
    entInfo.description = abilityName_;
    std::unordered_map<std::string, std::string> parameters;
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    // Enable failure then delay unload: covers the FAILED branch of the wrapper.
    factory->bundleManager_->queryExtensionOk_ = false;
    ability_->EnableAdmin(admin, entInfo, AdminType::NORMAL, userId_, EnableSource::DEPLOY, parameters);
    factory->bundleManager_->queryExtensionOk_ = true;
    // Enable success.
    ability_->EnableAdmin(admin, entInfo, AdminType::NORMAL, userId_, EnableSource::DEPLOY, parameters);
    FuzzClearAdmins();
}

void AdminEnableFuzzer::FuzzEnableAdminFromBackup()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    EntInfo entInfo;
    entInfo.enterpriseName = bundleName_;
    entInfo.description = abilityName_;
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    // PreCheck failure.
    ability_->EnableAdminFromBackup(admin, entInfo, AdminType::UNKNOWN, userId_, EnableSource::DEPLOY, false);
    // Condition failure.
    ability_->EnableAdminFromBackup(admin, entInfo, AdminType::ENT, userId_ + OTHER_USER_ID_OFFSET,
        EnableSource::DEPLOY, false);
    // Query failure.
    factory->bundleManager_->queryExtensionOk_ = false;
    ability_->EnableAdminFromBackup(admin, entInfo, AdminType::NORMAL, userId_, EnableSource::DEPLOY, false);
    factory->bundleManager_->queryExtensionOk_ = true;
    // GetAllPermissionsByAdmin failure.
    factory->bundleManager_->getBundleInfoOk_ = false;
    ability_->EnableAdminFromBackup(admin, entInfo, AdminType::NORMAL, userId_, EnableSource::DEPLOY, false);
    factory->bundleManager_->getBundleInfoOk_ = true;
    // Success path: residual-policy removal + SetAdminValue + AfterEnableAdmin.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->EnableAdminFromBackup(admin, entInfo, AdminType::ENT, userId_, EnableSource::DEPLOY, false);
    FuzzClearAdmins();
}

void AdminEnableFuzzer::FuzzEnableAdminEnableSelf()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    EntInfo entInfo;
    entInfo.enterpriseName = bundleName_;
    entInfo.description = abilityName_;
    // On phone/pad products this overload returns INTERFACE_UNSUPPORTED; on PC products
    // it walks the enableSelf permission branches.
    ability_->EnableAdmin(admin, entInfo, AdminType::NORMAL, userId_, true, EnableSource::DEPLOY);
    ability_->EnableAdmin(admin, entInfo, AdminType::NORMAL, userId_, false, EnableSource::DEPLOY);
    FuzzClearAdmins();
}

void AdminEnableFuzzer::FuzzEnableSelfDeviceAdmin()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    // Covers the unsupported/permission branches depending on the product feature.
    ability_->EnableSelfDeviceAdmin(admin, bundleName_);
}

void AdminEnableFuzzer::FuzzEnableSuccessChain()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    EntInfo entInfo;
    entInfo.enterpriseName = bundleName_;
    entInfo.description = abilityName_;
    std::unordered_map<std::string, std::string> parameters;
    // Enable a super admin first, then a normal admin: AfterEnableAdmin reports
    // COMMAND_ON_DEVICE_ADMIN_ENABLED to the super admin.
    ability_->EnableAdmin(admin, entInfo, AdminType::ENT, EdmConstants::DEFAULT_USER_ID, EnableSource::DEPLOY,
        parameters);
    AppExecFwk::ElementName deviceAdmin;
    deviceAdmin.SetBundleName(std::string(FUZZ_BUNDLE_NAME) + ".device");
    deviceAdmin.SetAbilityName(FUZZ_ABILITY_NAME);
    ability_->EnableAdmin(deviceAdmin, entInfo, AdminType::NORMAL, EdmConstants::DEFAULT_USER_ID,
        EnableSource::DEPLOY, parameters);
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
    AdminEnableFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
