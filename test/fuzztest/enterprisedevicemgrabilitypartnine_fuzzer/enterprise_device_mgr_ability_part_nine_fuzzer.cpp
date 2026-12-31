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

#include "enterprise_device_mgr_ability_part_nine_fuzzer.h"

#include <unistd.h>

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
#include "ipolicy_manager.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 24;
constexpr size_t STRING_COUNT = 2;
constexpr size_t INT32_COUNT = 4;
constexpr int32_t SCENARIO_COUNT = 8;
constexpr int32_t SCENARIO_SERVICE_START_STOP = 0;
constexpr int32_t SCENARIO_DISTRIBUTED_KV_START = 1;
constexpr int32_t SCENARIO_WATERMARK_START = 2;
constexpr int32_t SCENARIO_INIT_AG_TASK = 3;
constexpr int32_t SCENARIO_MAINTENANCE_AND_REPORT = 4;
constexpr int32_t SCENARIO_SET_RUNNING_MODE = 5;
constexpr int32_t SCENARIO_SET_INSTALL_POLICIES = 6;
constexpr int32_t EDC_UID = 7200;
const char* const FUZZ_BUNDLE_NAME = "com.example.edmtest";
const char* const FUZZ_ABILITY_NAME = "com.example.edmtest.EnterpriseAdminAbility";
const char* const PARAM_MAINTENANCE_MODE = "persist.hiviewcare.maintenancemode";
constexpr int32_t INSTALL_STATUS_SUCCESS = 0;
constexpr uint32_t INVALID_RUNNING_MODE = 99;
constexpr int32_t INVALID_POLICY_TYPE = -1;
constexpr int32_t POLICY_TYPE_OUT_OF_RANGE_OFFSET = 100;
// Size of the AppInstallControlRuleType rule map in SetBundleInstallPolicies.
constexpr int32_t INSTALL_CONTROL_RULE_TYPE_COUNT = 4;
constexpr int32_t OTHER_USER_ID_OFFSET = 1;

// Mock policy manager used to drive the watermark policy-value branches.
std::string policyMgrValue;

class FuzzPolicyManager : public IPolicyManager {
public:
    ErrCode GetAdminByPolicyName(const std::string &policyName, AdminValueItemsMap &adminValueItems,
        int32_t userId = EdmConstants::DEFAULT_USER_ID) override
    {
        (void)policyName;
        (void)userId;
        return ERR_OK;
    }

    ErrCode GetPolicy(const std::string &adminName, const std::string &policyName, std::string &policyValue,
        int32_t userId = EdmConstants::DEFAULT_USER_ID) override
    {
        (void)adminName;
        (void)policyName;
        (void)userId;
        policyValue = policyMgrValue;
        return ERR_OK;
    }
};

FuzzPolicyManager *GetFuzzPolicyManager()
{
    static FuzzPolicyManager manager;
    return &manager;
}

class MiscServiceFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void ResetMocks() const;
    void FuzzServiceStartAndStop();
    void FuzzDistributedKvDataStart();
    void FuzzWatermarkStart();
    void FuzzInitAgTask();
    void FuzzMaintenanceModeAndReport();
    void FuzzSetAdminRunningMode();
    void FuzzSetBundleInstallPolicies();
    void FuzzAdminEnabledAndDump();

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t scenario_ = 0;
    int32_t userId_ = 0;
    int32_t runningMode_ = 0;
    int32_t policyType_ = 0;
    std::string bundleName_;
    std::string abilityName_;
    sptr<EnterpriseDeviceMgrAbility> ability_ = EnterpriseDeviceMgrAbility::GetInstance();
};

void MiscServiceFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    switch (scenario_) {
        case SCENARIO_SERVICE_START_STOP:
            FuzzServiceStartAndStop();
            break;
        case SCENARIO_DISTRIBUTED_KV_START:
            FuzzDistributedKvDataStart();
            break;
        case SCENARIO_WATERMARK_START:
            FuzzWatermarkStart();
            break;
        case SCENARIO_INIT_AG_TASK:
            FuzzInitAgTask();
            break;
        case SCENARIO_MAINTENANCE_AND_REPORT:
            FuzzMaintenanceModeAndReport();
            break;
        case SCENARIO_SET_RUNNING_MODE:
            FuzzSetAdminRunningMode();
            break;
        case SCENARIO_SET_INSTALL_POLICIES:
            FuzzSetBundleInstallPolicies();
            break;
        default:
            FuzzAdminEnabledAndDump();
            break;
    }
}

void MiscServiceFuzzer::ParseInput()
{
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    scenario_ = CommonFuzzer::GetU32Data(data_, pos, size_) % SCENARIO_COUNT;
    userId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    runningMode_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    policyType_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    bundleName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    abilityName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
}

void MiscServiceFuzzer::ResetMocks() const
{
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    factory->bundleManager_->queryExtensionOk_ = true;
    factory->bundleManager_->getBundleInfoOk_ = true;
    factory->bundleManager_->getNameForUidRet_ = ERR_OK;
    factory->bundleManager_->nameForUid_ = FUZZ_BUNDLE_NAME;
    factory->accessTokenManager_->verifyPermission_ = true;
    factory->accessTokenManager_->isDebug_ = false;
    factory->accessTokenManager_->hapBundleName_ = "";
    factory->osAccountManager_->activeIds_ = { EdmConstants::DEFAULT_USER_ID };
}

void MiscServiceFuzzer::FuzzServiceStartAndStop()
{
    ResetMocks();
    // Pin-auth service start (fuzz build skips the subscription-restore block).
    ability_->OnPinAuthServiceStart();
    // App manager / ability manager / common event service starts are covered by the
    // main fuzzer; here the stop path is exercised.
    ability_->OnStop();
}

void MiscServiceFuzzer::FuzzDistributedKvDataStart()
{
    ResetMocks();
    // No admin and no pending settings-menu removal: both conditions false.
    FuzzClearAdmins();
    ability_->isNeedRemoveSettigsMenu_ = false;
    ability_->OnDistributedKvDataServiceStart();
    // Pending settings-menu removal with no admin left: covers the cleanup branch.
    ability_->isNeedRemoveSettigsMenu_ = true;
    ability_->OnDistributedKvDataServiceStart();
    // Pending removal but an admin still exists: covers the opposite branch.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->OnDistributedKvDataServiceStart();
    FuzzClearAdmins();
    ability_->isNeedRemoveSettigsMenu_ = false;
}

void MiscServiceFuzzer::FuzzWatermarkStart()
{
    ResetMocks();
    // Screen watermark / watermark policy / unrelated codes with an empty policy value.
    policyMgrValue = "";
    ability_->CallOnOtherServiceStartForWatermark(
        static_cast<uint32_t>(EdmInterfaceCode::SCREEN_WATERMARK_IMAGE));
    ability_->CallOnOtherServiceStartForWatermark(static_cast<uint32_t>(EdmInterfaceCode::WATERMARK_IMAGE));
    ability_->CallOnOtherServiceStartForWatermark(static_cast<uint32_t>(userId_));
    // Non-empty policy value: covers the dispatch branch.
    policyMgrValue = "watermark";
    ability_->CallOnOtherServiceStartForWatermark(
        static_cast<uint32_t>(EdmInterfaceCode::SCREEN_WATERMARK_IMAGE));
    policyMgrValue = "";
}

void MiscServiceFuzzer::FuzzInitAgTask()
{
    ResetMocks();
    // No super admin: covers the early-return branch.
    FuzzClearAdmins();
    ability_->InitAgTask();
    // Seeded super admin: covers the HandleDevicePolicy dispatch.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->InitAgTask();
    FuzzClearAdmins();
}

void MiscServiceFuzzer::FuzzMaintenanceModeAndReport()
{
    ResetMocks();
    // Maintenance mode on and off: covers both branches of IsInMaintenanceMode.
    system::SetParameter(PARAM_MAINTENANCE_MODE, "true");
    ability_->IsInMaintenanceMode();
    system::SetParameter(PARAM_MAINTENANCE_MODE, "false");
    ability_->IsInMaintenanceMode();
    // No recorded installed bundle info: covers the early-return branch.
    ability_->CheckAndReportInstalledBundleInfoOnStart();
    // Record bundle info through a successful AG report, then cover the report branch.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->ReportAgInstallStatus(bundleName_, FUZZ_BUNDLE_NAME, INSTALL_STATUS_SUCCESS);
    ability_->CheckAndReportInstalledBundleInfoOnStart();
    FuzzClearAdmins();
}

void MiscServiceFuzzer::FuzzSetAdminRunningMode()
{
    ResetMocks();
    AppExecFwk::ElementName admin;
    admin.SetBundleName(bundleName_);
    admin.SetAbilityName(abilityName_);
    // Admin is not activated: covers the ADMIN_INACTIVE branch.
    FuzzClearAdmins();
    ability_->SetAdminRunningMode(admin, static_cast<uint32_t>(runningMode_));
    // Seeded admin with permission denied: covers the PERMISSION_DENIED branch.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    AppExecFwk::ElementName seededAdmin;
    seededAdmin.SetBundleName(FUZZ_BUNDLE_NAME);
    seededAdmin.SetAbilityName(FUZZ_ABILITY_NAME);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->verifyPermission_ = false;
    ability_->SetAdminRunningMode(seededAdmin, static_cast<uint32_t>(runningMode_));
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->verifyPermission_ = true;
    // Invalid running mode: covers the PARAM_ERROR branch.
    ability_->SetAdminRunningMode(seededAdmin, INVALID_RUNNING_MODE);
    // Valid running modes: cover the update branch.
    ability_->SetAdminRunningMode(seededAdmin, static_cast<uint32_t>(RunningMode::DEFAULT));
    ability_->SetAdminRunningMode(seededAdmin, static_cast<uint32_t>(RunningMode::MULTI_USER));
    FuzzClearAdmins();
}

void MiscServiceFuzzer::FuzzSetBundleInstallPolicies()
{
    ResetMocks();
    std::vector<std::string> bundles = { bundleName_ };
    // Invalid policy type: covers the PARAM_ERROR branch.
    ability_->SetBundleInstallPolicies(bundles, userId_, INVALID_POLICY_TYPE);
    ability_->SetBundleInstallPolicies(bundles, userId_, policyType_ + POLICY_TYPE_OUT_OF_RANGE_OFFSET);
    // Permission denied: covers the PERMISSION_DENIED branch.
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->verifyPermission_ = false;
    ability_->SetBundleInstallPolicies(bundles, userId_, policyType_);
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->verifyPermission_ = true;
    // EDC effective uid: covers the install-control rule branch when the uid check uses euid.
    seteuid(EDC_UID);
    ability_->SetBundleInstallPolicies(bundles, userId_, policyType_ % INSTALL_CONTROL_RULE_TYPE_COUNT);
    seteuid(EdmConstants::EDM_UID);
    // The unload entry (permission check is skipped in fuzz builds).
    ability_->UnloadInstallMarketAppsPlugin();
}

void MiscServiceFuzzer::FuzzAdminEnabledAndDump()
{
    ResetMocks();
    // Enabled and disabled notification events.
    ability_->NotifyAdminEnabled(true);
    ability_->NotifyAdminEnabled(false);
    ability_->HandleEdmEnabled();
    // Network access policy update with old/new user ids.
    ability_->UpdateNetworkAccessPolicy(userId_, userId_ + OTHER_USER_ID_OFFSET);
    // Dump with an invalid fd and a valid fd.
    std::vector<std::u16string> args;
    ability_->Dump(-1, args);
    ability_->Dump(1, args);
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    IPolicyManager::policyManagerInstance_ = GetFuzzPolicyManager();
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
    MiscServiceFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
