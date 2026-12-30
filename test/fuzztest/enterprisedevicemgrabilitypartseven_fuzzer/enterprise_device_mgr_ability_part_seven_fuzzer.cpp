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

#include "enterprise_device_mgr_ability_part_seven_fuzzer.h"

#include "edm_ability_fuzz_helper.h"
#include "element_name.h"
#include "message_parcel.h"

#define private public
#define protected public
#include "enterprise_device_mgr_ability.h"
#include "permission_checker.h"
#undef private
#undef protected

#include "common_fuzzer.h"
#include "edm_ipc_interface_code.h"
#include "enterprise_device_mgr_proxy.h"
#include "func_code.h"
#include "ienterprise_device_mgr.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 24;
constexpr size_t STRING_COUNT = 2;
constexpr size_t INT32_COUNT = 4;
constexpr int32_t SCENARIO_COUNT = 8;
constexpr int32_t SCENARIO_HANDLE_DEVICE_POLICY = 0;
constexpr int32_t SCENARIO_GET_DEVICE_POLICY = 1;
constexpr int32_t SCENARIO_GET_FROM_PLUGIN = 2;
constexpr int32_t SCENARIO_GET_FROM_PLUGIN_NEW = 3;
constexpr int32_t SCENARIO_CHECK_NEW_PERMISSION = 4;
constexpr int32_t SCENARIO_REPORT_AG_INSTALL = 5;
constexpr int32_t SCENARIO_PROVISION_AND_TIMER = 6;
constexpr int32_t QUERY_POLICY_SELF = 0;
constexpr int32_t QUERY_POLICY_ALL = 1;
// Interface code with no registered plugin, used to hit the lookup-failure branches.
constexpr uint32_t UNREGISTERED_INTERFACE_CODE = 2999;
constexpr int32_t WITH_USER_ID = 1;
constexpr int32_t INSTALL_STATUS_SUCCESS = 0;
const char* const FUZZ_BUNDLE_NAME = "com.example.edmtest";
const char* const FUZZ_ABILITY_NAME = "com.example.edmtest.EnterpriseAdminAbility";

class PolicyHandleFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void ResetMocks() const;
    void FuzzHandleDevicePolicy();
    void FuzzGetDevicePolicy();
    void FuzzGetDevicePolicyFromPlugin();
    void FuzzGetDevicePolicyFromPluginNew();
    void FuzzCheckHandlePolicyNewPermission();
    void FuzzReportAgInstallStatus();
    void FuzzProvisionInfoAndTimer();
    AppExecFwk::ElementName BuildAdmin() const;
    uint32_t BuildPolicyCode() const;

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t scenario_ = 0;
    int32_t userId_ = 0;
    int32_t codeValue_ = 0;
    int32_t status_ = 0;
    std::string bundleName_;
    std::string abilityName_;
    sptr<EnterpriseDeviceMgrAbility> ability_ = EnterpriseDeviceMgrAbility::GetInstance();
};

void PolicyHandleFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    switch (scenario_) {
        case SCENARIO_HANDLE_DEVICE_POLICY:
            FuzzHandleDevicePolicy();
            break;
        case SCENARIO_GET_DEVICE_POLICY:
            FuzzGetDevicePolicy();
            break;
        case SCENARIO_GET_FROM_PLUGIN:
            FuzzGetDevicePolicyFromPlugin();
            break;
        case SCENARIO_GET_FROM_PLUGIN_NEW:
            FuzzGetDevicePolicyFromPluginNew();
            break;
        case SCENARIO_CHECK_NEW_PERMISSION:
            FuzzCheckHandlePolicyNewPermission();
            break;
        case SCENARIO_REPORT_AG_INSTALL:
            FuzzReportAgInstallStatus();
            break;
        case SCENARIO_PROVISION_AND_TIMER:
            FuzzProvisionInfoAndTimer();
            break;
        default:
            FuzzGetDevicePolicy();
            break;
    }
}

void PolicyHandleFuzzer::ParseInput()
{
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    scenario_ = CommonFuzzer::GetU32Data(data_, pos, size_) % SCENARIO_COUNT;
    userId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    codeValue_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    status_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    bundleName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    abilityName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
}

void PolicyHandleFuzzer::ResetMocks() const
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
    factory->osAccountManager_->accountExist_ = true;
}

AppExecFwk::ElementName PolicyHandleFuzzer::BuildAdmin() const
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(bundleName_);
    admin.SetAbilityName(abilityName_);
    return admin;
}

uint32_t PolicyHandleFuzzer::BuildPolicyCode() const
{
    if (codeValue_ % BINARY_DECISION_DIVISOR == 0) {
        // Registered policy: the plugin lookup succeeds.
        return POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
            EdmInterfaceCode::SET_BROWSER_POLICIES);
    }
    // Unknown interface code: the plugin lookup fails.
    return POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET), UNREGISTERED_INTERFACE_CODE);
}

void PolicyHandleFuzzer::FuzzHandleDevicePolicy()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    // Unknown code: covers the INTERFACE_UNSUPPORTED branch.
    uint32_t unknownCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET), UNREGISTERED_INTERFACE_CODE);
    MessageParcel data;
    MessageParcel reply;
    ability_->HandleDevicePolicy(unknownCode, admin, data, reply, userId_);
    // Registered policy: UpdateDevicePolicy path plus the enterprise-config branches.
    uint32_t code = BuildPolicyCode();
    ability_->HandleDevicePolicy(code, admin, data, reply, userId_);
}

void PolicyHandleFuzzer::FuzzGetDevicePolicy()
{
    ResetMocks();
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    // hasUserId = 0: skips the account-existence check.
    MessageParcel data;
    data.WriteString("");
    MessageParcel reply;
    ability_->GetDevicePolicy(BuildPolicyCode(), data, reply, userId_, WITHOUT_USERID);
    // hasUserId = 1 with a non-existent account: covers the PARAM_ERROR branch.
    factory->osAccountManager_->accountExist_ = false;
    MessageParcel accountData;
    accountData.WriteString("");
    ability_->GetDevicePolicy(BuildPolicyCode(), accountData, reply, userId_, WITH_USER_ID);
    // hasUserId = 1 with an existing account: goes to the query machinery.
    factory->osAccountManager_->accountExist_ = true;
    ability_->GetDevicePolicy(BuildPolicyCode(), accountData, reply, userId_, WITH_USER_ID);
}

void PolicyHandleFuzzer::FuzzGetDevicePolicyFromPlugin()
{
    ResetMocks();
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    MessageParcel reply;
    // Unknown code: covers the INTERFACE_UNSUPPORTED branch.
    uint32_t unknownCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::GET), UNREGISTERED_INTERFACE_CODE);
    MessageParcel emptyData;
    ability_->GetDevicePolicyFromPlugin(unknownCode, emptyData, reply, userId_, "");
    // Registered code + system-calling check failure: covers the SYSTEM_API_DENIED branch.
    uint32_t code = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::SET_BROWSER_POLICIES);
    factory->accessTokenManager_->isNativeCall_ = false;
    factory->accessTokenManager_->isSystemAppCall_ = false;
    MessageParcel systemData;
    systemData.WriteString("");
    ability_->GetDevicePolicyFromPlugin(code, systemData, reply, userId_, "");
    factory->accessTokenManager_->isNativeCall_ = true;
    // has-admin branch with a broken parcel: ReadParcelable failure branch.
    MessageParcel brokenData;
    brokenData.WriteInt32(HAS_ADMIN);
    ability_->GetDevicePolicyFromPlugin(code, brokenData, reply, userId_, "");
    // has-admin branch with a valid element: reaches the plugin get-policy path.
    MessageParcel adminData;
    adminData.WriteInt32(HAS_ADMIN);
    AppExecFwk::ElementName admin = BuildAdmin();
    adminData.WriteParcelable(&admin);
    ability_->GetDevicePolicyFromPlugin(code, adminData, reply, userId_, "");
    // no-admin branch with permission denied.
    factory->accessTokenManager_->verifyPermission_ = false;
    MessageParcel noAdminData;
    noAdminData.WriteInt32(WITHOUT_ADMIN);
    ability_->GetDevicePolicyFromPlugin(code, noAdminData, reply, userId_, "");
    factory->accessTokenManager_->verifyPermission_ = true;
    // no-admin branch with permission allowed.
    ability_->GetDevicePolicyFromPlugin(code, noAdminData, reply, userId_, "");
}

void PolicyHandleFuzzer::FuzzGetDevicePolicyFromPluginNew()
{
    ResetMocks();
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    uint32_t code = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::SET_BROWSER_POLICIES);
    MessageParcel reply;
    // SELF policy with no activated admin: covers the ADMIN_INACTIVE branch.
    FuzzClearAdmins();
    MessageParcel data;
    ability_->GetDevicePolicyFromPluginNew(code, data, reply, userId_, QUERY_POLICY_SELF);
    // SELF policy with a seeded admin: reaches the plugin get-policy path.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->GetDevicePolicyFromPluginNew(code, data, reply, userId_, QUERY_POLICY_SELF);
    // ALL policy with permission denied: covers the permission branch.
    factory->accessTokenManager_->verifyPermission_ = false;
    ability_->GetDevicePolicyFromPluginNew(code, data, reply, userId_, QUERY_POLICY_ALL);
    factory->accessTokenManager_->verifyPermission_ = true;
    // ALL policy with an activated admin that lacks policy permission.
    ability_->GetDevicePolicyFromPluginNew(code, data, reply, userId_, QUERY_POLICY_ALL);
    FuzzClearAdmins();
}

void PolicyHandleFuzzer::FuzzCheckHandlePolicyNewPermission()
{
    ResetMocks();
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    uint32_t code = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::SET_BROWSER_POLICIES);
    // Permission check passes directly.
    ability_->CheckHandleDevicePolicyNewPermission(code, FUZZ_BUNDLE_NAME, "policy", userId_);
    // Caller is not an activated admin: covers the ADMIN_INACTIVE branch.
    factory->accessTokenManager_->verifyPermission_ = false;
    FuzzClearAdmins();
    ability_->CheckHandleDevicePolicyNewPermission(code, bundleName_, "policy", userId_);
    factory->accessTokenManager_->verifyPermission_ = true;
    // Activated admin: goes through CheckHandlePolicyPermission.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->CheckHandleDevicePolicyNewPermission(code, bundleName_, "policy", userId_);
    FuzzClearAdmins();
}

void PolicyHandleFuzzer::FuzzReportAgInstallStatus()
{
    ResetMocks();
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    // No active account: covers the currentUserId < 0 branch.
    factory->osAccountManager_->activeIds_ = {};
    ability_->ReportAgInstallStatus(bundleName_, FUZZ_BUNDLE_NAME, status_);
    // Active account with a matching media admin and status 0: covers the install-record branch.
    factory->osAccountManager_->activeIds_ = { EdmConstants::DEFAULT_USER_ID };
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->ReportAgInstallStatus(bundleName_, FUZZ_BUNDLE_NAME, INSTALL_STATUS_SUCCESS);
    // Non-matching media bundle: covers the skip branch of the loop.
    ability_->ReportAgInstallStatus(bundleName_, bundleName_, status_);
    FuzzClearAdmins();
}

void PolicyHandleFuzzer::FuzzProvisionInfoAndTimer()
{
    ResetMocks();
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    // Broken parcel: covers the ReadParcelable failure branch of CheckAndGetAdminProvisionInfo.
    uint32_t extInfoCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::GET),
        EdmInterfaceCode::GET_ADMINPROVISION_INFO);
    MessageParcel brokenData;
    MessageParcel reply;
    ability_->CheckAndGetAdminProvisionInfo(extInfoCode, brokenData, reply, userId_);
    // Permission denied: covers the PERMISSION_DENIED branch.
    AppExecFwk::ElementName admin = BuildAdmin();
    MessageParcel adminData;
    adminData.WriteParcelable(&admin);
    factory->accessTokenManager_->verifyPermission_ = false;
    ability_->CheckAndGetAdminProvisionInfo(extInfoCode, adminData, reply, userId_);
    factory->accessTokenManager_->verifyPermission_ = true;
    // Native token: GetHapTokenInfo fails and covers the PARAM_ERROR branch.
    ability_->CheckAndGetAdminProvisionInfo(extInfoCode, adminData, reply, userId_);
#ifdef FEATURE_PHONE_PAD_ONLY
    // Timer func-code discrimination and the system timer entry.
    uint32_t timerCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::SYSTEM_TIMER_OPERATION);
    ability_->IsSystemTimerFuncCode(timerCode);
    ability_->IsSystemTimerFuncCode(BuildPolicyCode());
    MessageParcel timerData;
    // Uid resolution failure branch.
    factory->bundleManager_->getNameForUidRet_ = ERR_EDM_PARAM_ERROR;
    ability_->HandleSystemTimerPolicyNew(timerCode, timerData, reply, userId_);
    factory->bundleManager_->getNameForUidRet_ = ERR_OK;
    ability_->HandleSystemTimerPolicyNew(timerCode, timerData, reply, userId_);
#endif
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
    PolicyHandleFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
