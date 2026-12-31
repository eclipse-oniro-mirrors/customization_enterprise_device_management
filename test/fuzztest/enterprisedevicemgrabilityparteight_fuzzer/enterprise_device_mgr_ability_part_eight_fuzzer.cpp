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

#include "enterprise_device_mgr_ability_part_eight_fuzzer.h"

#include <unistd.h>

#include "edm_ability_fuzz_helper.h"
#include "external_storage_device_info.h"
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
constexpr int32_t SCENARIO_COUNT = 7;
constexpr int32_t SCENARIO_ENTERPRISE_DISPLAY_INFO = 0;
constexpr int32_t SCENARIO_CHECK_CONNECT_CALLER = 1;
constexpr int32_t SCENARIO_CHECK_CONNECT_OS_ACCOUNT = 2;
constexpr int32_t SCENARIO_CONNECT_ABILITY = 3;
constexpr int32_t SCENARIO_NOTIFY_UNMOUNT = 4;
constexpr int32_t SCENARIO_ON_EXTENSION = 5;
const char* const FUZZ_BUNDLE_NAME = "com.example.edmtest";
const char* const FUZZ_ABILITY_NAME = "com.example.edmtest.EnterpriseAdminAbility";
constexpr int32_t OTHER_USER_ID_OFFSET = 1;
constexpr int32_t STORAGE_DEVICE_TYPE_DEFAULT = 0;

class DisplayConnectionFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void ResetMocks() const;
    void FuzzEnterpriseDisplayInfo();
    void FuzzCheckConnectCallerPermission();
    void FuzzCheckConnectOsAccount();
    void FuzzConnectAppServiceExtensionAbility();
    void FuzzNotifyUnmountExternalStorage();
    void FuzzOnExtension();
    AppExecFwk::ElementName BuildAdmin() const;

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t scenario_ = 0;
    int32_t userId_ = 0;
    int32_t accountId_ = 0;
    int32_t connectionId_ = 0;
    std::string displayInfo_;
    std::string abilityName_;
    sptr<EnterpriseDeviceMgrAbility> ability_ = EnterpriseDeviceMgrAbility::GetInstance();
};

void DisplayConnectionFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    switch (scenario_) {
        case SCENARIO_ENTERPRISE_DISPLAY_INFO:
            FuzzEnterpriseDisplayInfo();
            break;
        case SCENARIO_CHECK_CONNECT_CALLER:
            FuzzCheckConnectCallerPermission();
            break;
        case SCENARIO_CHECK_CONNECT_OS_ACCOUNT:
            FuzzCheckConnectOsAccount();
            break;
        case SCENARIO_CONNECT_ABILITY:
            FuzzConnectAppServiceExtensionAbility();
            break;
        case SCENARIO_NOTIFY_UNMOUNT:
            FuzzNotifyUnmountExternalStorage();
            break;
        case SCENARIO_ON_EXTENSION:
            FuzzOnExtension();
            break;
        default:
            FuzzEnterpriseDisplayInfo();
            break;
    }
}

void DisplayConnectionFuzzer::ParseInput()
{
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    scenario_ = CommonFuzzer::GetU32Data(data_, pos, size_) % SCENARIO_COUNT;
    userId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    accountId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    connectionId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    displayInfo_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    abilityName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
}

void DisplayConnectionFuzzer::ResetMocks() const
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
    factory->osAccountManager_->getCallingUserIdOk_ = true;
    factory->osAccountManager_->getOsAccountTypeOk_ = true;
}

AppExecFwk::ElementName DisplayConnectionFuzzer::BuildAdmin() const
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(FUZZ_BUNDLE_NAME);
    admin.SetAbilityName(FUZZ_ABILITY_NAME);
    return admin;
}

void DisplayConnectionFuzzer::FuzzEnterpriseDisplayInfo()
{
    ResetMocks();
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    std::string displayInfo;
    // Caller is not an admin: covers the ADMIN_INACTIVE branch.
    FuzzClearAdmins();
    ability_->GetEnterpriseDisplayInfo(displayInfo);
    ability_->SetEnterpriseDisplayInfo(displayInfo_);
    // Seeded admin + permission denied: covers the PERMISSION_DENIED branch.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    factory->accessTokenManager_->hapBundleName_ = FUZZ_BUNDLE_NAME;
    factory->accessTokenManager_->verifyPermission_ = false;
    ability_->SetEnterpriseDisplayInfo(displayInfo_);
    ability_->GetEnterpriseDisplayInfo(displayInfo);
    factory->accessTokenManager_->verifyPermission_ = true;
    // Non-empty display info: covers the validation branch.
    ability_->SetEnterpriseDisplayInfo(displayInfo_);
    // Empty display info: skips validation and covers the plain update branch.
    ability_->SetEnterpriseDisplayInfo("");
    // Caller permission chain of the private helper, both outcomes.
    ability_->CheckEnterpriseDisplayInfoCaller(
        static_cast<uint32_t>(EdmInterfaceCode::SET_ENTERPRISE_DISPLAY_INFO));
    // Clear path and its failure branch.
    ability_->ClearEnterpriseDisplayInfo();
    factory->accessTokenManager_->hapBundleName_ = "";
    FuzzClearAdmins();
}

void DisplayConnectionFuzzer::FuzzCheckConnectCallerPermission()
{
    ResetMocks();
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    std::string bundleName;
    // Uid resolution failure: covers the EXECUTE_TIME_OUT branch.
    factory->bundleManager_->getNameForUidRet_ = ERR_EDM_PARAM_ERROR;
    ability_->CheckConnectCallerPermission(bundleName);
    factory->bundleManager_->getNameForUidRet_ = ERR_OK;
    factory->bundleManager_->nameForUid_ = "";
    // Empty resolved bundle name: covers the EXECUTE_TIME_OUT branch.
    ability_->CheckConnectCallerPermission(bundleName);
    factory->bundleManager_->nameForUid_ = FUZZ_BUNDLE_NAME;
    // Caller is not an activated admin: covers the ADMIN_INACTIVE branch.
    FuzzClearAdmins();
    ability_->CheckConnectCallerPermission(bundleName);
    // Seeded super admin with permission: covers the success branch.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->CheckConnectCallerPermission(bundleName);
    // Permission denied: covers the PERMISSION_DENIED branch.
    factory->accessTokenManager_->verifyPermission_ = false;
    ability_->CheckConnectCallerPermission(bundleName);
    factory->accessTokenManager_->verifyPermission_ = true;
    FuzzClearAdmins();
}

void DisplayConnectionFuzzer::FuzzCheckConnectOsAccount()
{
    ResetMocks();
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    // Account does not exist: covers the UID_INVALID branch.
    factory->osAccountManager_->accountExist_ = false;
    ability_->CheckConnectOsAccount(accountId_);
    factory->osAccountManager_->accountExist_ = true;
    // GetCallingUserId failure: covers the EXECUTE_TIME_OUT branch.
    factory->osAccountManager_->getCallingUserIdOk_ = false;
    ability_->CheckConnectOsAccount(accountId_);
    factory->osAccountManager_->getCallingUserIdOk_ = true;
    // GetOsAccountType failure: covers the EXECUTE_TIME_OUT branch.
    factory->osAccountManager_->getOsAccountTypeOk_ = false;
    ability_->CheckConnectOsAccount(accountId_);
    factory->osAccountManager_->getOsAccountTypeOk_ = true;
#ifdef OS_ACCOUNT_EDM_ENABLE
    // Private account type with a different caller: covers the PRIVATE-space branch.
    factory->osAccountManager_->osAccountType_ = OHOS::AccountSA::OsAccountType::PRIVATE;
    factory->osAccountManager_->currentUserId_ = accountId_ + OTHER_USER_ID_OFFSET;
    ability_->CheckConnectOsAccount(accountId_);
    factory->osAccountManager_->osAccountType_ = OHOS::AccountSA::OsAccountType::NORMAL;
#endif
    // Normal account: covers the success branch.
    ability_->CheckConnectOsAccount(accountId_);
}

void DisplayConnectionFuzzer::FuzzConnectAppServiceExtensionAbility()
{
    ResetMocks();
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    AAFwk::Want want;
    AppExecFwk::ElementName admin = BuildAdmin();
    want.SetElement(admin);
    int32_t connectionId = -1;
    // Null callback: covers the iface_cast failure branch.
    ability_->ConnectAppServiceExtensionAbilityByOsAccount(want, accountId_, nullptr, connectionId);
    // Non-existent account: covers the UID_INVALID branch of the connect entry.
    factory->osAccountManager_->accountExist_ = false;
    ability_->ConnectAppServiceExtensionAbilityByOsAccount(want, accountId_, nullptr, connectionId);
    factory->osAccountManager_->accountExist_ = true;
    // Permission denied on the caller: covers the caller-permission branch.
    factory->bundleManager_->getNameForUidRet_ = ERR_EDM_PARAM_ERROR;
    ability_->ConnectAppServiceExtensionAbilityByOsAccount(want, accountId_, nullptr, connectionId);
    factory->bundleManager_->getNameForUidRet_ = ERR_OK;
    // Disconnect entry.
    ability_->DisconnectAppServiceExtensionAbility(connectionId_);
}

void DisplayConnectionFuzzer::FuzzNotifyUnmountExternalStorage()
{
    ResetMocks();
    ExternalStorageDeviceInfo deviceInfo;
    deviceInfo.type = STORAGE_DEVICE_TYPE_DEFAULT;
    deviceInfo.devicePath = "/storage";
    deviceInfo.volumeId = "vol-" + std::to_string(accountId_);
    deviceInfo.mountStatus = false;
    deviceInfo.vendorId = userId_;
    deviceInfo.productId = connectionId_;
    // Native token with a non-disk-manager uid: covers the uid-check branch.
    ability_->NotifyUnmountExternalStorageDeviceInfo(deviceInfo);
    // Disk-manager effective uid: covers the dispatch branch when the uid check uses euid.
    seteuid(EdmConstants::DISK_MANAGER_UID);
    ability_->NotifyUnmountExternalStorageDeviceInfo(deviceInfo);
    seteuid(EdmConstants::EDM_UID);
}

void DisplayConnectionFuzzer::FuzzOnExtension()
{
    ResetMocks();
    MessageParcel data;
    MessageParcel reply;
    // Unknown extension: covers the unsupported branch (backup/restore are PC-only).
    ability_->OnExtension(displayInfo_, data, reply);
    ability_->OnExtension("backup", data, reply);
    ability_->OnExtension("restore", data, reply);
    ability_->OnRemoveSystemAbility(accountId_, abilityName_);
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
    DisplayConnectionFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
