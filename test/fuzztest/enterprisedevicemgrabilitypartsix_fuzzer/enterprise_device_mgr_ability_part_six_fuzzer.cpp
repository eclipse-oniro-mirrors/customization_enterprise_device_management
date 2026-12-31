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

#include "enterprise_device_mgr_ability_part_six_fuzzer.h"

#include "common_event_data.h"
#include "edm_ability_fuzz_helper.h"
#include "managed_event.h"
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
constexpr int32_t SCENARIO_VERIFY_MANAGED_EVENT = 0;
constexpr int32_t SCENARIO_SUBSCRIBE_MANAGED_EVENT = 1;
constexpr int32_t SCENARIO_SMS_EVENT = 2;
constexpr int32_t SCENARIO_NOTIFICATION_EVENT = 3;
constexpr int32_t SCENARIO_GET_CALLING_SDA = 4;
const char* const FUZZ_BUNDLE_NAME = "com.example.edmtest";
const char* const FUZZ_ABILITY_NAME = "com.example.edmtest.EnterpriseAdminAbility";
// Sentinel values for SIM common-event parameters and out-of-range managed events.
constexpr int32_t INVALID_EVENT_ID_OFFSET = 100;
constexpr int32_t INVALID_SLOT_ID = -1;
constexpr int32_t FIRST_SLOT_ID = 0;
constexpr int32_t SECOND_SLOT_ID = 1;
constexpr int32_t SIM_STATE_NOT_READY = -1;
constexpr int32_t SIM_STATE_READY = 1;

class EventSubscribeFuzzer {
public:
    void FuzzTest(const uint8_t *data, const size_t size);

private:
    void ParseInput();
    void ResetMocks() const;
    void FuzzVerifyManagedEvent();
    void FuzzSubscribeManagedEvent();
    void FuzzSmsEvent();
    void FuzzNotificationEvent();
    void FuzzGetCallingSda();
    void FuzzSimStateChanged();
    AppExecFwk::ElementName BuildAdmin() const;
    std::vector<uint32_t> BuildEvents() const;

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    int32_t scenario_ = 0;
    int32_t userId_ = 0;
    int32_t eventValue_ = 0;
    int32_t subscribe_ = 0;
    std::string bundleName_;
    std::string abilityName_;
    sptr<EnterpriseDeviceMgrAbility> ability_ = EnterpriseDeviceMgrAbility::GetInstance();
};

void EventSubscribeFuzzer::FuzzTest(const uint8_t *data, const size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return;
    }
    data_ = data;
    size_ = size;
    ParseInput();
    switch (scenario_) {
        case SCENARIO_VERIFY_MANAGED_EVENT:
            FuzzVerifyManagedEvent();
            break;
        case SCENARIO_SUBSCRIBE_MANAGED_EVENT:
            FuzzSubscribeManagedEvent();
            break;
        case SCENARIO_SMS_EVENT:
            FuzzSmsEvent();
            break;
        case SCENARIO_NOTIFICATION_EVENT:
            FuzzNotificationEvent();
            break;
        case SCENARIO_GET_CALLING_SDA:
            FuzzGetCallingSda();
            break;
        default:
            FuzzSimStateChanged();
            break;
    }
}

void EventSubscribeFuzzer::ParseInput()
{
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size_ - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    scenario_ = CommonFuzzer::GetU32Data(data_, pos, size_) % SCENARIO_COUNT;
    userId_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    eventValue_ = CommonFuzzer::GetU32Data(data_, pos, size_);
    subscribe_ = CommonFuzzer::GetU32Data(data_, pos, size_) % BINARY_DECISION_DIVISOR;
    bundleName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
    abilityName_ = CommonFuzzer::GetString(data_, pos, stringSize, size_);
}

void EventSubscribeFuzzer::ResetMocks() const
{
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    factory->bundleManager_->queryExtensionOk_ = true;
    factory->bundleManager_->getBundleInfoOk_ = true;
    factory->accessTokenManager_->verifyPermission_ = true;
    factory->accessTokenManager_->isDebug_ = false;
    factory->accessTokenManager_->hapBundleName_ = "";
    factory->osAccountManager_->activeIds_ = { EdmConstants::DEFAULT_USER_ID };
}

AppExecFwk::ElementName EventSubscribeFuzzer::BuildAdmin() const
{
    AppExecFwk::ElementName admin;
    admin.SetBundleName(bundleName_);
    admin.SetAbilityName(abilityName_);
    return admin;
}

std::vector<uint32_t> EventSubscribeFuzzer::BuildEvents() const
{
    if (eventValue_ % BINARY_DECISION_DIVISOR == 0) {
        return { static_cast<uint32_t>(ManagedEvent::BUNDLE_ADDED),
            static_cast<uint32_t>(ManagedEvent::BUNDLE_REMOVED) };
    }
    // Out-of-range event: covers the MANAGED_EVENTS_INVALID branch in VerifyManagedEvent.
    return { static_cast<uint32_t>(ManagedEvent::PASSWORD_FAILED) + INVALID_EVENT_ID_OFFSET
        + static_cast<uint32_t>(eventValue_) };
}

void EventSubscribeFuzzer::FuzzVerifyManagedEvent()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    // Admin is not activated: covers the ADMIN_INACTIVE branch.
    FuzzClearAdmins();
    ability_->VerifyManagedEvent(admin, { static_cast<uint32_t>(ManagedEvent::BUNDLE_ADDED) });
    // Seeded admin: covers permission-check, empty-events and invalid-event branches.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    AppExecFwk::ElementName seededAdmin;
    seededAdmin.SetBundleName(FUZZ_BUNDLE_NAME);
    seededAdmin.SetAbilityName(FUZZ_ABILITY_NAME);
    ability_->VerifyManagedEvent(seededAdmin, BuildEvents());
    // Permission denied: covers the PERMISSION_DENIED branch.
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->verifyPermission_ = false;
    ability_->VerifyManagedEvent(seededAdmin, { static_cast<uint32_t>(ManagedEvent::BUNDLE_ADDED) });
    FuzzExternalManagerFactory::GetInstance()->accessTokenManager_->verifyPermission_ = true;
    // Empty events: covers the MANAGED_EVENTS_INVALID branch.
    ability_->VerifyManagedEvent(seededAdmin, {});
    FuzzClearAdmins();
}

void EventSubscribeFuzzer::FuzzSubscribeManagedEvent()
{
    ResetMocks();
    AppExecFwk::ElementName admin = BuildAdmin();
    // Not activated: VerifyManagedEvent fails and returns early.
    FuzzClearAdmins();
    ability_->SubscribeManagedEvent(admin, BuildEvents());
    ability_->UnsubscribeManagedEvent(admin, BuildEvents());
    // Seeded super admin: covers the save/remove subscribe-events success paths.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    AppExecFwk::ElementName seededAdmin;
    seededAdmin.SetBundleName(FUZZ_BUNDLE_NAME);
    seededAdmin.SetAbilityName(FUZZ_ABILITY_NAME);
    ability_->SubscribeManagedEvent(seededAdmin, BuildEvents());
    ability_->UnsubscribeManagedEvent(seededAdmin, BuildEvents());
    FuzzClearAdmins();
}

void EventSubscribeFuzzer::FuzzSmsEvent()
{
    ResetMocks();
    // Subscribe and unsubscribe entries, plus both directions of the shared handler.
    ability_->SubscribeSmsEvent();
    ability_->UnsubscribeSmsEvent();
    ability_->HandleSmsEvent(true);
    ability_->HandleSmsEvent(false);
}

void EventSubscribeFuzzer::FuzzNotificationEvent()
{
    ResetMocks();
    ability_->SubscribeNotificationEvent();
    ability_->UnsubscribeNotificationEvent();
    ability_->HandleNotificationEvent(true);
    ability_->HandleNotificationEvent(false);
}

void EventSubscribeFuzzer::FuzzGetCallingSda()
{
    ResetMocks();
    AppExecFwk::ElementName admin;
    std::shared_ptr<FuzzExternalManagerFactory> factory = FuzzExternalManagerFactory::GetInstance();
    // Hap bundle name is empty: covers the PERMISSION_DENIED branch.
    factory->accessTokenManager_->hapBundleName_ = "";
    ability_->GetCallingSda(admin, static_cast<uint32_t>(EdmInterfaceCode::SUBSCRIBE_SMS_EVENT));
    // Caller is not an activated admin: covers the ADMIN_INACTIVE branch.
    FuzzClearAdmins();
    factory->accessTokenManager_->hapBundleName_ = FUZZ_BUNDLE_NAME;
    ability_->GetCallingSda(admin, static_cast<uint32_t>(EdmInterfaceCode::SUBSCRIBE_SMS_EVENT));
    // Seeded super admin: covers the success branch of GetCallingSda.
    FuzzSeedAdmin(FUZZ_BUNDLE_NAME, FUZZ_ABILITY_NAME, AdminType::ENT, EdmConstants::DEFAULT_USER_ID);
    ability_->GetCallingSda(admin, static_cast<uint32_t>(EdmInterfaceCode::SUBSCRIBE_SMS_EVENT));
    factory->accessTokenManager_->hapBundleName_ = "";
    FuzzClearAdmins();
}

void EventSubscribeFuzzer::FuzzSimStateChanged()
{
    ResetMocks();
    // slotId < 0: covers the early-return branch.
    EventFwk::CommonEventData invalidData;
    EventFwk::Want invalidWant;
    invalidWant.SetParam("slotId", INVALID_SLOT_ID);
    invalidData.SetWant(invalidWant);
    ability_->OnCommonEventSimStateChanged(invalidData);
    // Valid slot with a non-loaded state: covers the state-filter branch.
    EventFwk::CommonEventData loadedData;
    EventFwk::Want loadedWant;
    loadedWant.SetParam("slotId", FIRST_SLOT_ID);
    loadedWant.SetParam("state", SIM_STATE_NOT_READY);
    loadedData.SetWant(loadedWant);
    ability_->OnCommonEventSimStateChanged(loadedData);
    // Valid slot with a loaded state.
    EventFwk::CommonEventData readyData;
    EventFwk::Want readyWant;
    readyWant.SetParam("slotId", SECOND_SLOT_ID);
    readyWant.SetParam("state", SIM_STATE_READY);
    readyData.SetWant(readyWant);
    ability_->OnCommonEventSimStateChanged(readyData);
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
    EventSubscribeFuzzer fuzzer;
    fuzzer.FuzzTest(data, size);
    return 0;
}
} // namespace EDM
} // namespace OHOS
