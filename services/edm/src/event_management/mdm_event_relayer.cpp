/*
 * Copyright (c) 2026-2026 Huawei Device Co., Ltd.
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

#include "mdm_event_relayer.h"

#include <vector>

#include "admin_manager.h"
#include "callback_strategies.h"
#include "edm_constants.h"
#include "edm_log.h"
#include "edm_os_account_manager_impl.h"
#include "edm_utils.h"
#include "enterprise_conn_manager.h"
#include "event_subscription_manager.h"
#include "icallback_strategy.h"
#include "ienterprise_admin.h"
#include "sms_receive_info.h"
#include "startup_scene.h"
#include "string_ex.h"
#ifdef SMS_MMS_EDM_ENABLE
#include "short_message.h"
#include "sms_service_manager_client.h"
#endif

namespace OHOS {
namespace EDM {

// 账号切换事件 Want 中携带切出账号ID的参数名，由账号服务（os_account）下发账号切换 common event 时写入 Want。
// 按检视意见定义在 cpp：头文件不对外暴露；单测通过 extern 声明引用本定义，保证单一事实源、禁止重复字面量。
// 取值缺失或非法（非数字开头/含尾部字符/溢出）时 StrToInt 返回 false，oldAccountId 回退 INVALID_ACCOUNT_ID。
const char *OLD_ACCOUNT_ID_PARAM = "oldId";

namespace {
constexpr int32_t BUNDLE_UPDATE_EVENT = 2;
constexpr const char *SMS_BROADCAST_SLOTID_KEY = "slotId";
constexpr const char *SMS_BROADCAST_ADDRESS_KEY = "addr";
constexpr const char *SMS_BROADCAST_MSG_COUNT_KEY = "msgCount";
#ifdef SMS_MMS_EDM_ENABLE
constexpr const char *SMS_BROADCAST_PDU_KEY = "pdus";
constexpr const char *SMS_BROADCAST_SMS_TYPE_KEY = "isCdma";
#endif
} // namespace

MdmEventRelayer::MdmEventRelayer()
{
    RegisterStrategyFactories();
}

MdmEventRelayer &MdmEventRelayer::GetInstance()
{
    static MdmEventRelayer instance;
    IMdmEventRelayer::mdmEventRelayerInstance_ = &instance;
    return instance;
}

void MdmEventRelayer::RegisterAppLifecycleStrategies()
{
    strategyFactories_[ManagedEvent::APP_START] = [](const EdmEventData &data)
        -> std::shared_ptr<ICallbackStrategy> {
        return std::make_shared<AppStrategy>(IEnterpriseAdmin::COMMAND_ON_APP_START,
            data.appProcessData.bundleName);
    };
    strategyFactories_[ManagedEvent::APP_STOP] = [](const EdmEventData &data)
        -> std::shared_ptr<ICallbackStrategy> {
        return std::make_shared<AppStrategy>(IEnterpriseAdmin::COMMAND_ON_APP_STOP,
            data.appProcessData.bundleName);
    };
}

void MdmEventRelayer::RegisterBundleStrategies()
{
    auto makeBundleFactory = [](int32_t command) {
        return [command](const EdmEventData &data) -> std::shared_ptr<ICallbackStrategy> {
            std::string bundleName = data.commonEventData.GetWant().GetElement().GetBundleName();
            int32_t userId = data.commonEventData.GetWant().GetIntParam(
                AppExecFwk::Constants::USER_ID, AppExecFwk::Constants::INVALID_USERID);
            return std::make_shared<BundleStrategy>(command, bundleName, userId);
        };
    };
    strategyFactories_[ManagedEvent::BUNDLE_ADDED] =
        makeBundleFactory(IEnterpriseAdmin::COMMAND_ON_BUNDLE_ADDED);
    strategyFactories_[ManagedEvent::BUNDLE_REMOVED] =
        makeBundleFactory(IEnterpriseAdmin::COMMAND_ON_BUNDLE_REMOVED);
    strategyFactories_[ManagedEvent::BUNDLE_UPDATED] = [](const EdmEventData &data)
        -> std::shared_ptr<ICallbackStrategy> {
        int32_t type = data.commonEventData.GetWant().GetIntParam("type", -1);
        if (type != BUNDLE_UPDATE_EVENT) {
            EDMLOGI("MdmEventRelayer BUNDLE_UPDATED skipped: type=%{public}d", type);
            return nullptr;
        }
        std::string bundleName = data.commonEventData.GetWant().GetElement().GetBundleName();
        int32_t userId = data.commonEventData.GetWant().GetIntParam(
            AppExecFwk::Constants::USER_ID, AppExecFwk::Constants::INVALID_USERID);
        return std::make_shared<BundleStrategy>(IEnterpriseAdmin::COMMAND_ON_BUNDLE_UPDATED,
            bundleName, userId);
    };
}

void MdmEventRelayer::RegisterAccountStrategies()
{
    auto makeAccountFactory = [](int32_t command) {
        return [command](const EdmEventData &data) -> std::shared_ptr<ICallbackStrategy> {
            int32_t accountId = data.commonEventData.GetCode();
            int32_t oldAccountId = INVALID_ACCOUNT_ID;
            // 仅账号切换事件存在切出账号：USER_ADDED 新增账号无切出，USER_REMOVED 移除按切入账号处理。
            // oldId 缺失或非法（非数字开头/含尾部字符/溢出）时 StrToInt 返回 false，oldAccountId 保持 INVALID_ACCOUNT_ID
            if (command == IEnterpriseAdmin::COMMAND_ON_ACCOUNT_SWITCHED) {
                std::string oldId = data.commonEventData.GetWant().GetStringParam(OLD_ACCOUNT_ID_PARAM);
                StrToInt(oldId, oldAccountId);
            }
            return std::make_shared<AccountStrategy>(command, accountId, oldAccountId);
        };
    };
    strategyFactories_[ManagedEvent::USER_ADDED] =
        makeAccountFactory(IEnterpriseAdmin::COMMAND_ON_ACCOUNT_ADDED);
    strategyFactories_[ManagedEvent::USER_SWITCHED] =
        makeAccountFactory(IEnterpriseAdmin::COMMAND_ON_ACCOUNT_SWITCHED);
    strategyFactories_[ManagedEvent::USER_REMOVED] =
        makeAccountFactory(IEnterpriseAdmin::COMMAND_ON_ACCOUNT_REMOVED);
}

void MdmEventRelayer::RegisterDeviceStrategies()
{
    strategyFactories_[ManagedEvent::BOOT_COMPLETED] = [](const EdmEventData &data)
        -> std::shared_ptr<ICallbackStrategy> {
        return std::make_shared<DeviceBootCompletedStrategy>();
    };
    strategyFactories_[ManagedEvent::STARTUP_GUIDE_COMPLETED] = [](const EdmEventData &data)
        -> std::shared_ptr<ICallbackStrategy> {
        bool isOtaFinish = data.commonEventData.GetWant().GetBoolParam("ota", false);
        bool isFirstBoot = data.commonEventData.GetWant().GetBoolParam("firstBoot", false);
        bool isSubUserScene = data.commonEventData.GetWant().GetBoolParam("subUserScene", false);
        uint32_t type = 0;
        if (isSubUserScene) {
            type |= 1 << static_cast<uint32_t>(StartupScene::USER_SETUP);
        }
        if (isOtaFinish) {
            type |= 1 << static_cast<uint32_t>(StartupScene::OTA);
        }
        if (isFirstBoot) {
            type |= 1 << static_cast<uint32_t>(StartupScene::DEVICE_PROVISION);
        }
        if (type == 0) {
            EDMLOGI("MdmEventRelayer STARTUP_GUIDE_COMPLETED skipped: no scene param");
            return nullptr;
        }
        return std::make_shared<StartupGuideCompletedStrategy>(type);
    };
    strategyFactories_[ManagedEvent::SYSTEM_UPDATE] = [](const EdmEventData &data)
        -> std::shared_ptr<ICallbackStrategy> {
        UpdateInfo updateInfo;
        updateInfo.version = data.commonEventData.GetWant().GetStringParam("version");
        updateInfo.firstReceivedTime = data.commonEventData.GetWant().GetLongParam("firstReceivedTime", 0);
        updateInfo.packageType = data.commonEventData.GetWant().GetStringParam("packageType");
        return std::make_shared<SystemUpdateStrategy>(updateInfo);
    };
}

void MdmEventRelayer::RegisterUnmountExternalStorageDeviceStrategies()
{
    strategyFactories_[ManagedEvent::UNMOUNT_EXTERNAL_STORAGE_DEVICE] =
        [](const EdmEventData &data) -> std::shared_ptr<ICallbackStrategy> {
        return std::make_shared<UnmountExternalStorageDeviceStrategy>(data.externalStorageDeviceInfo);
    };
}

void MdmEventRelayer::RegisterUsbDeviceAddedStrategies()
{
    strategyFactories_[ManagedEvent::USB_DEVICE_ADDED] =
        [](const EdmEventData &data) -> std::shared_ptr<ICallbackStrategy> {
        return std::make_shared<UsbDeviceAddedStrategy>(data.usbDeviceInfo);
    };
}

void MdmEventRelayer::RegisterPasswordFailedStrategies()
{
    strategyFactories_[ManagedEvent::PASSWORD_FAILED] =
        [](const EdmEventData &data) -> std::shared_ptr<ICallbackStrategy> {
        if (data.passwordFailedCount < 0 || data.userId < 0) {
            EDMLOGE("MdmEventRelayer PASSWORD_FAILED invalid count=%{public}d userId=%{public}d",
                data.passwordFailedCount, data.userId);
            return nullptr;
        }
        return std::make_shared<PasswordFailedStrategy>(data.passwordFailedCount, data.userId);
    };
}

void MdmEventRelayer::RegisterNotificationReceivedStrategies()
{
    strategyFactories_[ManagedEvent::NOTIFICATION_RECEIVED] =
        [](const EdmEventData &data) -> std::shared_ptr<ICallbackStrategy> {
        return std::make_shared<NotificationReceivedStrategy>(data.notificationReceivedInfo);
    };
}

void MdmEventRelayer::RegisterSmsReceivedStrategies()
{
    strategyFactories_[ManagedEvent::SMS_RECEIVED] =
        [this](const EdmEventData &data) -> std::shared_ptr<ICallbackStrategy> {
        const auto &want = data.commonEventData.GetWant();
        SmsReceiveInfo smsInfo;
        smsInfo.slotId = want.GetIntParam(SMS_BROADCAST_SLOTID_KEY, -1);
        smsInfo.telephoneNumber = want.GetStringParam(SMS_BROADCAST_ADDRESS_KEY);
        smsInfo.count = want.GetIntParam(SMS_BROADCAST_MSG_COUNT_KEY, 0);
        ParseSmsContent(want, smsInfo.content);
        return std::make_shared<SmsReceivedStrategy>(smsInfo);
    };
}

void MdmEventRelayer::ParseSmsContent(const EventFwk::Want &want, std::string &content)
{
#ifdef SMS_MMS_EDM_ENABLE
    std::vector<std::string> pdus = want.GetStringArrayParam(SMS_BROADCAST_PDU_KEY);
    if (pdus.empty()) {
        EDMLOGW("MdmEventRelayer::ParseSmsContent pdus empty");
        return;
    }
    bool isCdma = want.GetBoolParam(SMS_BROADCAST_SMS_TYPE_KEY, false);
    std::string specification = isCdma ? "3gpp2" : "3gpp";
    std::string messageBody;
    for (const auto &pdu : pdus) {
        if (pdu.empty()) {
            continue;
        }
        EDMLOGI("MdmEventRelayer::ParseSmsContent, PDUS content: %{public}s", pdu.c_str());
        Telephony::ShortMessage message;
        int32_t ret = Singleton<Telephony::SmsServiceManagerClient>::GetInstance().
            CreateMessage(pdu, specification, message);
        if (ret != 0) {
            EDMLOGE("MdmEventRelayer::ParseSmsContent CreateMessage failed ret=%{public}d", ret);
            continue;
        }
        messageBody.append(EdmUtils::Utf16ToUtf8(message.GetVisibleMessageBody()));
    }
    content = messageBody;
#else
    EDMLOGW("MdmEventRelayer::ParseSmsContent sms_mms not enabled");
#endif
}

void MdmEventRelayer::RegisterNetworkInterfaceStateChangedStrategies()
{
    strategyFactories_[ManagedEvent::INTERFACE_STATE_CHANGE] =
        [](const EdmEventData &data) -> std::shared_ptr<ICallbackStrategy> {
        return std::make_shared<NetworkInterfaceStateChangedStrategy>(data.commonEventData.GetData(),
            data.commonEventData.GetCode());
    };
}

void MdmEventRelayer::RegisterStrategyFactories()
{
    RegisterAppLifecycleStrategies();
    RegisterBundleStrategies();
    RegisterAccountStrategies();
    RegisterDeviceStrategies();
    RegisterUnmountExternalStorageDeviceStrategies();
    RegisterUsbDeviceAddedStrategies();
    RegisterPasswordFailedStrategies();
    RegisterNotificationReceivedStrategies();
    RegisterSmsReceivedStrategies();
    RegisterNetworkInterfaceStateChangedStrategies();
}

void MdmEventRelayer::OnAdminSubscribe(const std::string &adminName, int32_t userId, ManagedEvent event)
{
    std::string className;
    auto admin = AdminManager::GetInstance()->GetAdminByPkgName(adminName, userId);
    if (admin != nullptr) {
        className = admin->adminInfo_.className_;
    }

    std::unique_lock<std::shared_mutex> lock(mutex_);
    std::string key = MakeAdminKey(adminName, userId);
    if (adminSubscriptionHandles_.count(key) && adminSubscriptionHandles_[key].count(event)) {
        EDMLOGI("MdmEventRelayer::OnAdminSubscribe already subscribed admin=%{public}s event=%{public}u",
            adminName.c_str(), static_cast<uint32_t>(event));
        return;
    }

    auto it = strategyFactories_.find(event);
    if (it == strategyFactories_.end()) {
        EDMLOGE("MdmEventRelayer::OnAdminSubscribe no strategy factory for event=%{public}u",
            static_cast<uint32_t>(event));
        return;
    }

    auto &factory = it->second;
    auto callback = [factory, adminName, className, userId](const EdmEventData &data) {
        int32_t effectiveUserId = userId;
        auto admin = AdminManager::GetInstance()->GetAdminByPkgName(adminName, userId);
        if (admin != nullptr && admin->adminInfo_.runningMode_ == RunningMode::MULTI_USER) {
            EdmOsAccountManagerImpl osAccountMgr;
            int32_t currentUserId = osAccountMgr.GetCurrentUserId();
            if (currentUserId >= 0) {
                effectiveUserId = currentUserId;
            }
        }
        auto strategy = factory(data);
        if (strategy != nullptr) {
            DelayedSingleton<EnterpriseConnManager>::GetInstance()->ExecuteCallback(
                adminName, className, effectiveUserId, strategy);
        }
    };

    auto handle = EventSubscriptionManager::GetInstance().Subscribe(
        key, SubscriberType::MDM_RELAY, EventId{static_cast<uint32_t>(event)}, callback);
    if (handle == nullptr) {
        EDMLOGI("MdmEventRelayer::OnAdminSubscribe Subscribe failed admin=%{public}s event=%{public}u",
            adminName.c_str(), static_cast<uint32_t>(event));
        return;
    }

    adminSubscriptionHandles_[key][event] = handle;
    EDMLOGI("MdmEventRelayer::OnAdminSubscribe success admin=%{public}s event=%{public}u",
        adminName.c_str(), static_cast<uint32_t>(event));
}

void MdmEventRelayer::OnAdminUnsubscribe(const std::string &adminName, int32_t userId, ManagedEvent event)
{
    std::shared_ptr<SubscriptionHandle> handle;
    {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        std::string key = MakeAdminKey(adminName, userId);
        auto adminIt = adminSubscriptionHandles_.find(key);
        if (adminIt == adminSubscriptionHandles_.end()) {
            return;
        }
        auto eventIt = adminIt->second.find(event);
        if (eventIt == adminIt->second.end()) {
            return;
        }
        handle = std::move(eventIt->second);
        adminIt->second.erase(eventIt);
        if (adminIt->second.empty()) {
            adminSubscriptionHandles_.erase(adminIt);
        }
    }
    EDMLOGI("MdmEventRelayer::OnAdminUnsubscribe success admin=%{public}s event=%{public}u",
        adminName.c_str(), static_cast<uint32_t>(event));
}

void MdmEventRelayer::OnAdminRemoved(const std::string &adminName, int32_t userId)
{
    std::unordered_map<ManagedEvent, std::shared_ptr<SubscriptionHandle>> handles;
    {
        std::unique_lock<std::shared_mutex> lock(mutex_);
        std::string key = MakeAdminKey(adminName, userId);
        auto adminIt = adminSubscriptionHandles_.find(key);
        if (adminIt == adminSubscriptionHandles_.end()) {
            return;
        }
        handles = std::move(adminIt->second);
        adminSubscriptionHandles_.erase(adminIt);
    }
    EDMLOGI("MdmEventRelayer::OnAdminRemoved success admin=%{public}s eventCount=%{public}zu",
        adminName.c_str(), handles.size());
}

void MdmEventRelayer::RestoreAdminSubscriptions()
{
    RestoreSubscriptions(false);
}

void MdmEventRelayer::RestoreAppLifecycleSubscriptions()
{
    RestoreSubscriptions(true);
}

void MdmEventRelayer::RestoreAdminEvents(const std::string &adminName, int32_t userId, bool appLifecycleOnly)
{
    std::shared_ptr<Admin> admin = AdminManager::GetInstance()->GetAdminByPkgName(adminName, userId);
    if (admin == nullptr) {
        return;
    }
    for (auto event : admin->adminInfo_.managedEvents_) {
        bool isAppLifecycle = (event == ManagedEvent::APP_START || event == ManagedEvent::APP_STOP);
        if (isAppLifecycle != appLifecycleOnly) {
            continue;
        }
        OnAdminSubscribe(adminName, userId, event);
    }
}

void MdmEventRelayer::RestoreSubscriptions(bool appLifecycleOnly)
{
    std::unordered_map<int32_t, std::vector<std::shared_ptr<Admin>>> allAdmins;
    AdminManager::GetInstance()->GetAllAdmins(allAdmins);
    for (auto &[userId, admins] : allAdmins) {
        for (auto &admin : admins) {
            RestoreAdminEvents(admin->adminInfo_.packageName_, userId, appLifecycleOnly);
        }
    }
}

std::string MdmEventRelayer::MakeAdminKey(const std::string &adminName, int32_t userId)
{
    return adminName + "_" + std::to_string(userId);
}
} // namespace EDM
} // namespace OHOS
