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

#ifndef SERVICES_EDM_INCLUDE_EDM_DISALLOWED_RUNNING_APPS_INSTALL_RECOVERY_H
#define SERVICES_EDM_INCLUDE_EDM_DISALLOWED_RUNNING_APPS_INSTALL_RECOVERY_H

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>

#include "common_event_data.h"
#include "edm_errors.h"
#include "event_handler.h"
#include "event_runner.h"
#include "iedm_os_account_manager.h"
#include "subscription_handle.h"

namespace OHOS {
namespace EDM {
class IPlugin;

class DisallowedRunningAppsInstallRecovery {
public:
    using OsAccountMgrProvider = std::function<std::shared_ptr<IEdmOsAccountManager>()>;

    static DisallowedRunningAppsInstallRecovery &GetInstance();

    void Start(OsAccountMgrProvider osAccountMgrProvider);
    void Stop();
    void SetOsAccountMgrProvider(OsAccountMgrProvider osAccountMgrProvider);
    void OnBundleAddedEvent(const EventFwk::CommonEventData &data);
    void OnBundleAdded(const std::string &bundleName, int32_t userId);
    ErrCode ReplayOnInstall(const std::string &bundleName, int32_t userId);
    void WaitUntilIdle();

private:
    using TaskKey = std::pair<int32_t, std::string>;

    DisallowedRunningAppsInstallRecovery() = default;
    ~DisallowedRunningAppsInstallRecovery();
    DisallowedRunningAppsInstallRecovery(const DisallowedRunningAppsInstallRecovery &) = delete;
    DisallowedRunningAppsInstallRecovery &operator=(const DisallowedRunningAppsInstallRecovery &) = delete;

    std::shared_ptr<AppExecFwk::EventHandler> GetOrCreateEventHandlerLocked();
    void ExecuteTask(const std::string &bundleName, int32_t userId);
    ErrCode ReplayLocked(const std::shared_ptr<IPlugin> &plugin, uint32_t funcCode,
        const std::string &bundleName, int32_t userId);
    void CleanPolicyOnReplayFailed(const std::string &policyName, const std::string &bundleName, int32_t userId);

    std::mutex mutex_;
    std::condition_variable idleCv_;
    std::shared_ptr<AppExecFwk::EventHandler> eventHandler_;
    std::shared_ptr<SubscriptionHandle> subscriptionHandle_;
    OsAccountMgrProvider osAccountMgrProvider_;
    std::set<TaskKey> activeKeys_;
    size_t pendingTasks_ = 0;
    bool stopped_ = false;
};
} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_INCLUDE_EDM_DISALLOWED_RUNNING_APPS_INSTALL_RECOVERY_H
