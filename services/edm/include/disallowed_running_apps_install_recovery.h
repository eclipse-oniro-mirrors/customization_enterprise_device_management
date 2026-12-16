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
#include <deque>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>

namespace OHOS {
namespace EDM {
class DisallowedRunningAppsInstallRecovery {
public:
    static DisallowedRunningAppsInstallRecovery &GetInstance();

    void OnBundleAdded(const std::string &bundleName, int32_t userId);
    void WaitUntilIdle();

private:
    using TaskKey = std::pair<int32_t, std::string>;
    struct Task {
        int32_t userId;
        std::string bundleName;
    };

    DisallowedRunningAppsInstallRecovery();
    ~DisallowedRunningAppsInstallRecovery();
    DisallowedRunningAppsInstallRecovery(const DisallowedRunningAppsInstallRecovery &) = delete;
    DisallowedRunningAppsInstallRecovery &operator=(const DisallowedRunningAppsInstallRecovery &) = delete;

    void WorkerLoop();
    void ProcessTask(const Task &task);

    std::thread worker_;
    std::mutex mutex_;
    std::condition_variable taskCv_;
    std::condition_variable idleCv_;
    std::deque<Task> queue_;
    std::set<TaskKey> activeKeys_;
    bool processing_ = false;
    bool stopped_ = false;
};
} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_INCLUDE_EDM_DISALLOWED_RUNNING_APPS_INSTALL_RECOVERY_H
