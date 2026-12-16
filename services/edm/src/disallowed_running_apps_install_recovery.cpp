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

#include "disallowed_running_apps_install_recovery.h"

#include "edm_log.h"
#include "plugin_manager.h"

namespace OHOS {
namespace EDM {
DisallowedRunningAppsInstallRecovery &DisallowedRunningAppsInstallRecovery::GetInstance()
{
    static DisallowedRunningAppsInstallRecovery instance;
    return instance;
}

DisallowedRunningAppsInstallRecovery::DisallowedRunningAppsInstallRecovery()
{
    worker_ = std::thread([this]() { WorkerLoop(); });
}

DisallowedRunningAppsInstallRecovery::~DisallowedRunningAppsInstallRecovery()
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopped_ = true;
        queue_.clear();
        activeKeys_.clear();
    }
    taskCv_.notify_all();
    idleCv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

void DisallowedRunningAppsInstallRecovery::OnBundleAdded(const std::string &bundleName, int32_t userId)
{
    if (bundleName.empty() || userId < 0) {
        EDMLOGW("DisallowedRunningAppsInstallRecovery skip invalid event, bundleName empty:%{public}d, "
            "userId:%{public}d",
            bundleName.empty() ? 1 : 0, userId);
        return;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_) {
            return;
        }
        TaskKey key{userId, bundleName};
        if (activeKeys_.find(key) != activeKeys_.end()) {
            EDMLOGI("DisallowedRunningAppsInstallRecovery merge duplicate event, bundleName=%{public}s, "
                "userId=%{public}d",
                bundleName.c_str(), userId);
            return;
        }
        activeKeys_.insert(key);
        queue_.push_back(Task{userId, bundleName});
    }
    taskCv_.notify_one();
}

void DisallowedRunningAppsInstallRecovery::WaitUntilIdle()
{
    std::unique_lock<std::mutex> lock(mutex_);
    idleCv_.wait(lock, [this]() { return stopped_ || (queue_.empty() && !processing_); });
}

void DisallowedRunningAppsInstallRecovery::WorkerLoop()
{
    while (true) {
        Task task{0, ""};
        {
            std::unique_lock<std::mutex> lock(mutex_);
            taskCv_.wait(lock, [this]() { return stopped_ || !queue_.empty(); });
            if (stopped_) {
                return;
            }
            task = queue_.front();
            queue_.pop_front();
            processing_ = true;
        }

        ProcessTask(task);

        {
            std::lock_guard<std::mutex> lock(mutex_);
            activeKeys_.erase(TaskKey{task.userId, task.bundleName});
            processing_ = false;
            idleCv_.notify_all();
        }
    }
}

void DisallowedRunningAppsInstallRecovery::ProcessTask(const Task &task)
{
    EDMLOGI("DisallowedRunningAppsInstallRecovery replay bundles for installed app, bundleName=%{public}s, "
        "userId=%{public}d",
        task.bundleName.c_str(), task.userId);
    auto pluginManager = PluginManager::GetInstance();
    if (pluginManager == nullptr) {
        EDMLOGE("DisallowedRunningAppsInstallRecovery get PluginManager failed");
        return;
    }
    pluginManager->ReplayDisallowedRunningAppsOnInstall(task.bundleName, task.userId);
}
} // namespace EDM
} // namespace OHOS
