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

#include <algorithm>
#include <vector>

#include "array_string_serializer.h"
#include "bundle_constants.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "event_subscription_manager.h"
#include "func_code.h"
#include "handle_policy_data.h"
#include "managed_event.h"
#include "message_parcel.h"
#include "plugin_manager.h"
#include "policy_manager.h"

namespace OHOS {
namespace EDM {
namespace {
constexpr const char *RECOVERY_THREAD_NAME = "edmRunningAppsRecovery";
constexpr const char *SUBSCRIBER_ID = "DISALLOWED_RUNNING_APPS_RECOVERY";
constexpr const char *WANT_BUNDLE_NAME = "bundleName";

bool PolicyDataContainsBundle(const std::string &policyData, const std::string &bundleName)
{
    if (policyData.empty()) {
        return false;
    }
    std::vector<std::string> apps;
    if (!ArrayStringSerializer::GetInstance()->Deserialize(policyData, apps)) {
        return false;
    }
    return std::find(apps.begin(), apps.end(), bundleName) != apps.end();
}

bool MergedPolicyMatches(PolicyManager &policyMgr, const std::string &policyName,
    const std::string &expectedMergedPolicy, int32_t userId)
{
    std::string currentMergedPolicy;
    ErrCode ret = policyMgr.GetPolicy("", policyName, currentMergedPolicy, userId);
    if (expectedMergedPolicy.empty()) {
        return ret == ERR_EDM_POLICY_NOT_FIND || (SUCCEEDED(ret) && currentMergedPolicy.empty());
    }
    return SUCCEEDED(ret) && currentMergedPolicy == expectedMergedPolicy;
}

struct PolicyUpdate {
    std::string adminName;
    std::string policyValue;
};

struct PolicyCleanupContext {
    const std::string &policyName;
    const std::string &bundleName;
    int32_t userId;
};

struct PolicyCleanupPlan {
    std::vector<PolicyUpdate> updates;
    std::string mergedPolicy;
};

void CleanStaleMergedPolicy(PolicyManager &policyMgr, const PolicyCleanupContext &ctx)
{
    std::string mergedPolicy;
    if (FAILED(policyMgr.GetPolicy("", ctx.policyName, mergedPolicy, ctx.userId)) ||
        !PolicyDataContainsBundle(mergedPolicy, ctx.bundleName)) {
        EDMLOGI("CleanPolicyOnReplayFailed: no admin or merged policy contains bundle, "
            "bundle=%{public}s, policy=%{public}s, userId=%{public}d",
            ctx.bundleName.c_str(), ctx.policyName.c_str(), ctx.userId);
        return;
    }
    ErrCode ret = policyMgr.SetPolicy("", ctx.policyName, "", "", ctx.userId);
    if (FAILED(ret)) {
        EDMLOGE("CleanPolicyOnReplayFailed: clear merged policy failed, policy=%{public}s, "
            "bundle=%{public}s, userId=%{public}d, ret=%{public}d",
            ctx.policyName.c_str(), ctx.bundleName.c_str(), ctx.userId, ret);
        return;
    }
    EDMLOGI("CleanPolicyOnReplayFailed: cleared stale merged policy, policy=%{public}s, "
        "bundle=%{public}s, userId=%{public}d",
        ctx.policyName.c_str(), ctx.bundleName.c_str(), ctx.userId);
}

bool BuildPolicyCleanupUpdates(const AdminValueItemsMap &adminValues, const PolicyCleanupContext &ctx,
    PolicyCleanupPlan &plan)
{
    auto serializer = ArrayStringSerializer::GetInstance();
    std::set<std::string> mergedApps;
    for (const auto &entry : adminValues) {
        std::vector<std::string> apps;
        if (!serializer->Deserialize(entry.second, apps)) {
            EDMLOGE("CleanPolicyOnReplayFailed: deserialize admin policy failed, admin=%{public}s, "
                "policy=%{public}s, userId=%{public}d",
                entry.first.c_str(), ctx.policyName.c_str(), ctx.userId);
            return false;
        }
        auto removeIt = std::remove(apps.begin(), apps.end(), ctx.bundleName);
        if (removeIt != apps.end()) {
            apps.erase(removeIt, apps.end());
            std::string newPolicyValue;
            if (!serializer->Serialize(apps, newPolicyValue)) {
                EDMLOGE("CleanPolicyOnReplayFailed: serialize admin policy failed, admin=%{public}s, "
                    "policy=%{public}s, userId=%{public}d",
                    entry.first.c_str(), ctx.policyName.c_str(), ctx.userId);
                return false;
            }
            plan.updates.push_back(PolicyUpdate{entry.first, newPolicyValue});
        }
        mergedApps.insert(apps.begin(), apps.end());
    }
    std::sort(plan.updates.begin(), plan.updates.end(),
        [](const PolicyUpdate &lhs, const PolicyUpdate &rhs) { return lhs.adminName < rhs.adminName; });
    std::vector<std::string> mergedList(mergedApps.begin(), mergedApps.end());
    if (!serializer->Serialize(mergedList, plan.mergedPolicy)) {
        EDMLOGE("CleanPolicyOnReplayFailed: serialize merged policy failed, policy=%{public}s, userId=%{public}d",
            ctx.policyName.c_str(), ctx.userId);
        return false;
    }
    return true;
}

void SyncMergedPolicyWithoutUpdates(PolicyManager &policyMgr, const PolicyCleanupContext &ctx,
    const std::string &mergedPolicy)
{
    std::string currentMerged;
    if (SUCCEEDED(policyMgr.GetPolicy("", ctx.policyName, currentMerged, ctx.userId)) &&
        currentMerged == mergedPolicy) {
        EDMLOGI("CleanPolicyOnReplayFailed: no admin policy contains bundle, merged policy unchanged, "
            "bundle=%{public}s, policy=%{public}s, userId=%{public}d",
            ctx.bundleName.c_str(), ctx.policyName.c_str(), ctx.userId);
        return;
    }
    ErrCode ret = policyMgr.SetPolicy("", ctx.policyName, "", mergedPolicy, ctx.userId);
    if (FAILED(ret)) {
        EDMLOGE("CleanPolicyOnReplayFailed: update merged policy failed, policy=%{public}s, "
            "bundle=%{public}s, userId=%{public}d, ret=%{public}d",
            ctx.policyName.c_str(), ctx.bundleName.c_str(), ctx.userId, ret);
        return;
    }
    EDMLOGI("CleanPolicyOnReplayFailed: synced merged policy without bundle, bundle=%{public}s, "
        "policy=%{public}s, userId=%{public}d",
        ctx.bundleName.c_str(), ctx.policyName.c_str(), ctx.userId);
}

void ApplyPolicyCleanupUpdates(PolicyManager &policyMgr, const PolicyCleanupContext &ctx,
    const PolicyCleanupPlan &plan)
{
    for (const auto &update : plan.updates) {
        ErrCode ret = policyMgr.SetPolicy(update.adminName, ctx.policyName, update.policyValue,
            plan.mergedPolicy, ctx.userId);
        if (FAILED(ret)) {
            EDMLOGE("CleanPolicyOnReplayFailed: update policy failed, admin=%{public}s, "
                "policy=%{public}s, bundle=%{public}s, userId=%{public}d, ret=%{public}d",
                update.adminName.c_str(), ctx.policyName.c_str(), ctx.bundleName.c_str(), ctx.userId, ret);
            return;
        }
        if (!MergedPolicyMatches(policyMgr, ctx.policyName, plan.mergedPolicy, ctx.userId)) {
            EDMLOGE("CleanPolicyOnReplayFailed: merged policy sync verify failed, admin=%{public}s, "
                "policy=%{public}s, bundle=%{public}s, userId=%{public}d",
                update.adminName.c_str(), ctx.policyName.c_str(), ctx.bundleName.c_str(), ctx.userId);
            return;
        }
        EDMLOGI("CleanPolicyOnReplayFailed: removed bundle from admin policy, admin=%{public}s, "
            "policy=%{public}s, bundle=%{public}s, userId=%{public}d",
            update.adminName.c_str(), ctx.policyName.c_str(), ctx.bundleName.c_str(), ctx.userId);
    }
}
} // namespace

DisallowedRunningAppsInstallRecovery &DisallowedRunningAppsInstallRecovery::GetInstance()
{
    static DisallowedRunningAppsInstallRecovery instance;
    return instance;
}

DisallowedRunningAppsInstallRecovery::~DisallowedRunningAppsInstallRecovery()
{
    Stop();
}

void DisallowedRunningAppsInstallRecovery::Start(OsAccountMgrProvider osAccountMgrProvider)
{
    std::shared_ptr<SubscriptionHandle> oldHandle;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        oldHandle = std::move(subscriptionHandle_);
        osAccountMgrProvider_ = std::move(osAccountMgrProvider);
        stopped_ = false;
    }
    oldHandle.reset();

    auto handle = EventSubscriptionManager::GetInstance().Subscribe(
        SUBSCRIBER_ID, SubscriberType::SA_CORE,
        EventId{static_cast<uint32_t>(ManagedEvent::BUNDLE_ADDED)},
        [this](const EdmEventData &data) { OnBundleAddedEvent(data.commonEventData); });

    std::shared_ptr<SubscriptionHandle> discardHandle;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_) {
            discardHandle = std::move(handle);
        } else {
            subscriptionHandle_ = std::move(handle);
        }
    }
    discardHandle.reset();
}

void DisallowedRunningAppsInstallRecovery::Stop()
{
    std::shared_ptr<SubscriptionHandle> handleToRelease;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopped_ = true;
        handleToRelease = std::move(subscriptionHandle_);
        osAccountMgrProvider_ = nullptr;
    }
    handleToRelease.reset();

    std::shared_ptr<AppExecFwk::EventHandler> handlerToRelease;
    {
        std::unique_lock<std::mutex> lock(mutex_);
        idleCv_.wait(lock, [this]() { return pendingTasks_ == 0; });
        activeKeys_.clear();
        handlerToRelease = std::move(eventHandler_);
    }
    handlerToRelease.reset();
}

void DisallowedRunningAppsInstallRecovery::SetOsAccountMgrProvider(OsAccountMgrProvider osAccountMgrProvider)
{
    std::lock_guard<std::mutex> lock(mutex_);
    osAccountMgrProvider_ = std::move(osAccountMgrProvider);
    stopped_ = false;
}

std::shared_ptr<AppExecFwk::EventHandler> DisallowedRunningAppsInstallRecovery::GetOrCreateEventHandlerLocked()
{
    if (eventHandler_ == nullptr) {
        auto runner = AppExecFwk::EventRunner::Create(RECOVERY_THREAD_NAME);
        if (runner == nullptr) {
            EDMLOGE("DisallowedRunningAppsInstallRecovery create event runner failed");
            return nullptr;
        }
        eventHandler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    }
    return eventHandler_;
}

void DisallowedRunningAppsInstallRecovery::OnBundleAddedEvent(const EventFwk::CommonEventData &data)
{
    const AAFwk::Want &want = data.GetWant();
    std::string bundleName = want.GetElement().GetBundleName();
    if (bundleName.empty()) {
        bundleName = want.GetStringParam(WANT_BUNDLE_NAME);
    }
    int32_t userId = want.GetIntParam(AppExecFwk::Constants::USER_ID, AppExecFwk::Constants::INVALID_USERID);
    int32_t appIndex = want.GetIntParam(AppExecFwk::Constants::APP_INDEX,
        AppExecFwk::Constants::DEFAULT_APP_INDEX);
    if (bundleName.empty() || userId == AppExecFwk::Constants::INVALID_USERID || userId < 0) {
        EDMLOGW("DisallowedRunningAppsInstallRecovery skip invalid event, bundleName empty:%{public}d, "
            "userId:%{public}d",
            bundleName.empty() ? 1 : 0, userId);
        return;
    }

    OsAccountMgrProvider provider;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopped_) {
            return;
        }
        provider = osAccountMgrProvider_;
    }
    auto osAccountMgr = provider ? provider() : nullptr;
    if (osAccountMgr == nullptr) {
        EDMLOGE("DisallowedRunningAppsInstallRecovery osAccountMgr is null");
        return;
    }
    bool isUserExist = false;
    ErrCode ret = osAccountMgr->IsOsAccountExists(userId, isUserExist);
    if (FAILED(ret) || !isUserExist) {
        EDMLOGW("DisallowedRunningAppsInstallRecovery skip nonexistent account, userId=%{public}d, ret=%{public}d, "
            "exist=%{public}d",
            userId, ret, isUserExist ? 1 : 0);
        return;
    }
    EDMLOGI("DisallowedRunningAppsInstallRecovery enqueue, bundleName=%{public}s, userId=%{public}d, "
        "appIndex=%{public}d",
        bundleName.c_str(), userId, appIndex);
    OnBundleAdded(bundleName, userId);
}

void DisallowedRunningAppsInstallRecovery::OnBundleAdded(const std::string &bundleName, int32_t userId)
{
    if (bundleName.empty() || userId < 0) {
        EDMLOGW("DisallowedRunningAppsInstallRecovery skip invalid event, bundleName empty:%{public}d, "
            "userId:%{public}d",
            bundleName.empty() ? 1 : 0, userId);
        return;
    }
    std::shared_ptr<AppExecFwk::EventHandler> handler;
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
        handler = GetOrCreateEventHandlerLocked();
        if (handler == nullptr) {
            return;
        }
        activeKeys_.insert(key);
        ++pendingTasks_;
    }

    bool posted = handler->PostTask([this, bundleName, userId]() { ExecuteTask(bundleName, userId); });
    if (!posted) {
        EDMLOGE("DisallowedRunningAppsInstallRecovery post task failed, bundleName=%{public}s, userId=%{public}d",
            bundleName.c_str(), userId);
        std::lock_guard<std::mutex> lock(mutex_);
        activeKeys_.erase(TaskKey{userId, bundleName});
        if (pendingTasks_ > 0) {
            --pendingTasks_;
        }
        if (pendingTasks_ == 0) {
            idleCv_.notify_all();
        }
    }
}

void DisallowedRunningAppsInstallRecovery::WaitUntilIdle()
{
    std::unique_lock<std::mutex> lock(mutex_);
    idleCv_.wait(lock, [this]() { return pendingTasks_ == 0; });
}

void DisallowedRunningAppsInstallRecovery::ExecuteTask(const std::string &bundleName, int32_t userId)
{
    bool shouldRun = true;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        shouldRun = !stopped_;
    }
    if (shouldRun) {
        EDMLOGI("DisallowedRunningAppsInstallRecovery replay bundles for installed app, bundleName=%{public}s, "
            "userId=%{public}d",
            bundleName.c_str(), userId);
        ReplayOnInstall(bundleName, userId);
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        activeKeys_.erase(TaskKey{userId, bundleName});
        if (pendingTasks_ > 0) {
            --pendingTasks_;
        }
        if (pendingTasks_ == 0) {
            idleCv_.notify_all();
        }
    }
}

ErrCode DisallowedRunningAppsInstallRecovery::ReplayOnInstall(const std::string &bundleName, int32_t userId)
{
    if (bundleName.empty() || userId < 0) {
        EDMLOGW("ReplayOnInstall: invalid param, bundle empty:%{public}d, userId:%{public}d",
            bundleName.empty() ? 1 : 0, userId);
        return ERR_EDM_HANDLE_POLICY_FAILED;
    }
    auto pluginManager = PluginManager::GetInstance();
    if (pluginManager == nullptr) {
        EDMLOGE("ReplayOnInstall: get PluginManager failed");
        return ERR_EDM_HANDLE_POLICY_FAILED;
    }
    uint32_t funcCode = POLICY_FUNC_CODE(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::DISALLOWED_RUNNING_APPS);
    return pluginManager->ExecuteWithPolicyLock(funcCode,
        [this, funcCode, &bundleName, userId](const std::shared_ptr<IPlugin> &plugin) -> ErrCode {
            return ReplayLocked(plugin, funcCode, bundleName, userId);
        });
}

ErrCode DisallowedRunningAppsInstallRecovery::ReplayLocked(const std::shared_ptr<IPlugin> &plugin,
    uint32_t funcCode, const std::string &bundleName, int32_t userId)
{
    std::string policyName = plugin->GetPolicyName();
    auto policyMgr = PolicyManager::GetInstance();
    if (policyMgr == nullptr) {
        EDMLOGE("ReplayOnInstall: policy manager is null");
        return ERR_EDM_HANDLE_POLICY_FAILED;
    }
    std::string mergedPolicy;
    ErrCode getRet = policyMgr->GetPolicy("", policyName, mergedPolicy, userId);
    if (FAILED(getRet) || !PolicyDataContainsBundle(mergedPolicy, bundleName)) {
        EDMLOGI("ReplayOnInstall: bundle not in merged policy, skip. bundle=%{public}s, userId=%{public}d, "
            "ret=%{public}d",
            bundleName.c_str(), userId, getRet);
        return ERR_OK;
    }
    auto strategy = plugin->GetExecuteStrategy();
    if (strategy == nullptr) {
        EDMLOGE("ReplayOnInstall: execute strategy is null, funcCode=%{public}u", funcCode);
        CleanPolicyOnReplayFailed(policyName, bundleName, userId);
        return ERR_EDM_HANDLE_POLICY_FAILED;
    }
    MessageParcel data;
    MessageParcel reply;
    if (!data.WriteStringVector(std::vector<std::string>{bundleName})) {
        EDMLOGE("ReplayOnInstall: write parcel failed, bundle=%{public}s", bundleName.c_str());
        CleanPolicyOnReplayFailed(policyName, bundleName, userId);
        return ERR_EDM_OPERATE_PARCEL;
    }
    HandlePolicyData handlePolicyData{"", "", false, ""};
    ErrCode ret = strategy->OnSetExecute(funcCode, data, reply, handlePolicyData, userId);
    bool resultContainsBundle = PolicyDataContainsBundle(handlePolicyData.policyData, bundleName) ||
        PolicyDataContainsBundle(handlePolicyData.mergePolicyData, bundleName);
    if (SUCCEEDED(ret) && resultContainsBundle) {
        EDMLOGI("ReplayOnInstall: replay success. bundle=%{public}s, userId=%{public}d",
            bundleName.c_str(), userId);
        return ERR_OK;
    }
    EDMLOGW("ReplayOnInstall: replay failed, start cleanup. bundle=%{public}s, userId=%{public}d, "
        "ret=%{public}d, contains=%{public}d",
        bundleName.c_str(), userId, ret, resultContainsBundle ? 1 : 0);
    CleanPolicyOnReplayFailed(policyName, bundleName, userId);
    return FAILED(ret) ? ret : ERR_EDM_HANDLE_POLICY_FAILED;
}

void DisallowedRunningAppsInstallRecovery::CleanPolicyOnReplayFailed(const std::string &policyName,
    const std::string &bundleName, int32_t userId)
{
    auto policyMgr = PolicyManager::GetInstance();
    if (policyMgr == nullptr) {
        EDMLOGE("CleanPolicyOnReplayFailed: policy manager is null");
        return;
    }
    AdminValueItemsMap adminValues;
    ErrCode getRet = policyMgr->GetAdminByPolicyName(policyName, adminValues, userId);
    if (FAILED(getRet) && getRet != ERR_EDM_POLICY_NOT_FOUND) {
        EDMLOGE("CleanPolicyOnReplayFailed: get admin policy failed, policy=%{public}s, "
            "userId=%{public}d, ret=%{public}d",
            policyName.c_str(), userId, getRet);
        return;
    }
    PolicyCleanupContext ctx{policyName, bundleName, userId};
    if (adminValues.empty()) {
        CleanStaleMergedPolicy(*policyMgr, ctx);
        return;
    }
    PolicyCleanupPlan plan;
    if (!BuildPolicyCleanupUpdates(adminValues, ctx, plan)) {
        return;
    }
    if (plan.updates.empty()) {
        SyncMergedPolicyWithoutUpdates(*policyMgr, ctx, plan.mergedPolicy);
        return;
    }
    ApplyPolicyCleanupUpdates(*policyMgr, ctx, plan);
}
} // namespace EDM
} // namespace OHOS
