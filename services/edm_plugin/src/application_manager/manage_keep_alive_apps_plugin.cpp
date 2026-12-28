/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "manage_keep_alive_apps_plugin.h"

#include <algorithm>
#include <set>

#include "app_control/app_control_proxy.h"
#include "manage_keep_alive_apps_serializer.h"
#include "bundle_constants.h"
#include "bundle_info.h"
#include "edm_constants.h"
#include "edm_event_data.h"
#include "edm_ipc_interface_code.h"
#include "edm_sys_manager.h"
#include "element_name.h"
#include "func_code_utils.h"
#include "iplugin_event_subscribe_manager.h"
#include "iplugin_manager.h"
#include "ipolicy_manager.h"
#include "managed_event.h"
#include "system_ability_definition.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(std::make_shared<ManageKeepAliveAppsPlugin>());
const ErrCode ERR_TARGET_BUNDLE_NOT_EXIST = 2097241;
const ErrCode ERR_NO_MAIN_ABILITY = 29360135;
const ErrCode ERR_NO_STATUS_BAR_ABILITY = 29360136;
const ErrCode ERR_NOT_ATTACHED_TO_STATUS_BAR = 29360137;
const ErrCode ERR_CAPABILITY_NOT_SUPPORT = 2097230;

ManageKeepAliveAppsPlugin::ManageKeepAliveAppsPlugin()
{
    policyCode_ = EdmInterfaceCode::MANAGE_KEEP_ALIVE_APPS;
    policyName_ = PolicyName::POLICY_MANAGE_KEEP_ALIVE_APPS;
    permissionConfig_.typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION);
    permissionConfig_.apiType = IPlugin::ApiType::PUBLIC;
    needSave_ = true;
    maxListSize_ = EdmConstants::KEEP_ALIVE_APPS_MAX_SIZE;
}

ErrCode ManageKeepAliveAppsPlugin::OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data, MessageParcel &reply,
    HandlePolicyData &policyData, int32_t userId)
{
    EDMLOGI("ManageKeepAliveAppsPlugin OnHandlePolicy.");
    uint32_t typeCode = FUNC_TO_OPERATE(funcCode);
    FuncOperateType type = FuncCodeUtils::ConvertOperateType(typeCode);
    std::vector<std::string> keepAliveApps;
    data.ReadStringVector(&keepAliveApps);
    bool disallowModify = true;
    data.ReadBool(disallowModify);
    bool isUninstall = false;
    data.ReadBool(isUninstall);
    std::vector<ManageKeepAliveAppInfo> currentData;
    ManageKeepAliveAppsSerializer::GetInstance()->Deserialize(policyData.policyData, currentData);
    std::vector<ManageKeepAliveAppInfo> mergeData;
    ManageKeepAliveAppsSerializer::GetInstance()->Deserialize(policyData.mergePolicyData, mergeData);
    std::string mergePolicyStr;
    IPolicyManager::GetInstance()->GetPolicy("", GetPolicyName(), mergePolicyStr, userId);
    std::vector<ManageKeepAliveAppInfo> totalMergePolicyData;
    ManageKeepAliveAppsSerializer::GetInstance()->Deserialize(mergePolicyStr, totalMergePolicyData);
    ManageKeepAliveAppsSerializer::GetInstance()->UpdateByMergePolicy(currentData,
        totalMergePolicyData);
    ErrCode res = EdmReturnErrCode::PARAM_ERROR;
    std::string errMessage;
    if (type == FuncOperateType::SET) {
        res = OnSetPolicy(keepAliveApps, disallowModify, currentData, mergeData, userId);
        GetErrorMessage(res, errMessage);
    } else if (type == FuncOperateType::REMOVE) {
        res = OnRemovePolicy(keepAliveApps, currentData, mergeData, userId, isUninstall);
        GetErrorMessage(res, errMessage);
    }
    if (res != ERR_OK) {
        EDMLOGE("ManageKeepAliveAppsPlugin::OnHandlePolicy handle policy failed, operateType: %{public}u, "
            "ret: %{public}d", typeCode, res);
        reply.WriteInt32(res);
        reply.WriteString(errMessage);
        return res;
    }
    reply.WriteInt32(ERR_OK);
    std::string afterHandle;
    std::string afterMerge;
    ManageKeepAliveAppsSerializer::GetInstance()->Serialize(currentData, afterHandle);
    ManageKeepAliveAppsSerializer::GetInstance()->Serialize(mergeData, afterMerge);
    policyData.isChanged = (policyData.policyData != afterHandle || mergePolicyStr != afterMerge);
    policyData.policyData = afterHandle;
    policyData.mergePolicyData = afterMerge;
    return ERR_OK;
}

ErrCode ManageKeepAliveAppsPlugin::OnSetPolicy(std::vector<std::string> &data, bool disallowModify,
    std::vector<ManageKeepAliveAppInfo> &currentData, std::vector<ManageKeepAliveAppInfo> &mergeData, int32_t userId)
{
    if (data.empty()) {
        EDMLOGW("ManageKeepAliveAppsPlugin OnSetPolicy data is empty.");
        return ERR_OK;
    }
    if (data.size() > maxListSize_) {
        EDMLOGE("ManageKeepAliveAppsPlugin OnSetPolicy input data is too large.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::vector<ManageKeepAliveAppInfo> tmpData;
    for (const auto &item : data) {
        ManageKeepAliveAppInfo appInfo;
        appInfo.SetBundleName(item);
        appInfo.SetDisallowModify(disallowModify);
        tmpData.push_back(appInfo);
    }
    std::vector<ManageKeepAliveAppInfo> addData =
        ManageKeepAliveAppsSerializer::GetInstance()->SetDifferencePolicyData(currentData, tmpData);
    std::vector<ManageKeepAliveAppInfo> afterHandle =
        ManageKeepAliveAppsSerializer::GetInstance()->SetUnionPolicyData(currentData, tmpData);
    std::vector<ManageKeepAliveAppInfo> afterMerge =
        ManageKeepAliveAppsSerializer::GetInstance()->SetUnionPolicyData(mergeData, afterHandle);
    if (afterMerge.size() > maxListSize_) {
        EDMLOGE("ManageKeepAliveAppsPlugin OnSetPolicy merge data is too large.");
        return EdmReturnErrCode::PARAM_ERROR;
    }

    std::vector<std::string> allBundleNames;
    for (const ManageKeepAliveAppInfo &appInfo : tmpData) {
        allBundleNames.push_back(appInfo.GetBundleName());
    }
    std::vector<ManageKeepAliveAppInfo> failedData;
    if (!allBundleNames.empty()) {
        ErrCode ret = SetOtherModulePolicy(allBundleNames, userId, failedData, disallowModify);
        if (FAILED(ret)) {
            return ret;
        }
    }
    if (failedData.empty()) {
        currentData = afterHandle;
        mergeData = afterMerge;
    } else {
        auto addDataSuccessful =
            ManageKeepAliveAppsSerializer::GetInstance()->SetDifferencePolicyData(failedData, addData);
        currentData = ManageKeepAliveAppsSerializer::GetInstance()->SetUnionPolicyData(currentData, addDataSuccessful);
        mergeData = ManageKeepAliveAppsSerializer::GetInstance()->SetUnionPolicyData(mergeData, currentData);
    }
    return ERR_OK;
}

ErrCode ManageKeepAliveAppsPlugin::OnRemovePolicy(std::vector<std::string> &data,
    std::vector<ManageKeepAliveAppInfo> &currentData,
    std::vector<ManageKeepAliveAppInfo> &mergeData, int32_t userId, bool isUninstall)
{
    if (data.empty()) {
        EDMLOGW("ManageKeepAliveAppsPlugin OnRemovePolicy data is empty.");
        return ERR_OK;
    }
    if (data.size() > maxListSize_) {
        EDMLOGE("ManageKeepAliveAppsPlugin OnRemovePolicy input data is too large.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::vector<ManageKeepAliveAppInfo> needRemovePolicy =
        ManageKeepAliveAppsSerializer::GetInstance()->SetIntersectionPolicyData(data, currentData);
    std::vector<ManageKeepAliveAppInfo> needRemoveMergePolicy =
        ManageKeepAliveAppsSerializer::GetInstance()->SetNeedRemoveMergePolicyData(mergeData, needRemovePolicy);

    std::vector<ManageKeepAliveAppInfo> failedData;
    if (!needRemoveMergePolicy.empty() && !isUninstall) {
        ErrCode ret = RemoveOtherModulePolicy(needRemoveMergePolicy, userId, failedData);
        if (FAILED(ret)) {
            return ret;
        }
    }
    if (failedData.empty()) {
        currentData = ManageKeepAliveAppsSerializer::GetInstance()->SetDifferencePolicyData(needRemovePolicy,
            currentData);
    } else {
        auto removeData = ManageKeepAliveAppsSerializer::GetInstance()->SetDifferencePolicyData(failedData,
            needRemovePolicy);
        currentData = ManageKeepAliveAppsSerializer::GetInstance()->SetDifferencePolicyData(removeData,
            currentData);
    }
    mergeData = ManageKeepAliveAppsSerializer::GetInstance()->SetUnionPolicyData(currentData, mergeData);
    return ERR_OK;
}

ErrCode ManageKeepAliveAppsPlugin::SetOtherModulePolicy(const std::vector<std::string> &keepAliveApps,
    int32_t userId, std::vector<ManageKeepAliveAppInfo> &failedData, bool disallowModify)
{
    EDMLOGI("ManageKeepAliveAppsPlugin AddKeepAliveApps");
    auto abilityManager = GetAbilityManager();
    if (!abilityManager) {
        EDMLOGE("ManageKeepAliveAppsPlugin AddKeepAliveApps get abilityManager failed.");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }

    auto appControlProxy = GetAppControlProxy();
    if (!appControlProxy) {
        EDMLOGE("ManageKeepAliveAppsPlugin AddKeepAliveApps appControlProxy failed.");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }

    std::vector<std::string> disallowedRunningBundles;
    bool isAllowRunningRule = false;
    ErrCode ret = appControlProxy->GetAppRunningControlRule(userId, disallowedRunningBundles, isAllowRunningRule);
    if (ret != ERR_OK) {
        EDMLOGE("ManageKeepAliveAppsPlugin AddKeepAliveApps GetAppRunningControlRule failed, ret: %{public}d.", ret);
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }

    bool flag = false;
    int32_t res = ERR_OK;
    for (const auto &bundleName : keepAliveApps) {
        auto it = std::find(disallowedRunningBundles.begin(), disallowedRunningBundles.end(), bundleName);
        if (it != disallowedRunningBundles.end()) {
            EDMLOGE("ManageKeepAliveAppsPlugin AddKeepAliveApps bundleName: %{public}s is disallowed running.",
                bundleName.c_str());
            return EdmReturnErrCode::CONFIGURATION_CONFLICT_FAILED;
        }
        res = abilityManager->SetApplicationKeepAliveByEDM(bundleName, userId, true, !disallowModify);
        if (res != ERR_OK) {
            EDMLOGE("AddKeepAliveApps SetApplicationKeepAliveByEDM err res: %{public}d bundleName: %{public}s ",
                res, bundleName.c_str());
            ManageKeepAliveAppInfo appInfo;
            appInfo.SetBundleName(bundleName);
            appInfo.SetDisallowModify(disallowModify);
            failedData.push_back(appInfo);
            continue;
        }
        flag = true;
    }
    ParseErrCode(res);
    return flag ? ERR_OK : res;
}
ErrCode ManageKeepAliveAppsPlugin::RemoveOtherModulePolicy(const std::vector<ManageKeepAliveAppInfo> &keepAliveApps,
    int32_t userId, std::vector<ManageKeepAliveAppInfo> &failedData)
{
    EDMLOGI("ManageKeepAliveAppsPlugin RemoveKeepAliveApps");
    auto abilityManager = GetAbilityManager();
    if (!abilityManager) {
        EDMLOGE("ManageKeepAliveAppsPlugin RemoveKeepAliveApps get abilityManager failed.");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    bool flag = false;
    int32_t res = ERR_OK;
    for (const ManageKeepAliveAppInfo &bundleName : keepAliveApps) {
        res = abilityManager->SetApplicationKeepAliveByEDM(bundleName.GetBundleName(), userId, false);
        if (res != ERR_OK) {
            EDMLOGE("RemoveKeepAliveApps SetApplicationKeepAliveByEDM err res: %{public}d bundleName: %{public}s ", res,
                bundleName.GetBundleName().c_str());
            failedData.push_back(bundleName);
            continue;
        }
        flag = true;
    }
    ParseErrCode(res);
    return flag ? ERR_OK : res;
}

std::set<std::string> ManageKeepAliveAppsPlugin::QueryAmsKeepAliveBundles(int32_t userId)
{
    std::set<std::string> amsBundles;
    auto abilityManager = GetAbilityManager();
    if (!abilityManager) {
        return amsBundles;
    }
    std::vector<OHOS::AbilityRuntime::KeepAliveInfo> keepAliveList;
    // 0: UNSPECIFIED; 1: THIRD_PARTY; 2: SYSTEM
    ErrCode ret = abilityManager->QueryKeepAliveApplicationsByEDM(0, userId, keepAliveList);
    if (ret != ERR_OK) {
        EDMLOGW("QueryKeepAliveApplicationsByEDM failed, ret: %{public}d", ret);
        return amsBundles;
    }
    for (const auto &info : keepAliveList) {
        amsBundles.insert(info.bundleName);
    }
    return amsBundles;
}

std::vector<std::string> ManageKeepAliveAppsPlugin::GetKeepAliveBundleNames(
    std::string &policyData, int32_t userId)
{
    std::vector<ManageKeepAliveAppInfo> appInfos;
    ManageKeepAliveAppsSerializer::GetInstance()->Deserialize(policyData, appInfos);
    std::set<std::string> amsBundles = QueryAmsKeepAliveBundles(userId);
    std::vector<std::string> policies;
    for (const ManageKeepAliveAppInfo &item : appInfos) {
        if (amsBundles.count(item.GetBundleName()) > 0) {
            policies.push_back(item.GetBundleName());
        }
    }
    return policies;
}

ErrCode ManageKeepAliveAppsPlugin::OnGetPolicy(std::string &policyData, MessageParcel &data, MessageParcel &reply,
    int32_t userId)
{
    EDMLOGI("ManageKeepAliveAppsPlugin OnGetPolicy.");
    std::string type = data.ReadString();
    if (type == EdmConstants::KeepAlive::GET_MANAGE_KEEP_ALIVE_APPS_BUNDLE_NAME) {
        std::vector<std::string> policies = GetKeepAliveBundleNames(policyData, userId);
        reply.WriteInt32(ERR_OK);
        reply.WriteStringVector(policies);
        return ERR_OK;
    }
    if (type == EdmConstants::KeepAlive::GET_MANAGE_KEEP_ALIVE_APP_DISALLOW_MODIFY) {
        std::string bundleName = data.ReadString();
        std::string mergePolicyStr;
        IPolicyManager::GetInstance()->GetPolicy("", GetPolicyName(), mergePolicyStr, userId);
        std::vector<ManageKeepAliveAppInfo> mergePolicyData;
        ManageKeepAliveAppsSerializer::GetInstance()->Deserialize(mergePolicyStr, mergePolicyData);
        for (const ManageKeepAliveAppInfo &item : mergePolicyData) {
            if (item.GetBundleName() == bundleName) {
                reply.WriteInt32(ERR_OK);
                reply.WriteBool(item.GetDisallowModify());
                return ERR_OK;
            }
        }
        reply.WriteInt32(ERR_OK);
        reply.WriteBool(false);
        return ERR_OK;
    }
    EDMLOGE("ManageKeepAliveAppsPlugin::OnGetPolicy type error");
    return EdmReturnErrCode::SYSTEM_ABNORMALLY;
}

ErrCode ManageKeepAliveAppsPlugin::OnAdminRemove(const std::string &adminName, const std::string &currentJsonData,
    const std::string &mergeJsonData, int32_t userId)
{
    EDMLOGI("ManageKeepAliveAppsPlugin OnAdminRemoveDone");
    
    std::vector<ManageKeepAliveAppInfo> currentData;
    ManageKeepAliveAppsSerializer::GetInstance()->Deserialize(currentJsonData, currentData);
    std::vector<ManageKeepAliveAppInfo> mergeData;
    ManageKeepAliveAppsSerializer::GetInstance()->Deserialize(mergeJsonData, mergeData);
    std::vector<ManageKeepAliveAppInfo> needRemoveMergePolicy =
        ManageKeepAliveAppsSerializer::GetInstance()->SetNeedRemoveMergePolicyData(mergeData, currentData);
    std::vector<ManageKeepAliveAppInfo> failedData;
    return RemoveOtherModulePolicy(needRemoveMergePolicy, userId, failedData);
}

ErrCode ManageKeepAliveAppsPlugin::GetOthersMergePolicyData(const std::string &adminName, int32_t userId,
    std::string &othersMergePolicyData)
{
    std::unordered_map<std::string, std::string> adminValues;
    IPolicyManager::GetInstance()->GetAdminByPolicyName(GetPolicyName(), adminValues, userId);
    EDMLOGI("ManageKeepAliveAppsPlugin::GetOthersMergePolicyData %{public}s value size %{public}d.",
        GetPolicyName().c_str(), (uint32_t)adminValues.size());
    if (adminValues.empty()) {
        return ERR_OK;
    }
    auto entry = adminValues.find(adminName);
    if (entry != adminValues.end()) {
        adminValues.erase(entry);
    }
    if (adminValues.empty()) {
        return ERR_OK;
    }
    auto serializer = ManageKeepAliveAppsSerializer::GetInstance();
    std::vector<std::vector<ManageKeepAliveAppInfo>> data;
    for (const auto &item : adminValues) {
        std::vector<ManageKeepAliveAppInfo> dataItem;
        if (!item.second.empty()) {
            if (!serializer->Deserialize(item.second, dataItem)) {
                EDMLOGE("ManageKeepAliveAppsPlugin::GetOthersMergePolicyData deserialize policy data failed.");
                return ERR_EDM_OPERATE_JSON;
            }
            data.push_back(dataItem);
        }
    }
    std::vector<ManageKeepAliveAppInfo> result;
    if (!serializer->MergePolicy(data, result)) {
        EDMLOGE("ManageKeepAliveAppsPlugin::GetOthersMergePolicyData merge policy failed.");
        return ERR_EDM_OPERATE_JSON;
    }

    std::string mergePolicyStr;
    IPolicyManager::GetInstance()->GetPolicy("", GetPolicyName(), mergePolicyStr, userId);
    std::vector<ManageKeepAliveAppInfo> mergePolicyData;
    if (!serializer->Deserialize(mergePolicyStr, mergePolicyData)) {
        EDMLOGE("ManageKeepAliveAppsPlugin::GetOthersMergePolicyData deserialize merge policy failed.");
        return ERR_EDM_OPERATE_JSON;
    }

    if (!serializer->UpdateByMergePolicy(result, mergePolicyData)) {
        EDMLOGE("ManageKeepAliveAppsPlugin::GetOthersMergePolicyData update by merge policy failed.");
        return ERR_EDM_OPERATE_JSON;
    }

    if (!serializer->Serialize(result, othersMergePolicyData)) {
        EDMLOGE("ManageKeepAliveAppsPlugin::GetOthersMergePolicyData serialize policy failed.");
        return ERR_EDM_OPERATE_JSON;
    }

    return ERR_OK;
}

void ManageKeepAliveAppsPlugin::ParseErrCode(ErrCode &res)
{
    if (res == ERR_CAPABILITY_NOT_SUPPORT) {
        res = EdmReturnErrCode::INTERFACE_UNSUPPORTED;
        return;
    }
    if (res != ERR_TARGET_BUNDLE_NOT_EXIST && res != ERR_NO_MAIN_ABILITY && res != ERR_NO_STATUS_BAR_ABILITY &&
        res != ERR_NOT_ATTACHED_TO_STATUS_BAR) {
        res = EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
}

void ManageKeepAliveAppsPlugin::GetErrorMessage(ErrCode &errCode, std::string &errMessage)
{
    switch (errCode) {
        case ERR_TARGET_BUNDLE_NOT_EXIST:
            errCode = EdmReturnErrCode::ADD_KEEP_ALIVE_APP_FAILED;
            errMessage = "Application is not installed.";
            break;
        case ERR_NO_MAIN_ABILITY:
            errCode = EdmReturnErrCode::ADD_KEEP_ALIVE_APP_FAILED;
            errMessage = "Application does not have mainability.";
            break;
        case ERR_NO_STATUS_BAR_ABILITY:
            errCode = EdmReturnErrCode::ADD_KEEP_ALIVE_APP_FAILED;
            errMessage = "Application does not have status bar ability.";
            break;
        case ERR_NOT_ATTACHED_TO_STATUS_BAR:
            errCode = EdmReturnErrCode::ADD_KEEP_ALIVE_APP_FAILED;
            errMessage = "Application does not attach to status bar.";
            break;
        default:
            break;
    }
}

sptr<AAFwk::IAbilityManager> ManageKeepAliveAppsPlugin::GetAbilityManager()
{
    auto abilityObject = EdmSysManager::GetRemoteObjectOfSystemAbility(OHOS::ABILITY_MGR_SERVICE_ID);
    return iface_cast<AAFwk::IAbilityManager>(abilityObject);
}

sptr<AppExecFwk::IAppControlMgr> ManageKeepAliveAppsPlugin::GetAppControlProxy()
{
    auto remoteObject = EdmSysManager::GetRemoteObjectOfSystemAbility(OHOS::BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<AppExecFwk::IBundleMgr> proxy = iface_cast<AppExecFwk::IBundleMgr>(remoteObject);
    if (!proxy) {
        EDMLOGE("ManageKeepAliveAppsPlugin GetAppControlProxy failed.");
        return nullptr;
    }
    return proxy->GetAppControlProxy();
}

// LCOV_EXCL_START
bool ManageKeepAliveAppsPlugin::SubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("ManageKeepAliveAppsPlugin SubscribeEvent manager is nullptr");
        return false;
    }
    return manager->SubscribeEvent(PolicyName::POLICY_MANAGE_KEEP_ALIVE_APPS,
        static_cast<uint32_t>(ManagedEvent::BUNDLE_REMOVED),
        EdmInterfaceCode::MANAGE_KEEP_ALIVE_APPS, true, true);
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
bool ManageKeepAliveAppsPlugin::UnsubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("ManageKeepAliveAppsPlugin UnsubscribeEvent manager is nullptr");
        return false;
    }
    manager->UnsubscribeEvent(PolicyName::POLICY_MANAGE_KEEP_ALIVE_APPS,
        static_cast<uint32_t>(ManagedEvent::BUNDLE_REMOVED));
    return true;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void ManageKeepAliveAppsPlugin::OnPluginEvent(const std::string &adminName, HandlePolicyData &policyData,
    const EdmEventData &data, int32_t userId)
{
    auto want = data.commonEventData.GetWant();
    std::string bundleName = want.GetElement().GetBundleName();

    auto serializer = ManageKeepAliveAppsSerializer::GetInstance();
    std::vector<ManageKeepAliveAppInfo> adminData;
    serializer->Deserialize(policyData.policyData, adminData);
    auto iter = std::find_if(adminData.begin(), adminData.end(), [&](const auto &app) {
        return app.GetBundleName() == bundleName;
    });
    if (iter == adminData.end()) {
        return;
    }
    std::vector<ManageKeepAliveAppInfo> mergeData;
    serializer->Deserialize(policyData.mergePolicyData, mergeData);
    std::vector<std::string> toRemove{bundleName};
    OnRemovePolicy(toRemove, adminData, mergeData, userId, true);

    serializer->Serialize(adminData, policyData.policyData);
    serializer->Serialize(mergeData, policyData.mergePolicyData);
}
// LCOV_EXCL_STOP
} // namespace EDM
} // namespace OHOS