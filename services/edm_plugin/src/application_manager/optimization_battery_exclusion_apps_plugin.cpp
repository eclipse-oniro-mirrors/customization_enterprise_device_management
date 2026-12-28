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

#include "optimization_battery_exclusion_apps_plugin.h"

#include <algorithm>

#include "array_string_serializer.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_event_data.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "func_code_utils.h"
#include "ipolicy_manager.h"
#include "iplugin_event_subscribe_manager.h"
#include "iplugin_manager.h"
#include "managed_event.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT =
    IPluginManager::GetInstance()->AddPlugin(std::make_shared<OptimizationBatteryExclusionAppsPlugin>());

OptimizationBatteryExclusionAppsPlugin::OptimizationBatteryExclusionAppsPlugin()
{
    policyCode_ = EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS;
    policyName_ = PolicyName::POLICY_OPTIMIZATION_BATTERY_EXCLUSION_APPS;
    permissionConfig_.typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION);
    permissionConfig_.apiType = IPlugin::ApiType::PUBLIC;
    maxListSize_ = EdmConstants::OPTIMIZATION_BATTERY_EXCLUSION_APPS_MAX_SIZE;
    overMaxReturnErrCode_ = EdmReturnErrCode::POLICY_LIST_OVER_SIZE;
    needSave_ = true;
}

ErrCode OptimizationBatteryExclusionAppsPlugin::OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data,
    MessageParcel &reply, HandlePolicyData &policyData, int32_t userId)
{
    std::vector<std::string> inputData;
    if (!ArrayStringSerializer::GetInstance()->GetPolicy(data, inputData)) {
        EDMLOGE("OnHandlePolicy: deserialize input data failed");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    std::vector<std::string> currentData;
    std::vector<std::string> mergeData;
    auto serializer = ArrayStringSerializer::GetInstance();
    serializer->Deserialize(policyData.policyData, currentData);
    serializer->Deserialize(policyData.mergePolicyData, mergeData);

    FuncOperateType operateType = FuncCodeUtils::GetOperateType(funcCode);
    ErrCode ret;
    if (operateType == FuncOperateType::SET) {
        ret = OnBasicSetPolicy(inputData, currentData, mergeData, userId);
    } else if (operateType == FuncOperateType::REMOVE) {
        ret = OnBasicRemovePolicy(inputData, currentData, mergeData, userId);
    } else {
        EDMLOGE("OptimizationBatteryExclusionAppsPlugin::OnHandlePolicy invalid operateType, funcCode: %{public}u",
            funcCode);
        return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
    }
    if (ret == ERR_OK) {
        serializer->Serialize(currentData, policyData.policyData);
        serializer->Serialize(mergeData, policyData.mergePolicyData);
        policyData.isChanged = true;
    }
    return ret;
}

ErrCode OptimizationBatteryExclusionAppsPlugin::SetOtherModulePolicy(const std::vector<std::string> &data,
    int32_t userId, std::vector<std::string> &failedData)
{
    auto bundleMgr = externalManagerFactory_->CreateBundleManager();
    if (bundleMgr == nullptr) {
        EDMLOGE("SetOtherModulePolicy: cannot get bundle manager");
        return EdmReturnErrCode::EXECUTE_TIME_OUT;
    }
    for (const auto &appIdentifier : data) {
        std::string bundleName;
        ErrCode ret = bundleMgr->GetBundleNameByAppId(appIdentifier, bundleName);
        if (FAILED(ret)) {
            EDMLOGE("SetOtherModulePolicy: GetBundleNameByAppId failed for %{public}s, ret=%{public}d",
                appIdentifier.c_str(), ret);
            return EdmReturnErrCode::DOCK_APP_NOT_INSTALLED;
        }
        if (!bundleMgr->IsBundleInstalled(bundleName, userId)) {
            EDMLOGE("SetOtherModulePolicy: %{public}s is not installed", bundleName.c_str());
            return EdmReturnErrCode::DOCK_APP_NOT_INSTALLED;
        }
    }
    return ERR_OK;
}

ErrCode OptimizationBatteryExclusionAppsPlugin::GetOthersMergePolicyData(const std::string &adminName,
    int32_t userId, std::string &othersMergePolicyData)
{
    std::unordered_map<std::string, std::string> adminValues;
    IPolicyManager::GetInstance()->GetAdminByPolicyName(GetPolicyName(), adminValues, userId);
    if (adminValues.empty()) {
        return ERR_OK;
    }
    adminValues.erase(adminName);
    if (adminValues.empty()) {
        return ERR_OK;
    }
    auto serializer = ArrayStringSerializer::GetInstance();
    std::vector<std::vector<std::string>> dataList;
    for (const auto &item : adminValues) {
        std::vector<std::string> dataItem;
        if (!item.second.empty() && serializer->Deserialize(item.second, dataItem)) {
            dataList.push_back(dataItem);
        }
    }
    std::vector<std::string> result;
    serializer->MergePolicy(dataList, result);
    serializer->Serialize(result, othersMergePolicyData);
    return ERR_OK;
}

bool OptimizationBatteryExclusionAppsPlugin::SubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("OptimizationBatteryExclusionAppsPlugin SubscribeEvent manager is nullptr");
        return false;
    }
    return manager->SubscribeEvent(PolicyName::POLICY_OPTIMIZATION_BATTERY_EXCLUSION_APPS,
        static_cast<uint32_t>(ManagedEvent::BUNDLE_REMOVED),
        EdmInterfaceCode::OPTIMIZATION_BATTERY_EXCLUSION_APPS, true, true);
}

bool OptimizationBatteryExclusionAppsPlugin::UnsubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("OptimizationBatteryExclusionAppsPlugin UnsubscribeEvent manager is nullptr");
        return false;
    }
    manager->UnsubscribeEvent(PolicyName::POLICY_OPTIMIZATION_BATTERY_EXCLUSION_APPS,
        static_cast<uint32_t>(ManagedEvent::BUNDLE_REMOVED));
    return true;
}

void OptimizationBatteryExclusionAppsPlugin::OnPluginEvent(const std::string &adminName,
    HandlePolicyData &policyData, const EdmEventData &data, int32_t userId)
{
    auto want = data.commonEventData.GetWant();
    std::string removedAppId = want.GetStringParam(EdmConstants::APP_IDENTIFIER);
    if (removedAppId.empty()) {
        EDMLOGE("OnPluginEvent: APP_IDENTIFIER is empty");
        return;
    }

    auto serializer = ArrayStringSerializer::GetInstance();
    std::vector<std::string> apps;
    serializer->Deserialize(policyData.policyData, apps);
    auto iter = std::find(apps.begin(), apps.end(), removedAppId);
    if (iter == apps.end()) {
        return;
    }
    apps.erase(iter);
    std::vector<std::string> mergeApps;
    serializer->Deserialize(policyData.mergePolicyData, mergeApps);
    auto mergeIter = std::find(mergeApps.begin(), mergeApps.end(), removedAppId);
    if (mergeIter != mergeApps.end()) {
        mergeApps.erase(mergeIter);
    }
    serializer->Serialize(apps, policyData.policyData);
    serializer->Serialize(mergeApps, policyData.mergePolicyData);
    EDMLOGI("OnPluginEvent: removed %{public}s from optimization battery exclusion list",
        removedAppId.c_str());
}
} // namespace EDM
} // namespace OHOS
