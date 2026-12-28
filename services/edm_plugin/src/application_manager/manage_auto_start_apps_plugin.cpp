/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "manage_auto_start_apps_plugin.h"

#include <algorithm>
#include <set>

#include "app_control/app_control_proxy.h"
#include <bundle_info.h>
#include <bundle_mgr_interface.h>
#include <system_ability_definition.h>

#include "ability_auto_startup_client.h"
#include "bundle_constants.h"
#include "manage_auto_start_apps_serializer.h"
#include "edm_constants.h"
#include "edm_event_data.h"
#include "edm_ipc_interface_code.h"
#include "edm_sys_manager.h"
#include "element_name.h"
#include "iplugin_event_subscribe_manager.h"
#include "iplugin_manager.h"
#include "ipolicy_manager.h"
#include "func_code_utils.h"
#include "edm_errors.h"
#include "managed_event.h"

namespace OHOS {
namespace EDM {
const bool REGISTER_RESULT = IPluginManager::GetInstance()->AddPlugin(std::make_shared<ManageAutoStartAppsPlugin>());
const std::string SEPARATOR = "/";
const ErrCode ERR_NO_STATUS_BAR_ABILITY = 29360136;
const ErrCode ERR_CAPABILITY_NOT_SUPPORT = 2097230;

ManageAutoStartAppsPlugin::ManageAutoStartAppsPlugin()
{
    policyCode_ = EdmInterfaceCode::MANAGE_AUTO_START_APPS;
    policyName_ = PolicyName::POLICY_MANAGE_AUTO_START_APPS;
    permissionConfig_.typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_APPLICATION);
    permissionConfig_.apiType = IPlugin::ApiType::PUBLIC;
    needSave_ = true;
    maxListSize_ = EdmConstants::AUTO_START_APPS_MAX_SIZE;
}

ErrCode ManageAutoStartAppsPlugin::OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data, MessageParcel &reply,
    HandlePolicyData &policyData, int32_t userId)
{
    EDMLOGI("ManageAutoStartAppsPlugin OnHandlePolicy.");
    uint32_t typeCode = FUNC_TO_OPERATE(funcCode);
    FuncOperateType type = FuncCodeUtils::ConvertOperateType(typeCode);
    std::vector<std::string> autoStartApps;
    data.ReadStringVector(&autoStartApps);
    bool disallowModify = false;
    data.ReadBool(disallowModify);
    bool isUninstall = false;
    data.ReadBool(isUninstall);
    std::vector<ManageAutoStartAppInfo> currentData;
    std::vector<ManageAutoStartAppInfo> mergeData;
    std::string mergePolicyStr;
    std::vector<ManageAutoStartAppInfo> totalMergePolicyData;
    DeserializePolicyData(policyData, userId, currentData, mergeData, mergePolicyStr, totalMergePolicyData);
    ErrCode res = EdmReturnErrCode::PARAM_ERROR;
    std::string errMessage;
    if (type == FuncOperateType::SET) {
        res = OnSetPolicy(autoStartApps, disallowModify, currentData, mergeData, userId);
        GetErrorMessage(res, errMessage);
    } else if (type == FuncOperateType::REMOVE) {
        res = OnRemovePolicy(autoStartApps, currentData, mergeData, userId, isUninstall);
        GetErrorMessage(res, errMessage);
    }
    if (res != ERR_OK) {
        EDMLOGE("ManageAutoStartAppsPlugin::OnHandlePolicy handle policy failed, operateType: %{public}u, "
            "ret: %{public}d", typeCode, res);
        reply.WriteInt32(res);
        reply.WriteString(errMessage);
        return res;
    }
    reply.WriteInt32(ERR_OK);
    std::string afterHandle;
    std::string afterMerge;
    bool isSerializeOk = ManageAutoStartAppsSerializer::GetInstance()->Serialize(currentData, afterHandle);
    isSerializeOk = isSerializeOk && ManageAutoStartAppsSerializer::GetInstance()->Serialize(mergeData, afterMerge);
    if (!isSerializeOk) {
        EDMLOGE("ManageAutoStartAppsPlugin OnHandlePolicy Serialize failed.");
    }
    policyData.isChanged = (policyData.policyData != afterHandle || mergePolicyStr != afterMerge);
    policyData.policyData = afterHandle;
    policyData.mergePolicyData = afterMerge;
    return ERR_OK;
}

ErrCode ManageAutoStartAppsPlugin::OnRemovePolicy(std::vector<std::string> &data,
    std::vector<ManageAutoStartAppInfo> &currentData,
    std::vector<ManageAutoStartAppInfo> &mergeData, int32_t userId, bool isUninstall)
{
    if (data.empty()) {
        EDMLOGW("ManageAutoStartAppsPlugin OnRemovePolicy data is empty.");
        return ERR_OK;
    }
    if (data.size() > maxListSize_) {
        EDMLOGE("ManageAutoStartAppsPlugin OnRemovePolicy input data is too large.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::vector<ManageAutoStartAppInfo> needRemovePolicy =
        ManageAutoStartAppsSerializer::GetInstance()->SetIntersectionPolicyData(data, currentData);
    std::vector<ManageAutoStartAppInfo> needRemoveMergePolicy =
        ManageAutoStartAppsSerializer::GetInstance()->SetNeedRemoveMergePolicyData(mergeData, needRemovePolicy);

    std::vector<ManageAutoStartAppInfo> failedData;
    if (!needRemoveMergePolicy.empty() && !isUninstall) {
        ErrCode ret = SetOrRemoveOtherModulePolicy(needRemoveMergePolicy, false, failedData, userId);
        if (FAILED(ret)) {
            return ret;
        }
    }
    if (failedData.empty()) {
        currentData = ManageAutoStartAppsSerializer::GetInstance()->SetDifferencePolicyData(needRemovePolicy,
            currentData);
    } else {
        auto removeData = ManageAutoStartAppsSerializer::GetInstance()->SetDifferencePolicyData(failedData,
            needRemovePolicy);
        currentData = ManageAutoStartAppsSerializer::GetInstance()->SetDifferencePolicyData(removeData,
            currentData);
    }
    mergeData = ManageAutoStartAppsSerializer::GetInstance()->SetUnionPolicyData(currentData, mergeData);
    return ERR_OK;
}

std::set<std::string> ManageAutoStartAppsPlugin::QueryImsAutoStartKeys()
{
    std::set<std::string> imsKeys;
    auto autoStartupClient = AAFwk::AbilityAutoStartupClient::GetInstance();
    if (!autoStartupClient) {
        return imsKeys;
    }
    std::vector<OHOS::AbilityRuntime::AutoStartupInfo> autoStartList;
    ErrCode ret = autoStartupClient->QueryAllAutoStartupApplications(autoStartList);
    if (ret != ERR_OK) {
        EDMLOGW("QueryAllAutoStartupApplications failed, ret: %{public}d", ret);
        return imsKeys;
    }
    for (const auto &info : autoStartList) {
        imsKeys.insert(info.bundleName + "/" + info.abilityName);
    }
    return imsKeys;
}

std::vector<std::string> ManageAutoStartAppsPlugin::GetAutoStartBundleInfos(std::string &policyData)
{
    std::vector<ManageAutoStartAppInfo> appInfos;
    ManageAutoStartAppsSerializer::GetInstance()->Deserialize(policyData, appInfos);
    std::set<std::string> imsKeys = QueryImsAutoStartKeys();
    std::vector<std::string> policies;
    for (const ManageAutoStartAppInfo &item : appInfos) {
        if (imsKeys.count(item.GetUniqueKey()) > 0) {
            std::string isHiddenStartStr = item.GetIsHiddenStart() ? "true" : "false";
            policies.push_back(item.GetUniqueKey() + "/" + isHiddenStartStr);
        }
    }
    return policies;
}

ErrCode ManageAutoStartAppsPlugin::OnGetPolicy(std::string &policyData, MessageParcel &data, MessageParcel &reply,
    int32_t userId)
{
    EDMLOGI("ManageAutoStartAppsPlugin OnGetPolicy.");
    std::string type = data.ReadString();
    if (type == EdmConstants::AutoStart::GET_MANAGE_AUTO_START_APPS_BUNDLE_INFO) {
        std::vector<std::string> policies = GetAutoStartBundleInfos(policyData);
        reply.WriteInt32(ERR_OK);
        reply.WriteStringVector(policies);
        return ERR_OK;
    }
    if (type == EdmConstants::AutoStart::GET_MANAGE_AUTO_START_APP_DISALLOW_MODIFY) {
        std::string uniqueKey = data.ReadString();
        std::string mergePolicyStr;
        IPolicyManager::GetInstance()->GetPolicy("", GetPolicyName(), mergePolicyStr, userId);
        std::vector<ManageAutoStartAppInfo> mergePolicyData;
        ManageAutoStartAppsSerializer::GetInstance()->Deserialize(mergePolicyStr, mergePolicyData);
        for (const ManageAutoStartAppInfo &item : mergePolicyData) {
            if (item.GetUniqueKey() == uniqueKey) {
                reply.WriteInt32(ERR_OK);
                reply.WriteBool(item.GetDisallowModify());
                return ERR_OK;
            }
        }
        reply.WriteInt32(ERR_OK);
        reply.WriteBool(false);
        return ERR_OK;
    }
    EDMLOGE("ManageAutoStartAppsPlugin::OnGetPolicy type error");
    return EdmReturnErrCode::SYSTEM_ABNORMALLY;
}

ErrCode ManageAutoStartAppsPlugin::OnAdminRemove(const std::string &adminName, const std::string &currentJsonData,
    const std::string &mergeJsonData, int32_t userId)
{
    EDMLOGI("ManageAutoStartAppsPlugin OnAdminRemoveDone");
    
    std::vector<ManageAutoStartAppInfo> currentData;
    ManageAutoStartAppsSerializer::GetInstance()->Deserialize(currentJsonData, currentData);
    std::vector<ManageAutoStartAppInfo> mergeData;
    ManageAutoStartAppsSerializer::GetInstance()->Deserialize(mergeJsonData, mergeData);
    std::vector<ManageAutoStartAppInfo> needRemoveMergePolicy =
        ManageAutoStartAppsSerializer::GetInstance()->SetNeedRemoveMergePolicyData(mergeData, currentData);
    std::vector<ManageAutoStartAppInfo> failedData;
    return SetOrRemoveOtherModulePolicy(needRemoveMergePolicy, false, failedData, userId);
}

ErrCode ManageAutoStartAppsPlugin::GetOthersMergePolicyData(const std::string &adminName, int32_t userId,
    std::string &othersMergePolicyData)
{
    std::unordered_map<std::string, std::string> adminValues;
    IPolicyManager::GetInstance()->GetAdminByPolicyName(GetPolicyName(), adminValues, userId);
    EDMLOGI("ManageAutoStartAppsPlugin::GetOthersMergePolicyData %{public}s value size %{public}d.",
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
    auto serializer = ManageAutoStartAppsSerializer::GetInstance();
    std::vector<std::vector<ManageAutoStartAppInfo>> data;
    for (const auto &item : adminValues) {
        std::vector<ManageAutoStartAppInfo> dataItem;
        if (!item.second.empty()) {
            if (!serializer->Deserialize(item.second, dataItem)) {
                EDMLOGE("ManageAutoStartAppsPlugin::GetOthersMergePolicyData deserialize policy data failed.");
                return ERR_EDM_OPERATE_JSON;
            }
            data.push_back(dataItem);
        }
    }
    std::vector<ManageAutoStartAppInfo> result;
    if (!serializer->MergePolicy(data, result)) {
        EDMLOGE("ManageAutoStartAppsPlugin::GetOthersMergePolicyData merge policy failed.");
        return ERR_EDM_OPERATE_JSON;
    }

    std::string mergePolicyStr;
    IPolicyManager::GetInstance()->GetPolicy("", GetPolicyName(), mergePolicyStr, userId);
    std::vector<ManageAutoStartAppInfo> mergePolicyData;
    if (!serializer->Deserialize(mergePolicyStr, mergePolicyData)) {
        EDMLOGE("ManageAutoStartAppsPlugin::GetOthersMergePolicyData deserialize merge policy failed.");
        return ERR_EDM_OPERATE_JSON;
    }

    if (!serializer->UpdateByMergePolicy(result, mergePolicyData)) {
        EDMLOGE("ManageAutoStartAppsPlugin::GetOthersMergePolicyData update by merge policy failed.");
        return ERR_EDM_OPERATE_JSON;
    }

    if (!serializer->Serialize(result, othersMergePolicyData)) {
        EDMLOGE("ManageAutoStartAppsPlugin::GetOthersMergePolicyData serialize policy failed.");
        return ERR_EDM_OPERATE_JSON;
    }

    return ERR_OK;
}

void ManageAutoStartAppsPlugin::ParseErrCode(ErrCode &res)
{
    if (res != ERR_NO_STATUS_BAR_ABILITY && res != ERR_CAPABILITY_NOT_SUPPORT && res != ERR_OK) {
        res = EdmReturnErrCode::PARAM_ERROR;
    }
}
 
void ManageAutoStartAppsPlugin::GetErrorMessage(ErrCode &errCode, std::string &errMessage)
{
    switch (errCode) {
        case ERR_NO_STATUS_BAR_ABILITY:
            errCode = EDM_ADD_AUTO_START_APP_FAILED;
            errMessage = "Parameter error. Application does not have status bar ability.";
            break;
        case ERR_CAPABILITY_NOT_SUPPORT:
            errCode = EDM_ADD_AUTO_START_APP_FAILED;
            errMessage = "Parameter error. This device does not support the status bar, "
                "so can not auto start application with hidden UI.";
            break;
        default:
            break;
    }
}

void ManageAutoStartAppsPlugin::ParseManageAutoStartAppsInfo(std::vector<std::string> &data, bool disallowModify,
    std::vector<ManageAutoStartAppInfo> &appInfoArray)
{
    for (const auto &item : data) {
        ManageAutoStartAppInfo appInfo;
        if (item.rfind("/") == std::string::npos) {
            continue;
        }
        size_t index = item.rfind("/");
        std::string uniqueKey = item.substr(0, index);
        appInfo.SetUniqueKey(uniqueKey);
        appInfo.SetDisallowModify(disallowModify);
        std::string isHiddenStartStr = item.substr(index + 1);
        bool isHiddenStart = isHiddenStartStr == "true";
        appInfo.SetIsHiddenStart(isHiddenStart);
        appInfoArray.push_back(appInfo);
    }
}

ErrCode ManageAutoStartAppsPlugin::OnSetPolicy(std::vector<std::string> &data, bool disallowModify,
    std::vector<ManageAutoStartAppInfo> &currentData, std::vector<ManageAutoStartAppInfo> &mergeData, int32_t userId)
{
    if (data.empty()) {
        EDMLOGW("ManageAutoStartAppsPlugin OnSetPolicy data is empty.");
        return ERR_OK;
    }
    if (data.size() > maxListSize_) {
        EDMLOGE("ManageAutoStartAppsPlugin OnSetPolicy input data is too large.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::vector<ManageAutoStartAppInfo> tmpData;
    ParseManageAutoStartAppsInfo(data, disallowModify, tmpData);
    if (tmpData.empty()) {
        EDMLOGE("ManageAutoStartAppsPlugin OnSetPolicy input data is error.");
        return EdmReturnErrCode::PARAM_ERROR;
    }
    std::vector<ManageAutoStartAppInfo> addData =
        ManageAutoStartAppsSerializer::GetInstance()->SetDifferencePolicyData(currentData, tmpData);
    std::vector<ManageAutoStartAppInfo> afterHandle =
        ManageAutoStartAppsSerializer::GetInstance()->SetUnionPolicyData(currentData, tmpData);
    std::vector<ManageAutoStartAppInfo> afterMerge =
        ManageAutoStartAppsSerializer::GetInstance()->SetUnionPolicyData(mergeData, afterHandle);
    if (afterMerge.size() > maxListSize_) {
        EDMLOGE("ManageAutoStartAppsPlugin OnSetPolicy merge data is too large.");
        return EdmReturnErrCode::PARAM_ERROR;
    }

    std::vector<ManageAutoStartAppInfo> failedData;
    if (!tmpData.empty()) {
        ErrCode ret = SetOrRemoveOtherModulePolicy(tmpData, true, failedData, userId);
        if (FAILED(ret)) {
            return ret;
        }
    }
    if (failedData.empty()) {
        currentData = afterHandle;
        mergeData = afterMerge;
    } else {
        auto addDataSuccessful =
            ManageAutoStartAppsSerializer::GetInstance()->SetDifferencePolicyData(failedData, addData);
        currentData = ManageAutoStartAppsSerializer::GetInstance()->SetUnionPolicyData(currentData, addDataSuccessful);
        mergeData = ManageAutoStartAppsSerializer::GetInstance()->SetUnionPolicyData(mergeData, currentData);
    }
    return ERR_OK;
}

ErrCode ManageAutoStartAppsPlugin::SetOrRemoveOtherModulePolicy(const std::vector<ManageAutoStartAppInfo> &data,
    bool isSet, std::vector<ManageAutoStartAppInfo> &failedData, int32_t userId)
{
    EDMLOGI("ManageAutoStartAppsPlugin SetOrRemoveOtherModulePolicy: %{public}d.", isSet);
    auto autoStartupClient = AAFwk::AbilityAutoStartupClient::GetInstance();
    if (!autoStartupClient) {
        EDMLOGE("ManageAutoStartAppsPlugin SetOrRemoveOtherModulePolicy GetAbilityAutoStartupClient failed.");
        return EdmReturnErrCode::SYSTEM_ABNORMALLY;
    }
    bool flag = false;
    ErrCode res = ERR_OK;
    for (const ManageAutoStartAppInfo &item : data) {
        OHOS::AbilityRuntime::AutoStartupInfo autoStartupInfo;
        autoStartupInfo.bundleName = item.GetBundleName();
        autoStartupInfo.abilityName = item.GetAbilityName();
        autoStartupInfo.userId = userId;
        if (!CheckBundleAndAbilityExited(autoStartupInfo.bundleName, autoStartupInfo.abilityName, userId)) {
            EDMLOGW("CheckBundleAndAbilityExited failed bundleName: %{public}s, abilityName: %{public}s",
                autoStartupInfo.bundleName.c_str(), autoStartupInfo.abilityName.c_str());
            if (!isSet) {
                flag = true;
            }
            failedData.push_back(item);
            res = EdmReturnErrCode::PARAM_ERROR;
            continue;
        }
        if (isSet) {
            bool isHiddenStart = item.GetIsHiddenStart();
            EDMLOGD("OnSetPolicy bundleName : %{public}s abilityName:%{public}s isHiddenStart is %{public}d",
                autoStartupInfo.bundleName.c_str(), autoStartupInfo.abilityName.c_str(), isHiddenStart);
            res = autoStartupClient->SetApplicationAutoStartupByEDM(autoStartupInfo, item.GetDisallowModify(),
                isHiddenStart);
        } else {
            res = autoStartupClient->CancelApplicationAutoStartupByEDM(autoStartupInfo, item.GetDisallowModify());
        }
        if (res != ERR_OK) {
            EDMLOGE("ManageAutoStartAppsPlugin SetOrRemoveOtherModulePolicy "
                "SetOrCancelApplicationAutoStartupByEDM err res: %{public}d bundleName: %{public}s "
                "abilityName:%{public}s", res, autoStartupInfo.bundleName.c_str(),
                autoStartupInfo.abilityName.c_str());
            failedData.push_back(item);
            continue;
        }
        flag = true;
    }
    ParseErrCode(res);
    return flag ? ERR_OK : res;
}

bool ManageAutoStartAppsPlugin::CheckBundleAndAbilityExited(const std::string &bundleName,
    const std::string &abilityName, int32_t userId)
{
    auto remoteObject = EdmSysManager::GetRemoteObjectOfSystemAbility(OHOS::BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<AppExecFwk::IBundleMgr> proxy = iface_cast<AppExecFwk::IBundleMgr>(remoteObject);
    if (!proxy) {
        EDMLOGE("ManageAutoStartAppsPlugin::CheckBundleAndAbilityExited GetBundleMgr failed.");
        return false;
    }

    std::vector<AppExecFwk::AbilityInfo> abilityInfos;
    AppExecFwk::ElementName element;
    element.SetBundleName(bundleName);
    element.SetAbilityName(abilityName);
    OHOS::AppExecFwk::IBundleMgr::Want want;
    want.SetElement(element);
    std::vector<AppExecFwk::ExtensionAbilityInfo> extensionAbilityInfo;
    return proxy->QueryAbilityInfos(want, AppExecFwk::AbilityInfoFlag::GET_ABILITY_INFO_DEFAULT,
        userId, abilityInfos) ||
        proxy->QueryExtensionAbilityInfos(want, AppExecFwk::ExtensionAbilityType::SERVICE,
            AppExecFwk::ExtensionAbilityInfoFlag::GET_EXTENSION_INFO_DEFAULT, userId,
            extensionAbilityInfo);
}

void ManageAutoStartAppsPlugin::DeserializePolicyData(HandlePolicyData &policyData, int32_t userId,
    std::vector<ManageAutoStartAppInfo> &currentData,
    std::vector<ManageAutoStartAppInfo> &mergeData,
    std::string &mergePolicyStr,
    std::vector<ManageAutoStartAppInfo> &totalMergePolicyData)
{
    bool isDeserializeOk = ManageAutoStartAppsSerializer::GetInstance()->Deserialize(
        policyData.policyData, currentData);
    isDeserializeOk = isDeserializeOk &&
        ManageAutoStartAppsSerializer::GetInstance()->Deserialize(policyData.mergePolicyData, mergeData);
    IPolicyManager::GetInstance()->GetPolicy("", GetPolicyName(), mergePolicyStr, userId);
    isDeserializeOk = isDeserializeOk &&
        ManageAutoStartAppsSerializer::GetInstance()->Deserialize(mergePolicyStr, totalMergePolicyData);
    if (!isDeserializeOk) {
        EDMLOGE("ManageAutoStartAppsPlugin OnHandlePolicy Deserialize failed.");
    }
    ManageAutoStartAppsSerializer::GetInstance()->UpdateByMergePolicy(currentData, totalMergePolicyData);
}

// LCOV_EXCL_START
bool ManageAutoStartAppsPlugin::SubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("ManageAutoStartAppsPlugin SubscribeEvent manager is nullptr");
        return false;
    }
    return manager->SubscribeEvent(PolicyName::POLICY_MANAGE_AUTO_START_APPS,
        static_cast<uint32_t>(ManagedEvent::BUNDLE_REMOVED),
        EdmInterfaceCode::MANAGE_AUTO_START_APPS, true, true);
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
bool ManageAutoStartAppsPlugin::UnsubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("ManageAutoStartAppsPlugin UnsubscribeEvent manager is nullptr");
        return false;
    }
    manager->UnsubscribeEvent(PolicyName::POLICY_MANAGE_AUTO_START_APPS,
        static_cast<uint32_t>(ManagedEvent::BUNDLE_REMOVED));
    return true;
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
void ManageAutoStartAppsPlugin::OnPluginEvent(const std::string &adminName, HandlePolicyData &policyData,
    const EdmEventData &data, int32_t userId)
{
    auto want = data.commonEventData.GetWant();
    std::string bundleName = want.GetElement().GetBundleName();

    auto serializer = ManageAutoStartAppsSerializer::GetInstance();
    std::vector<ManageAutoStartAppInfo> adminData;
    serializer->Deserialize(policyData.policyData, adminData);
    auto iter = std::find_if(adminData.begin(), adminData.end(), [&](const auto &appInfo) {
        return appInfo.GetBundleName() == bundleName;
    });
    if (iter == adminData.end()) {
        return;
    }
    std::vector<ManageAutoStartAppInfo> mergeData;
    serializer->Deserialize(policyData.mergePolicyData, mergeData);
    std::vector<ManageAutoStartAppInfo> autoStartApps{*iter};
    std::vector<std::string> toRemove;
    for (const auto &app : autoStartApps) {
        toRemove.push_back(app.GetUniqueKey() + "/" + (app.GetIsHiddenStart() ? "true" : "false"));
    }

    OnRemovePolicy(toRemove, adminData, mergeData, userId, true);

    serializer->Serialize(adminData, policyData.policyData);
    serializer->Serialize(mergeData, policyData.mergePolicyData);
}
// LCOV_EXCL_STOP
} // namespace EDM
} // namespace OHOS
