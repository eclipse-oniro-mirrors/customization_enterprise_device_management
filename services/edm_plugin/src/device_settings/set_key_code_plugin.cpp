/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "set_key_code_plugin.h"

#include <algorithm>
#include <map>
#include <unordered_map>
#include <system_ability_definition.h>

#include "cJSON.h"
#include "cjson_check.h"
#include "edm_constants.h"
#include "edm_errors.h"
#include "edm_event_data.h"
#include "edm_ipc_interface_code.h"
#include "edm_log.h"
#include "edm_sys_manager.h"
#include "element_name.h"
#include "func_code_utils.h"
#include "iadmin_manager.h"
#include "iplugin_event_subscribe_manager.h"
#include "iplugin_manager.h"
#include "ipolicy_manager.h"
#include "managed_event.h"

namespace OHOS {
namespace EDM {
bool SetKeyCodePlugin::DeserializeKeyCustomizations(const std::string &jsonString,
    std::vector<KeyCustomization> &out)
{
    out.clear();
    if (jsonString.empty()) {
        return true;
    }
    cJSON *root = cJSON_Parse(jsonString.c_str());
    if (root == nullptr || !cJSON_IsArray(root)) {
        EDMLOGE("SetKeyCodePlugin::DeserializeKeyCustomizations parse json failed");
        cJSON_Delete(root);
        return false;
    }
    cJSON *item = nullptr;
    cJSON_ArrayForEach(item, root) {
        if (!cJSON_IsObject(item)) {
            continue;
        }
        cJSON *codeItem = cJSON_GetObjectItem(item, KEY_CODE_JSON_KEY);
        cJSON *policyItem = cJSON_GetObjectItem(item, KEY_POLICY_JSON_KEY);
        if (!cJSON_IsNumber(codeItem) || !cJSON_IsNumber(policyItem)) {
            EDMLOGE("SetKeyCodePlugin::DeserializeKeyCustomizations key code or policy is not number");
            cJSON_Delete(root);
            return false;
        }
        KeyCustomization cust;
        cust.keyCode = static_cast<int32_t>(codeItem->valueint);
        cust.keyPolicy = static_cast<int32_t>(policyItem->valueint);
        out.push_back(cust);
    }
    cJSON_Delete(root);
    return true;
}

bool SetKeyCodePlugin::SerializeKeyCustomizations(const std::vector<KeyCustomization> &in,
    std::string &jsonString)
{
    if (in.empty()) {
        jsonString.clear();
        return true;
    }
    cJSON *arr = nullptr;
    CJSON_CREATE_ARRAY_AND_CHECK(arr, false);
    for (const auto &item : in) {
        cJSON *obj = cJSON_CreateObject();
        if (obj == nullptr) {
            EDMLOGE("SetKeyCodePlugin::SerializeKeyCustomizations cJSON_CreateObject failed");
            cJSON_Delete(arr);
            return false;
        }
        cJSON_AddNumberToObject(obj, KEY_CODE_JSON_KEY, item.keyCode);
        cJSON_AddNumberToObject(obj, KEY_POLICY_JSON_KEY, item.keyPolicy);
        cJSON_AddItemToArray(arr, obj);
    }
    char *printed = cJSON_PrintUnformatted(arr);
    if (printed == nullptr) {
        EDMLOGE("SetKeyCodePlugin::SerializeKeyCustomizations cJSON_PrintUnformatted failed");
        cJSON_Delete(arr);
        return false;
    }
    jsonString = printed;
    cJSON_free(printed);
    cJSON_Delete(arr);
    return true;
}

bool SetKeyCodePlugin::MergeKeyCustomizations(const std::vector<std::vector<KeyCustomization>> &data,
    std::vector<KeyCustomization> &result)
{
    std::map<int32_t, int32_t> merged;
    for (const auto &list : data) {
        for (const auto &item : list) {
            auto it = merged.find(item.keyCode);
            if (it == merged.end()) {
                merged[item.keyCode] = item.keyPolicy;
            } else {
                it->second = std::min(it->second, item.keyPolicy);
            }
        }
    }
    result.clear();
    result.reserve(merged.size());
    for (const auto &pair : merged) {
        KeyCustomization cust;
        cust.keyCode = pair.first;
        cust.keyPolicy = pair.second;
        result.push_back(cust);
    }
    return true;
}

ErrCode SetKeyCodePlugin::MergeAdminKeyPolicies(std::unordered_map<std::string, std::string> adminValues,
    const std::string &excludeAdmin, std::string &outPolicy)
{
    adminValues.erase(excludeAdmin);
    if (adminValues.empty()) {
        outPolicy.clear();
        return ERR_OK;
    }
    std::vector<std::vector<KeyCustomization>> data;
    for (const auto &item : adminValues) {
        if (item.second.empty()) {
            continue;
        }
        std::vector<KeyCustomization> dataItem;
        if (!DeserializeKeyCustomizations(item.second, dataItem)) {
            EDMLOGE("SetKeyCodePlugin::MergeAdminKeyPolicies DeserializeKeyCustomizations failed");
            return ERR_EDM_OPERATE_JSON;
        }
        data.push_back(std::move(dataItem));
    }
    std::vector<KeyCustomization> result;
    if (!MergeKeyCustomizations(data, result) || !SerializeKeyCustomizations(result, outPolicy)) {
        EDMLOGE("SetKeyCodePlugin::MergeAdminKeyPolicies MergeKeyCustomizations or SerializeKeyCustomizations failed");
        return ERR_EDM_OPERATE_JSON;
    }
    return ERR_OK;
}

const bool REGISTER_RESULT =
    IPluginManager::GetInstance()->AddPlugin(std::make_shared<SetKeyCodePlugin>());

SetKeyCodePlugin::SetKeyCodePlugin()
{
    policyCode_ = EdmInterfaceCode::SET_KEY_CODE_POLICYS;
    policyName_ = PolicyName::POLICY_SET_KEY_CODE;
    permissionConfig_.typePermissions.emplace(IPlugin::PermissionType::SUPER_DEVICE_ADMIN,
        EdmPermission::PERMISSION_ENTERPRISE_MANAGE_SYSTEM);
    permissionConfig_.apiType = IPlugin::ApiType::PUBLIC;
    needSave_ = true;
}

ErrCode SetKeyCodePlugin::OnHandlePolicy(std::uint32_t funcCode, MessageParcel &data,
    MessageParcel &reply, HandlePolicyData &policyData, int32_t userId)
{
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
}

ErrCode SetKeyCodePlugin::OnSetPolicy(std::vector<KeyCustomization> &keyCustomizations,
    std::vector<KeyCustomization> &currentData, std::vector<KeyCustomization> &mergeData)
{
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
}

ErrCode SetKeyCodePlugin::SetOtherModulePolicy(std::vector<KeyCustomization> &keyCustomization)
{
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
}

ErrCode SetKeyCodePlugin::OnRemovePolicy(std::vector<int> &keyCodes,
    std::vector<KeyCustomization> &currentData, std::vector<KeyCustomization> &mergeData)
{
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
}

ErrCode SetKeyCodePlugin::OnGetPolicy(std::string &policyData, MessageParcel &data,
    MessageParcel &reply, int32_t userId)
{
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
}

ErrCode SetKeyCodePlugin::OnAdminRemove(const std::string &adminName, const std::string &currentJsonData,
    const std::string &mergeJsonData, int32_t userId)
{
    return EdmReturnErrCode::INTERFACE_UNSUPPORTED;
}

ErrCode SetKeyCodePlugin::GetOthersMergePolicyData(const std::string &adminName, int32_t userId,
    std::string &othersMergePolicyData)
{
    std::unordered_map<std::string, std::string> adminValues;
    IPolicyManager::GetInstance()->GetAdminByPolicyName(GetPolicyName(), adminValues, userId);
    EDMLOGD("SetKeyCodePlugin::GetOthersMergePolicyData %{public}s value size %{public}u.",
        GetPolicyName().c_str(), static_cast<uint32_t>(adminValues.size()));
    return MergeAdminKeyPolicies(adminValues, adminName, othersMergePolicyData);
}

void SetKeyCodePlugin::OnOtherServiceStartForAdmin(const std::string &adminName, int32_t userId)
{
    EDMLOGI("SetKeyCodePlugin::OnOtherServiceStartForAdmin...");
    return;
}

// LCOV_EXCL_START
bool SetKeyCodePlugin::SubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("SetKeyCodePlugin SubscribeEvent manager is nullptr");
        return false;
    }
    return manager->SubscribeEvent(PolicyName::POLICY_SET_KEY_CODE,
        static_cast<uint32_t>(ManagedEvent::USER_SWITCHED),
        EdmInterfaceCode::SET_KEY_CODE_POLICYS, true, false);
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
bool SetKeyCodePlugin::UnsubscribeEvent()
{
    auto *manager = IPluginEventSubscribeManager::GetInstance();
    if (manager == nullptr) {
        EDMLOGE("SetKeyCodePlugin UnsubscribeEvent manager is nullptr");
        return false;
    }
    manager->UnsubscribeEvent(PolicyName::POLICY_SET_KEY_CODE,
        static_cast<uint32_t>(ManagedEvent::USER_SWITCHED));
    return true;
}
// LCOV_EXCL_STOP
} // namespace EDM
} // namespace OHOS
