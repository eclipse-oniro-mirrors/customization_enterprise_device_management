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

#include "enterprise_display_info_fuzzer.h"

#include <string>
#include <vector>

#include "admin.h"
#include "common_fuzzer.h"
#include "device_admin.h"
#include "edm_ipc_interface_code.h"
#include "enterprise_device_mgr_ability.h"
#include "ienterprise_device_mgr.h"
#include "language_manager.h"
#include "message_parcel.h"
#include "string_ex.h"
#include "super_device_admin.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr int32_t STRING_COUNT = 3;
constexpr int32_t INT32_COUNT = 2;
constexpr size_t MIN_SIZE = sizeof(int32_t) * INT32_COUNT + STRING_COUNT;
constexpr uint32_t LANGUAGE_COUNT_DIVISOR = 7;
constexpr uint32_t ADMIN_TYPE_DIVISOR = 2;
const std::vector<std::string> DISPLAY_LANGUAGES = {
    "zh-Hans", "en", "fr", "de", "ja", "ko", "es"
};

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

std::string SanitizeJsonValue(const std::string &value)
{
    std::string result;
    result.reserve(value.size());
    for (unsigned char ch : value) {
        if (ch < 0x20 || ch == '"' || ch == '\\') {
            result.push_back('_');
        } else {
            result.push_back(static_cast<char>(ch));
        }
    }
    return result;
}

std::string BuildDisplayInfoJson(const std::string &defaultLanguage, const std::string &name,
    uint32_t languageCount)
{
    std::string json = "{\"default\":\"" + SanitizeJsonValue(defaultLanguage) + "\"";
    std::string sanitizedName = SanitizeJsonValue(name);
    size_t count = languageCount % DISPLAY_LANGUAGES.size();
    for (size_t i = 0; i < count; ++i) {
        json += ",\"" + DISPLAY_LANGUAGES[i] + "\":\"" + sanitizedName + "\"";
    }
    json += "}";
    return json;
}

void FuzzLanguageManager(const std::string &rawInfo, const std::string &displayInfo,
    const std::string &name, const std::string &param)
{
    LanguageManager::ValidateEnterpriseDisplayInfo(rawInfo);
    LanguageManager::ValidateEnterpriseDisplayInfo(displayInfo);
    LanguageManager::ValidateEnterpriseDisplayInfo("");
    LanguageManager::GetEnterpriseManagedTips();
    LanguageManager::GetSystemStringByName(name);
    LanguageManager::GetSystemStringFormatByName(name, param);
}

void FuzzAdminPermission(const std::string &bundleName, uint32_t interfaceCode)
{
    AdminInfo adminInfo;
    adminInfo.packageName_ = bundleName;
    adminInfo.adminType_ = (interfaceCode % ADMIN_TYPE_DIVISOR == 0) ? AdminType::BYOD : AdminType::ENT;
    DeviceAdmin deviceAdmin(adminInfo);
    SuperDeviceAdmin superDeviceAdmin(adminInfo);
    deviceAdmin.HasPermissionToCallServiceCode(interfaceCode);
    superDeviceAdmin.HasPermissionToCallServiceCode(interfaceCode);
    deviceAdmin.HasPermissionToCallServiceCode(EdmInterfaceCode::SET_ENTERPRISE_DISPLAY_INFO);
    deviceAdmin.HasPermissionToCallServiceCode(EdmInterfaceCode::GET_ENTERPRISE_DISPLAY_INFO);
    superDeviceAdmin.HasPermissionToCallServiceCode(EdmInterfaceCode::SET_ENTERPRISE_DISPLAY_INFO);
    superDeviceAdmin.HasPermissionToCallServiceCode(EdmInterfaceCode::GET_ENTERPRISE_DISPLAY_INFO);
}

void FuzzEnterpriseDisplayInfo(const std::string &displayInfo, const std::string &bundleName,
    uint32_t interfaceCode)
{
    sptr<EnterpriseDeviceMgrAbility> ability = EnterpriseDeviceMgrAbility::GetInstance();
    std::string result;
    ability->SetEnterpriseDisplayInfo(displayInfo);
    ability->GetEnterpriseDisplayInfo(result);
    ability->GetEnterpriseManagedTips(result);
    FuzzAdminPermission(bundleName, interfaceCode);
}

void FuzzDisplayInfoIpc(const std::string &displayInfo, const uint8_t *data, size_t size)
{
    MessageParcel setParcel;
    setParcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    setParcel.WriteString16(Str8ToStr16(displayInfo));
    CommonFuzzer::OnRemoteRequestFuzzerTest(
        static_cast<uint32_t>(EdmInterfaceCode::SET_ENTERPRISE_DISPLAY_INFO), data, size, setParcel);

    MessageParcel getParcel;
    getParcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    CommonFuzzer::OnRemoteRequestFuzzerTest(
        static_cast<uint32_t>(EdmInterfaceCode::GET_ENTERPRISE_DISPLAY_INFO), data, size, getParcel);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    int32_t pos = 0;
    uint32_t languageCount = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data, pos, size)) %
        LANGUAGE_COUNT_DIVISOR;
    uint32_t interfaceCode = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data, pos, size));
    int32_t stringSize = (size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT;
    std::string rawDisplayInfo = CommonFuzzer::GetString(data, pos, stringSize, size);
    std::string defaultLanguage = CommonFuzzer::GetString(data, pos, stringSize, size);
    std::string enterpriseName = CommonFuzzer::GetString(data, pos, stringSize, size);
    std::string displayInfo = BuildDisplayInfoJson(defaultLanguage, enterpriseName, languageCount);

    FuzzDisplayInfoIpc(displayInfo, data, size);
    FuzzLanguageManager(rawDisplayInfo, displayInfo, enterpriseName, defaultLanguage);
    FuzzEnterpriseDisplayInfo(displayInfo, enterpriseName, interfaceCode);
    return 0;
}
} // namespace EDM
} // namespace OHOS
