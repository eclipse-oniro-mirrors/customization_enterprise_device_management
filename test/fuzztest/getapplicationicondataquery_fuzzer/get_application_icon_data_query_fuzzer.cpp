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

#include "get_application_icon_data_query_fuzzer.h"

#include <string>

#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "enterprise_device_mgr_proxy.h"
#include "func_code.h"
#include "get_application_icon_data_query.h"
#include "ienterprise_device_mgr.h"
#include "message_parcel.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t STRING_COUNT = 1;
constexpr size_t INT32_COUNT = 1;
constexpr size_t MIN_SIZE = sizeof(int32_t) * INT32_COUNT + STRING_COUNT;
constexpr int32_t PERMISSION_TYPE_COUNT = 3;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

void FuzzQueryDirectly(const std::string &bundleName)
{
    GetApplicationIconDataQuery queryObj;
    queryObj.GetPolicyName();
    for (int32_t type = 0; type < PERMISSION_TYPE_COUNT; ++type) {
        queryObj.GetPermission(static_cast<IPlugin::PermissionType>(type), "");
    }
    std::string policyData;
    MessageParcel requestData;
    requestData.WriteString(bundleName);
    MessageParcel reply;
    queryObj.QueryPolicy(policyData, requestData, reply, EdmConstants::DEFAULT_USER_ID);
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return 0;
    }
    if (size < MIN_SIZE) {
        return 0;
    }
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);

    uint32_t operateType = static_cast<uint32_t>(FuncOperateType::GET);
    uint32_t code = EdmInterfaceCode::GET_APPLICATION_ICON_DATA;
    code = POLICY_FUNC_CODE_NEW(operateType, code);

    int32_t queryPolicy = CommonFuzzer::GetU32Data(data, pos, size);
    std::string bundleName = CommonFuzzer::GetString(data, pos, stringSize, size);

    // The parcel layout must match ApplicationManagerAddon::GetApplicationIconData:
    // userId, queryPolicy and bundleName.
    MessageParcel parcel;
    parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    parcel.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    parcel.WriteInt32(queryPolicy);
    parcel.WriteString(bundleName);

    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data, size, parcel);
    FuzzQueryDirectly(bundleName);
    return 0;
}
} // namespace EDM
} // namespace OHOS
