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

#include "installed_bundle_info_list_query_fuzzer.h"

#include <system_ability_definition.h>
#include "common_fuzzer.h"
#include "edm_constants.h"
#include "edm_ipc_interface_code.h"
#include "ienterprise_device_mgr.h"
#include "func_code.h"
#include "message_parcel.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 24;
constexpr int32_t HAS_USERID = 1;
constexpr int32_t HAS_ADMIN = 0;
constexpr int32_t BYTE_SIZE = 8;
constexpr int32_t STRING_SIZE_DIVISOR = 8;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

uint32_t ReadU32AtPos(const uint8_t* data, size_t size, int32_t &pos)
{
    if (pos < 0 || static_cast<size_t>(pos) > size ||
        size - static_cast<size_t>(pos) < sizeof(uint32_t)) {
        return 0;
    }
    uint32_t value = 0;
    for (size_t i = 0; i < sizeof(uint32_t); i++) {
        value |= static_cast<uint32_t>(data[static_cast<size_t>(pos) + i]) << (BYTE_SIZE * i);
    }
    pos += static_cast<int32_t>(sizeof(uint32_t));
    return value;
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
    int32_t stringSize = size / STRING_SIZE_DIVISOR;
    uint32_t operateType = static_cast<uint32_t>(FuncOperateType::GET);
    uint32_t code = POLICY_FUNC_CODE(operateType, EdmInterfaceCode::GET_BUNDLE_INFO_LIST);
    AppExecFwk::ElementName admin;
    admin.SetBundleName(CommonFuzzer::GetString(data, pos, stringSize, size));
    admin.SetAbilityName(CommonFuzzer::GetString(data, pos, stringSize, size));
    MessageParcel parcel;
    // parcel 格式与 BundleManagerProxy::GetInstalledBundleInfoList 逐字段一致
    parcel.WriteInterfaceToken(IEnterpriseDeviceMgrIdl::GetDescriptor());
    parcel.WriteInt32(HAS_USERID);
    parcel.WriteInt32(EdmConstants::DEFAULT_USER_ID);
    parcel.WriteString("");   // WITHOUT_PERMISSION_TAG（bundle_manager_proxy.cpp:306 同值）
    parcel.WriteInt32(HAS_ADMIN);
    parcel.WriteParcelable(&admin);
    parcel.WriteUint32(ReadU32AtPos(data, size, pos));
    CommonFuzzer::OnRemoteRequestFuzzerTest(code, data, size, parcel);
    return 0;
}
} // namespace EDM
} // namespace OHOS
