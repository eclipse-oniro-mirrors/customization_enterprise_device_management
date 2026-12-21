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

#include "get_shared_path_list_plugin_fuzzer.h"

#include <algorithm>
#include <string>

#include "common_fuzzer.h"
#include "edm_ipc_interface_code.h"
#include "get_shared_path_list_plugin.h"
#include "message_parcel.h"
#include "shared_path_info.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 8;
constexpr size_t POLICY_DATA_MAX_LEN = 64;
constexpr size_t SHARE_STRING_MAX_LEN = 128;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }

    int32_t userId = static_cast<int32_t>(CommonFuzzer::GetU32Data(data));
    size_t policyDataLen = std::min(size, POLICY_DATA_MAX_LEN);
    std::string policyData(reinterpret_cast<const char*>(data), policyDataLen);

    MessageParcel dataParcel;
    CommonFuzzer::SetParcelContent(dataParcel, data, size);
    MessageParcel reply;
    GetSharedPathListPlugin plugin;
    plugin.OnGetPolicy(policyData, dataParcel, reply, userId);

    MessageParcel handleData;
    CommonFuzzer::SetParcelContent(handleData, data, size);
    MessageParcel handleReply;
    HandlePolicyData handlePolicyData;
    plugin.OnHandlePolicy(EdmInterfaceCode::GET_SHARED_PATH_LIST, handleData, handleReply, handlePolicyData, userId);

    PathSharedData sharedData;
    size_t shareNameLen = std::min(size, SHARE_STRING_MAX_LEN);
    size_t shareUriLen = std::min(size - shareNameLen, SHARE_STRING_MAX_LEN);
    sharedData.shareName = std::string(reinterpret_cast<const char*>(data), shareNameLen);
    sharedData.shareUri = std::string(reinterpret_cast<const char*>(data + shareNameLen), shareUriLen);

    MessageParcel sharedParcel;
    sharedData.Marshalling(sharedParcel);
    PathSharedData::Unmarshalling(sharedParcel);
    return 0;
}
} // namespace EDM
} // namespace OHOS
