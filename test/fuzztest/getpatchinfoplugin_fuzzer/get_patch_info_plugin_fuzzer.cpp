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

#include "get_patch_info_plugin_fuzzer.h"

#include "get_patch_info_plugin.h"
#include "common_fuzzer.h"
#include "edm_ipc_interface_code.h"
#include "ienterprise_device_mgr.h"
#include "func_code.h"
#include "message_parcel.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 8;
constexpr size_t POLICY_DATA_MAX_LEN = 64;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return 0;
    }
    if (size < MIN_SIZE) {
        return 0;
    }

    GetPatchInfoPlugin plugin;
    int32_t userId = CommonFuzzer::GetU32Data(data);
    size_t policyDataLen = std::min(size, POLICY_DATA_MAX_LEN);
    std::string policyData(reinterpret_cast<const char*>(data), policyDataLen);
    MessageParcel dataParcel;
    CommonFuzzer::SetParcelContent(dataParcel, data, size);
    MessageParcel reply;
    plugin.OnGetPolicy(policyData, dataParcel, reply, userId);
    return 0;
}
} // namespace EDM
} // namespace OHOS
