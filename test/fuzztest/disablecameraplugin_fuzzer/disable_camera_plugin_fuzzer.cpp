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

#include "disable_camera_plugin_fuzzer.h"

#include "common_fuzzer.h"
#include "disable_camera_plugin.h"
#include "edm_ipc_interface_code.h"
#include "ienterprise_device_mgr.h"
#include "func_code.h"
#include "message_parcel.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 8;
constexpr uint32_t POLICY_BOOL_DIVISOR = 2;
constexpr int32_t BYTE_SIZE = 8;

// CommonFuzzer::GetU32Data always reads from ptr[0] and ignores the given pos, so consecutive
// calls would derive correlated inputs. Reading the bytes at pos keeps the fields independent.
uint32_t GetFuzzU32(const uint8_t *data, int32_t &pos, size_t size)
{
    if (data == nullptr || pos < 0 || static_cast<size_t>(pos) >= size ||
        size - static_cast<size_t>(pos) < sizeof(uint32_t)) {
        return 0;
    }
    uint32_t value = 0;
    for (int32_t i = 0; i < static_cast<int32_t>(sizeof(uint32_t)); i++) {
        value |= static_cast<uint32_t>(data[pos + i]) << (BYTE_SIZE * i);
    }
    pos += static_cast<int32_t>(sizeof(uint32_t));
    return value;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return 0;
    }
    if (size < MIN_SIZE) {
        return 0;
    }

    DisableCameraPlugin plugin;
    int32_t pos = 0;
    bool policy = GetFuzzU32(data, pos, size) % POLICY_BOOL_DIVISOR != 0;
    int32_t userId = static_cast<int32_t>(GetFuzzU32(data, pos, size));
    std::uint32_t funcCode = POLICY_FUNC_CODE_NEW(static_cast<uint32_t>(FuncOperateType::SET),
        EdmInterfaceCode::DISABLE_CAMERA);
    MessageParcel request;
    request.WriteBool(policy);
    MessageParcel reply;
    HandlePolicyData handlePolicyData;
    (void)plugin.OnHandlePolicy(funcCode, request, reply, handlePolicyData, userId);
    return 0;
}
} // namespace EDM
} // namespace OHOS
