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

#include "is_allowed_odd_burn_fuzzer.h"

#include <string>
#include <vector>

#include "array_odd_burn_usb_device_serializer.h"
#include "common_fuzzer.h"
#include "iplugin.h"
#include "is_allowed_odd_burn_query.h"
#include "message_parcel.h"
#include "odd_burn_usb_device.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t STRING_COUNT = 2;
constexpr size_t INT32_COUNT = 3;
constexpr size_t MIN_SIZE = sizeof(int32_t) * INT32_COUNT + STRING_COUNT;
constexpr int32_t BYTE_SIZE = 8;

// CommonFuzzer::GetU32Data(ptr, pos, size) always reads from ptr[0] and ignores the given pos, so
// every u32 field of the fuzz input would collapse to the same leading bytes. Reading the bytes at
// pos directly keeps the u32 fields independent from each other.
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

// The fuzz derived values are grouped into one structure so that the helper functions keep within
// the five parameter limit.
struct FuzzInput {
    int32_t vendorId = 0;
    int32_t productId = 0;
    int32_t userId = 0;
    std::string serial;
};

void QueryOnce(IsAllowedOddBurnQuery &query, const FuzzInput &input, std::string &policyData)
{
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(input.vendorId);
    data.WriteInt32(input.productId);
    data.WriteString(input.serial);
    query.QueryPolicy(policyData, data, reply, input.userId);
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    TEST::Utils::SetEdmPermissions();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    int32_t pos = 0;
    int32_t stringSize = static_cast<int32_t>((size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    OddBurnUsbDevice device;
    device.SetVendorId(static_cast<int32_t>(GetFuzzU32(data, pos, size)));
    device.SetProductId(static_cast<int32_t>(GetFuzzU32(data, pos, size)));
    device.SetSerial(CommonFuzzer::GetString(data, pos, stringSize, size));
    FuzzInput input;
    input.vendorId = device.GetVendorId();
    input.productId = device.GetProductId();
    input.userId = static_cast<int32_t>(GetFuzzU32(data, pos, size));
    input.serial = device.GetSerial();
    std::string rawJson = CommonFuzzer::GetString(data, pos, stringSize, size);

    IsAllowedOddBurnQuery query;
    (void)query.GetPolicyName();
    (void)query.GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, device.GetSerial());

    std::string emptyPolicy;
    QueryOnce(query, input, emptyPolicy);

    auto serializer = ArrayOddBurnUsbDeviceSerializer::GetInstance();
    if (serializer == nullptr) {
        return 0;
    }
    std::vector<OddBurnUsbDevice> devices = { device };
    std::string policy;
    serializer->Serialize(devices, policy);
    QueryOnce(query, input, policy);

    FuzzInput swappedInput = input;
    int32_t swappedVendorId = swappedInput.vendorId;
    swappedInput.vendorId = swappedInput.productId;
    swappedInput.productId = swappedVendorId;
    swappedInput.serial = rawJson;
    QueryOnce(query, swappedInput, policy);

    OddBurnUsbDevice noSerial = device;
    noSerial.SetSerial("");
    std::vector<OddBurnUsbDevice> emptySerialDevices = { noSerial };
    std::string emptySerialPolicy;
    serializer->Serialize(emptySerialDevices, emptySerialPolicy);
    FuzzInput emptySerialInput = input;
    emptySerialInput.serial = "";
    QueryOnce(query, emptySerialInput, emptySerialPolicy);

    std::string broken = rawJson;
    QueryOnce(query, input, broken);
    return 0;
}
} // namespace EDM
} // namespace OHOS
