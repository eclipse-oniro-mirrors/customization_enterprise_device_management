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

#include "allowed_odd_burn_usb_devices_for_account_fuzzer.h"

#include <string>
#include <vector>

#include "allowed_odd_burn_usb_devices_for_account_plugin.h"
#include "allowed_odd_burn_usb_devices_for_account_query.h"
#include "array_odd_burn_usb_device_serializer.h"
#include "common_fuzzer.h"
#include "edm_event_data.h"
#include "func_code.h"
#include "handle_policy_data.h"
#include "iplugin.h"
#include "message_parcel.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t STRING_COUNT = 3;
constexpr size_t INT32_COUNT = 5;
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

OddBurnUsbDevice BuildDevice(const uint8_t *data, int32_t &pos, int32_t stringSize, size_t size)
{
    OddBurnUsbDevice device;
    device.SetVendorId(static_cast<int32_t>(GetFuzzU32(data, pos, size)));
    device.SetProductId(static_cast<int32_t>(GetFuzzU32(data, pos, size)));
    device.SetSerial(CommonFuzzer::GetString(data, pos, stringSize, size));
    return device;
}

void FuzzPlugin(const OddBurnUsbDevice &first, const OddBurnUsbDevice &second, const std::string &adminName,
    int32_t userId)
{
    (void)AllowedOddBurnUsbDevicesForAccountPlugin::GetPlugin();
    AllowedOddBurnUsbDevicesForAccountPlugin plugin;
    std::vector<OddBurnUsbDevice> empty;
    std::vector<OddBurnUsbDevice> currentData;
    std::vector<OddBurnUsbDevice> mergeData;
    plugin.OnSetPolicy(empty, currentData, mergeData, userId);
    plugin.OnRemovePolicy(empty, currentData, mergeData, userId);

    std::vector<OddBurnUsbDevice> data = { first };
    plugin.OnSetPolicy(data, currentData, mergeData, userId);
    data.push_back(second);
    plugin.OnSetPolicy(data, currentData, mergeData, userId);
    plugin.OnRemovePolicy(data, currentData, mergeData, userId);

    std::string policyData;
    MessageParcel parcel;
    MessageParcel reply;
    HandlePolicyData handleData;
    handleData.policyData = adminName;
    plugin.OnGetPolicy(policyData, parcel, reply, userId);
    plugin.OnHandlePolicyPrepare(static_cast<uint32_t>(FuncOperateType::SET), parcel, reply, handleData, userId);
    plugin.OnInstallTaskFinished(adminName, userId);
    (void)plugin.SubscribeEvent();
    (void)plugin.UnsubscribeEvent();
    EdmEventData eventData;
    plugin.OnPluginEvent(adminName, handleData, eventData, userId);
}

void FuzzSerializer(const OddBurnUsbDevice &first, const OddBurnUsbDevice &second, const std::string &rawJson)
{
    auto serializer = ArrayOddBurnUsbDeviceSerializer::GetInstance();
    if (serializer == nullptr) {
        return;
    }
    std::vector<OddBurnUsbDevice> devices = { first, second };
    std::vector<OddBurnUsbDevice> empty;
    std::string policy;
    serializer->Serialize(empty, policy);
    serializer->Serialize(devices, policy);
    std::vector<OddBurnUsbDevice> parsed;
    serializer->Deserialize(policy, parsed);
    serializer->Deserialize(rawJson, parsed);
    serializer->SetUnionPolicyData(devices, parsed);
    serializer->SetDifferencePolicyData(devices, parsed);

    MessageParcel parcel;
    parcel.WriteInt32(0);
    serializer->GetPolicy(parcel, parsed);
    MessageParcel shortParcel;
    serializer->GetPolicy(shortParcel, parsed);
    MessageParcel reply;
    serializer->WritePolicy(reply, devices);
    serializer->WriteRawDataToParcel(reply, empty);
    std::vector<std::vector<OddBurnUsbDevice>> policies = { devices, parsed };
    std::vector<OddBurnUsbDevice> merged;
    serializer->MergePolicy(policies, merged);

    MessageParcel roundTrip;
    first.Marshalling(roundTrip);
    OddBurnUsbDevice restored;
    OddBurnUsbDevice::Unmarshalling(roundTrip, restored);
}

void FuzzAccountQuery(const OddBurnUsbDevice &device, const std::string &rawJson, int32_t userId)
{
    AllowedOddBurnUsbDevicesForAccountQuery query;
    (void)query.GetPolicyName();
    (void)query.GetPermission(IPlugin::PermissionType::SUPER_DEVICE_ADMIN, "");
    MessageParcel data;
    MessageParcel reply;
    std::string broken = rawJson;
    query.QueryPolicy(broken, data, reply, userId);

    auto serializer = ArrayOddBurnUsbDeviceSerializer::GetInstance();
    if (serializer == nullptr) {
        return;
    }
    std::vector<OddBurnUsbDevice> devices = { device };
    std::string policy;
    serializer->Serialize(devices, policy);
    MessageParcel listed;
    MessageParcel listedReply;
    query.QueryPolicy(policy, listed, listedReply, userId);
    std::string emptyPolicy;
    query.QueryPolicy(emptyPolicy, listed, listedReply, userId);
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
    OddBurnUsbDevice first = BuildDevice(data, pos, stringSize, size);
    OddBurnUsbDevice second = BuildDevice(data, pos, stringSize, size);
    int32_t userId = static_cast<int32_t>(GetFuzzU32(data, pos, size));
    std::string rawJson = CommonFuzzer::GetString(data, pos, stringSize, size);
    FuzzPlugin(first, second, rawJson, userId);
    FuzzSerializer(first, second, rawJson);
    FuzzAccountQuery(first, rawJson, userId);
    return 0;
}
} // namespace EDM
} // namespace OHOS
