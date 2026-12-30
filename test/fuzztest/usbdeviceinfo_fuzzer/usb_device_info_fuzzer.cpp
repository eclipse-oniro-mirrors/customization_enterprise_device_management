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

#include "usb_device_info_fuzzer.h"

#include <system_ability_definition.h>

#include "common_fuzzer.h"
#include "edm_constants.h"
#include "message_parcel.h"
#include "usb_device_info.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = 122;
constexpr int32_t STRING_COUNT = 10;
constexpr int32_t INT32_COUNT = 28;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

USBInterfaceInfo BuildInterfaceInfo(const uint8_t *data, const size_t size, int32_t &pos, int32_t stringSize)
{
    USBInterfaceInfo info;
    info.id = CommonFuzzer::GetU32Data(data, pos, size);
    info.protocol = CommonFuzzer::GetU32Data(data, pos, size);
    info.clazz = CommonFuzzer::GetU32Data(data, pos, size);
    info.subClass = CommonFuzzer::GetU32Data(data, pos, size);
    info.name = CommonFuzzer::GetString(data, pos, stringSize, size);
    info.isMount = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    return info;
}

void FuzzInterfaceInfo(const uint8_t *data, size_t size, int32_t &pos, int32_t stringSize)
{
    USBInterfaceInfo info = BuildInterfaceInfo(data, size, pos, stringSize);
    MessageParcel parcel;
    info.Marshalling(parcel);
    USBInterfaceInfo outInfo;
    USBInterfaceInfo::Unmarshalling(parcel, outInfo);
    MessageParcel emptyParcel;
    USBInterfaceInfo::Unmarshalling(emptyParcel, outInfo);
}

void FuzzDeviceConfigInfo(const uint8_t *data, const size_t size, int32_t &pos)
{
    USBDeviceConfigInfo config;
    config.busNum = CommonFuzzer::GetU32Data(data, pos, size);
    config.devAddress = CommonFuzzer::GetU32Data(data, pos, size);
    config.hasConfigId = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    config.configId = CommonFuzzer::GetU32Data(data, pos, size);
    config.hasInterfaceId = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    config.interfaceId = CommonFuzzer::GetU32Data(data, pos, size);
    MessageParcel parcel;
    config.Marshalling(parcel);
    USBDeviceConfigInfo outConfig;
    USBDeviceConfigInfo::Unmarshalling(parcel, outConfig);
    MessageParcel emptyParcel;
    USBDeviceConfigInfo::Unmarshalling(emptyParcel, outConfig);
}

void FuzzConfigurationMalformed(const USBConfigurationInfo &config, uint32_t hugeSize)
{
    MessageParcel parcel;
    parcel.WriteInt32(config.id);
    parcel.WriteString(config.name);
    parcel.WriteBool(config.isMount);
    parcel.WriteUint32(hugeSize);
    USBConfigurationInfo out;
    USBConfigurationInfo::Unmarshalling(parcel, out);
}

USBConfigurationInfo FuzzConfigurationInfo(const uint8_t *data, const size_t size, int32_t &pos, int32_t stringSize)
{
    USBConfigurationInfo config;
    config.id = CommonFuzzer::GetU32Data(data, pos, size);
    config.name = CommonFuzzer::GetString(data, pos, stringSize, size);
    config.isMount = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    config.interfaces.push_back(BuildInterfaceInfo(data, size, pos, stringSize));
    MessageParcel parcel;
    config.Marshalling(parcel);
    USBConfigurationInfo outConfig;
    USBConfigurationInfo::Unmarshalling(parcel, outConfig);
    uint32_t hugeSize = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data, pos, size)) |
        (static_cast<uint32_t>(EdmConstants::DEFAULT_LOOP_MAX_SIZE) + 1);
    FuzzConfigurationMalformed(config, hugeSize);
    return config;
}

void FuzzUsbDeviceMalformed(const UsbDeviceInfo &info, uint32_t hugeSize)
{
    MessageParcel parcel;
    parcel.WriteInt32(info.busNum);
    parcel.WriteInt32(info.devAddress);
    parcel.WriteString(info.serial);
    parcel.WriteString(info.name);
    parcel.WriteString(info.manufacturerName);
    parcel.WriteString(info.productName);
    parcel.WriteString(info.version);
    parcel.WriteInt32(info.vendorId);
    parcel.WriteInt32(info.productId);
    parcel.WriteInt32(info.clazz);
    parcel.WriteInt32(info.subClass);
    parcel.WriteInt32(info.protocol);
    parcel.WriteBool(info.isMount);
    parcel.WriteUint32(hugeSize);
    UsbDeviceInfo outInfo;
    UsbDeviceInfo::Unmarshalling(parcel, outInfo);
}

void FuzzUsbDeviceInfo(const uint8_t *data, const size_t size, int32_t &pos, int32_t stringSize)
{
    UsbDeviceInfo info;
    info.busNum = CommonFuzzer::GetU32Data(data, pos, size);
    info.devAddress = CommonFuzzer::GetU32Data(data, pos, size);
    info.serial = CommonFuzzer::GetString(data, pos, stringSize, size);
    info.name = CommonFuzzer::GetString(data, pos, stringSize, size);
    info.manufacturerName = CommonFuzzer::GetString(data, pos, stringSize, size);
    info.productName = CommonFuzzer::GetString(data, pos, stringSize, size);
    info.version = CommonFuzzer::GetString(data, pos, stringSize, size);
    info.vendorId = CommonFuzzer::GetU32Data(data, pos, size);
    info.productId = CommonFuzzer::GetU32Data(data, pos, size);
    info.clazz = CommonFuzzer::GetU32Data(data, pos, size);
    info.subClass = CommonFuzzer::GetU32Data(data, pos, size);
    info.protocol = CommonFuzzer::GetU32Data(data, pos, size);
    info.isMount = (CommonFuzzer::GetU32Data(data, pos, size) % BINARY_DECISION_DIVISOR) != 0;
    info.configs.push_back(FuzzConfigurationInfo(data, size, pos, stringSize));
    MessageParcel parcel;
    info.Marshalling(parcel);
    UsbDeviceInfo outInfo;
    UsbDeviceInfo::Unmarshalling(parcel, outInfo);
    uint32_t hugeSize = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data, pos, size)) |
        (static_cast<uint32_t>(EdmConstants::DEFAULT_LOOP_MAX_SIZE) + 1);
    FuzzUsbDeviceMalformed(info, hugeSize);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    int32_t stringSize = static_cast<int32_t>((size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT);
    int32_t pos = 0;
    FuzzInterfaceInfo(data, size, pos, stringSize);
    FuzzDeviceConfigInfo(data, size, pos);
    FuzzUsbDeviceInfo(data, size, pos, stringSize);
    return 0;
}
} // namespace EDM
} // namespace OHOS
