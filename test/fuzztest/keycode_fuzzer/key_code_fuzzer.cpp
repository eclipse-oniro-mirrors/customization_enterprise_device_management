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

#include "key_code_fuzzer.h"

#include <vector>

#include "common_fuzzer.h"
#include "key_code.h"
#include "message_parcel.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr size_t MIN_SIZE = sizeof(int32_t) * 2;
constexpr uint32_t MAX_KEY_CODE = 32;
constexpr uint32_t MAX_KEY_POLICY = 4;
constexpr uint32_t MAX_VECTOR_SIZE = 40;
constexpr int32_t MAX_KEY_EVENT_SIZE = 27;
constexpr int32_t OVER_LIMIT_SIZE = MAX_KEY_EVENT_SIZE + 1;
constexpr int32_t RAW_SIZE_RANGE = 31;
constexpr int32_t RAW_SIZE_OFFSET = 2;

void TestKeyCustomizationItem(const KeyCustomization &keyCustomization)
{
    MessageParcel parcel;
    KeyEventHandle::WriteKeyCustomization(parcel, keyCustomization);
    KeyCustomization readCust;
    KeyEventHandle::ReadKeyCustomization(parcel, readCust);

    MessageParcel rawParcel;
    rawParcel.WriteInt32(keyCustomization.keyCode);
    rawParcel.WriteInt32(keyCustomization.keyPolicy);
    KeyEventHandle::ReadKeyCustomization(rawParcel, readCust);
}

void TestKeyCustomizationVector(const std::vector<KeyCustomization> &keyCustomizations)
{
    MessageParcel parcel;
    bool writeSuccess = KeyEventHandle::WriteKeyCustomizationVector(parcel, keyCustomizations);
    std::vector<KeyCustomization> readCusts;
    if (writeSuccess) {
        KeyEventHandle::ReadKeyCustomizationVector(parcel, readCusts);
    }
}

void TestVectorSizeBoundary(const KeyCustomization &keyCustomization, int32_t itemCount)
{
    std::vector<KeyCustomization> keyCustomizations(static_cast<size_t>(itemCount), keyCustomization);
    MessageParcel parcel;
    bool writeSuccess = KeyEventHandle::WriteKeyCustomizationVector(parcel, keyCustomizations);
    if (!writeSuccess) {
        return;
    }
    std::vector<KeyCustomization> readCusts;
    KeyEventHandle::ReadKeyCustomizationVector(parcel, readCusts);
}

void TestVectorReadWithRawSize(int32_t rawSize)
{
    MessageParcel parcel;
    parcel.WriteInt32(rawSize);
    for (int32_t i = 0; i <= MAX_KEY_EVENT_SIZE; ++i) {
        parcel.WriteInt32(i);
        parcel.WriteInt32(i % static_cast<int32_t>(MAX_KEY_POLICY));
    }
    std::vector<KeyCustomization> readCusts;
    KeyEventHandle::ReadKeyCustomizationVector(parcel, readCusts);
}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    uint32_t seed = CommonFuzzer::GetU32Data(data);
    KeyCustomization keyCustomization;
    keyCustomization.keyCode = static_cast<int32_t>(seed % MAX_KEY_CODE);
    keyCustomization.keyPolicy = static_cast<int32_t>((seed / MAX_KEY_CODE) % MAX_KEY_POLICY);

    TestKeyCustomizationItem(keyCustomization);
    TestVectorSizeBoundary(keyCustomization, MAX_KEY_EVENT_SIZE);
    TestVectorSizeBoundary(keyCustomization, OVER_LIMIT_SIZE);
    TestVectorReadWithRawSize(-1);
    TestVectorReadWithRawSize(OVER_LIMIT_SIZE);
    TestVectorReadWithRawSize(static_cast<int32_t>(seed % RAW_SIZE_RANGE) - RAW_SIZE_OFFSET);

    uint32_t count = seed % (MAX_VECTOR_SIZE + 1);
    std::vector<KeyCustomization> keyCustomizations;
    keyCustomizations.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        KeyCustomization item;
        item.keyCode = static_cast<int32_t>((seed + i) % MAX_KEY_CODE);
        item.keyPolicy = static_cast<int32_t>((seed / (i + 1)) % MAX_KEY_POLICY);
        keyCustomizations.push_back(item);
    }
    TestKeyCustomizationVector(keyCustomizations);

    MessageParcel rawParcel;
    rawParcel.WriteBuffer(data, size);
    KeyCustomization rawRead;
    KeyEventHandle::ReadKeyCustomization(rawParcel, rawRead);
    return 0;
}
} // namespace EDM
} // namespace OHOS
