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

#include "mdm_event_relayer_fuzzer.h"

#include <functional>
#include <memory>
#include <unordered_map>

#include "callback_strategies.h"
#include "edm_event_data.h"
#include "managed_event.h"
#include "mdm_event_relayer.h"

namespace OHOS {
namespace EDM {
// Access private strategyFactories_ for fuzz testing without redefining C++ keywords.
struct StrategyFactoriesTag {
    using MemberPtr = std::unordered_map<ManagedEvent,
        std::function<std::shared_ptr<ICallbackStrategy>(const EdmEventData&)>> MdmEventRelayer::*;
    friend MemberPtr GetStrategyFactories(StrategyFactoriesTag);
};

template <typename Tag, typename Tag::MemberPtr Member>
struct StrategyFactoriesAccessor {
    friend typename Tag::MemberPtr GetStrategyFactories(Tag)
    {
        return Member;
    }
};
template struct StrategyFactoriesAccessor<StrategyFactoriesTag, &MdmEventRelayer::strategyFactories_>;

constexpr size_t MIN_SIZE = 8;
constexpr size_t OLD_ID_MAX_LEN = 32;
constexpr int32_t BYTE_SIZE = 8;
const ManagedEvent ACCOUNT_EVENTS[] = {
    ManagedEvent::USER_ADDED,
    ManagedEvent::USER_SWITCHED,
    ManagedEvent::USER_REMOVED,
};
constexpr size_t ACCOUNT_EVENTS_COUNT = 3;

// CommonFuzzer::GetU32Data always reads from ptr[0] and ignores the given pos, so consecutive
// calls would derive correlated inputs. Reading the bytes at pos keeps the fields independent.
uint32_t GetFuzzU32(const uint8_t* data, int32_t& pos, size_t size)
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

    auto &relayer = MdmEventRelayer::GetInstance();
    int32_t pos = 0;
    // 事件类型：白名单下标（USER_ADDED/USER_SWITCHED/USER_REMOVED）
    uint32_t eventIdx = GetFuzzU32(data, pos, size) % ACCOUNT_EVENTS_COUNT;
    ManagedEvent event = ACCOUNT_EVENTS[eventIdx];
    // accountId：CommonEventData::GetCode 的注入值（int32 全域）
    int32_t accountId = static_cast<int32_t>(GetFuzzU32(data, pos, size));
    size_t oldIdLen = std::min(size - static_cast<size_t>(pos), OLD_ID_MAX_LEN);
    std::string oldId(reinterpret_cast<const char*>(data) + pos, oldIdLen);

    EventFwk::Want want;
    want.SetParam("oldId", oldId);
    EventFwk::CommonEventData commonEventData;
    commonEventData.SetCode(accountId);
    commonEventData.SetWant(want);
    EdmEventData edmData;
    edmData.eventId = EventId{static_cast<uint32_t>(event)};
    edmData.commonEventData = commonEventData;

    const auto &factories = relayer.*GetStrategyFactories(StrategyFactoriesTag{});
    auto it = factories.find(event);
    if (it == factories.end()) {
        return 0;
    }
    auto strategy = it->second(edmData);
    if (strategy == nullptr) {
        return 0;
    }
    (void)strategy;
    return 0;
}
} // namespace EDM
} // namespace OHOS
