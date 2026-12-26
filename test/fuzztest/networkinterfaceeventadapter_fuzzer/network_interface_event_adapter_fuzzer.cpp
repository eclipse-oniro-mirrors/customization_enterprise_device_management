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

#include "network_interface_event_adapter_fuzzer.h"

#include <atomic>
#include <memory>
#include <string>

#include "adapter_factory.h"
#include "common_fuzzer.h"
#include "event_subscription_manager.h"
#include "mdm_event_relayer.h"
#include "network_interface_callback_impl.h"
#include "network_interface_event_adapter.h"
#include "utils.h"

namespace OHOS {
namespace EDM {
constexpr int32_t STRING_COUNT = 2;
constexpr int32_t INT32_COUNT = 1;
constexpr size_t MIN_SIZE = sizeof(int32_t) * INT32_COUNT + STRING_COUNT;
constexpr uint32_t PREFIX_LENGTH_DIVISOR = 128;
constexpr uint32_t ROUTE_FLAG_DIVISOR = 1024;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    TEST::Utils::SetEdmPermissions();
    auto &manager = EventSubscriptionManager::GetInstance();
    static NetworkInterfaceEventAdapter adapter(manager);
    adapter.SubscribeEvent();
    MdmEventRelayer::GetInstance();
    return 0;
}

void FuzzNetworkInterfaceCallback(EventSubscriptionManager &manager, const std::string &ifaceName,
    const std::string &extra, bool up, int32_t prefixLength, int32_t routeFlags)
{
    auto alive = std::make_shared<std::atomic<bool>>(true);
    NetworkInterfaceCallbackImpl callback(alive, manager);
    callback.OnInterfaceAddressUpdated(ifaceName, extra, prefixLength, routeFlags);
    callback.OnInterfaceAddressRemoved(ifaceName, extra, prefixLength, routeFlags);
    callback.OnInterfaceAdded(ifaceName);
    callback.OnInterfaceRemoved(ifaceName);
    callback.OnInterfaceChanged(ifaceName, up);
    callback.OnInterfaceLinkStateChanged(ifaceName, up);
    callback.OnRouteChanged(up, ifaceName, extra, ifaceName);
    NetManagerStandard::NetsysControllerCallback::DhcpResult dhcpResult;
    dhcpResult.iface_ = ifaceName;
    dhcpResult.ipAddr_ = extra;
    callback.OnDhcpSuccess(dhcpResult);
    callback.OnBandwidthReachedLimit(extra, ifaceName);
    alive->store(false);
    callback.OnInterfaceLinkStateChanged(ifaceName, up);
    NetworkInterfaceCallbackImpl nullCallback(nullptr, manager);
    nullCallback.OnInterfaceLinkStateChanged(ifaceName, up);
}

void FuzzAdapterFactory(EventSubscriptionManager &manager)
{
    std::shared_ptr<IEventSourceAdapter> adapter = AdapterFactory::CreateAdapter(manager,
        EventId{static_cast<uint32_t>(ManagedEvent::INTERFACE_STATE_CHANGE)});
    if (adapter != nullptr) {
        adapter->GetAdapterType();
        adapter->UnsubscribeEvent();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < MIN_SIZE) {
        return 0;
    }
    int32_t pos = 0;
    uint32_t flags = static_cast<uint32_t>(CommonFuzzer::GetU32Data(data, pos, size));
    int32_t stringSize = (size - sizeof(int32_t) * INT32_COUNT) / STRING_COUNT;
    std::string ifaceName = CommonFuzzer::GetString(data, pos, stringSize, size);
    std::string extra = CommonFuzzer::GetString(data, pos, stringSize, size);
    bool up = flags % BINARY_DECISION_DIVISOR == 0;
    int32_t prefixLength = static_cast<int32_t>(flags % PREFIX_LENGTH_DIVISOR);
    int32_t routeFlags = static_cast<int32_t>(flags % ROUTE_FLAG_DIVISOR);

    auto &manager = EventSubscriptionManager::GetInstance();
    NetworkInterfaceEventAdapter adapter(manager);
    adapter.GetAdapterType();
    adapter.UnsubscribeEvent();
    FuzzNetworkInterfaceCallback(manager, ifaceName, extra, up, prefixLength, routeFlags);
    FuzzAdapterFactory(manager);
    return 0;
}
} // namespace EDM
} // namespace OHOS
