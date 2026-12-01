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

#ifndef SERVICES_EDM_INCLUDE_EVENT_MANAGEMENT_NETWORK_INTERFACE_EVENT_ADAPTER_H
#define SERVICES_EDM_INCLUDE_EVENT_MANAGEMENT_NETWORK_INTERFACE_EVENT_ADAPTER_H

#include <atomic>
#include <memory>
#include <string>

#include "event_subscription_manager.h"
#include "i_event_source_adapter.h"
#include "netsys_controller_callback.h"
#include "refbase.h"

namespace OHOS {
namespace EDM {
class NetworkInterfaceEventAdapter : public IEventSourceAdapter {
public:
    explicit NetworkInterfaceEventAdapter(EventSubscriptionManager &manager);
    ~NetworkInterfaceEventAdapter() override;

    bool SubscribeEvent() override;
    bool UnsubscribeEvent() override;
    AdapterType GetAdapterType() const override { return AdapterType::NETWORK_INTERFACE; }

private:
    EventSubscriptionManager &manager_;
    sptr<NetManagerStandard::NetsysControllerCallback> callback_;
    std::shared_ptr<std::atomic<bool>> alive_;
    bool registered_{false};
};
} // namespace EDM
} // namespace OHOS

#endif // SERVICES_EDM_INCLUDE_EVENT_MANAGEMENT_NETWORK_INTERFACE_EVENT_ADAPTER_H
